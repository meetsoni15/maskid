package cleandoc

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// SVGFinding records an active script, handler, XXE, or tracking beacon stripped from SVG.
type SVGFinding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

// SVGReport summarizes sanitized threats inside an SVG file.
type SVGReport struct {
	OriginalBytes  int          `json:"original_bytes"`
	CleanedBytes   int          `json:"cleaned_bytes"`
	OriginalSHA256 string       `json:"original_sha256"`
	CleanedSHA256  string       `json:"cleaned_sha256"`
	RiskLevel      string       `json:"risk_level"`
	Findings       []SVGFinding `json:"findings"`
	CleanVerified  bool         `json:"clean_verified"`
}

var (
	errInvalidSVG   = errors.New("invalid SVG: empty or missing <svg> root")
	errXXERejected  = errors.New("rejected SVG containing <!DOCTYPE or <!ENTITY declaration (XXE defense)")
	blockedSVGElems = map[string]string{
		"script":        "critical",
		"foreignobject": "high",
		"iframe":        "critical",
		"object":        "high",
		"embed":         "high",
		"applet":        "critical",
	}
)

// SanitizeSVG inspects an SVG payload, blocks XXE directives, strips dangerous elements
// (<script>, <foreignObject>, <iframe>), event-handler attributes (on*=), script URIs,
// and external HTTP tracking beacons.
func SanitizeSVG(raw []byte) ([]byte, *SVGReport, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, errInvalidSVG
	}
	low := strings.ToLower(string(trimmed))
	if strings.Contains(low, "<!doctype") || strings.Contains(low, "<!entity") {
		return nil, nil, errXXERejected
	}
	if !strings.Contains(low, "<svg") {
		return nil, nil, errInvalidSVG
	}

	cleaned, findings, err := cleanSVGTokens(trimmed)
	if err != nil {
		return nil, nil, err
	}

	_, recheckFindings, recheckErr := cleanSVGTokens(cleaned)
	cleanOK := recheckErr == nil && len(recheckFindings) == 0

	maxRank := 0
	for _, f := range findings {
		if r := severityRank(f.Severity); r > maxRank {
			maxRank = r
		}
	}

	rep := &SVGReport{
		OriginalBytes:  len(raw),
		CleanedBytes:   len(cleaned),
		OriginalSHA256: sha256HexBytes(raw),
		CleanedSHA256:  sha256HexBytes(cleaned),
		RiskLevel:      rankToRisk(maxRank),
		Findings:       findings,
		CleanVerified:  cleanOK,
	}
	return cleaned, rep, nil
}

func cleanSVGTokens(src []byte) ([]byte, []SVGFinding, error) {
	dec := xml.NewDecoder(bytes.NewReader(src))
	dec.Strict = false
	var out bytes.Buffer
	enc := xml.NewEncoder(&out)
	findings := []SVGFinding{}

	skipDepth := 0
	skipElem := ""

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("failed parsing SVG XML: %w", err)
		}

		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			if skipDepth > 0 {
				if name == skipElem {
					skipDepth++
				}
				continue
			}
			if sev, blocked := blockedSVGElems[name]; blocked {
				skipDepth = 1
				skipElem = name
				findings = append(findings, SVGFinding{
					Rule:     "blocked_element",
					Severity: sev,
					Detail:   fmt.Sprintf("Removed <%s> active element", t.Name.Local),
				})
				continue
			}
			safeAttrs := make([]xml.Attr, 0, len(t.Attr))
			for _, attr := range t.Attr {
				attrName := strings.ToLower(attr.Name.Local)
				attrVal := strings.TrimSpace(attr.Value)
				attrValLower := strings.ToLower(attrVal)

				if strings.HasPrefix(attrName, "on") {
					findings = append(findings, SVGFinding{
						Rule:     "event_handler",
						Severity: "critical",
						Detail:   fmt.Sprintf("Removed %s= event handler on <%s>", attr.Name.Local, t.Name.Local),
					})
					continue
				}
				if (attrName == "href" || attrName == "xlink:href" || attrName == "src") && isDangerousOrExternalURI(attrValLower) {
					sev := "medium"
					if strings.HasPrefix(attrValLower, "javascript:") || strings.HasPrefix(attrValLower, "vbscript:") || strings.HasPrefix(attrValLower, "data:text/html") {
						sev = "critical"
					}
					findings = append(findings, SVGFinding{
						Rule:     "unsafe_uri",
						Severity: sev,
						Detail:   fmt.Sprintf("Removed external/script URI in %s attribute on <%s>", attr.Name.Local, t.Name.Local),
					})
					continue
				}
				safeAttrs = append(safeAttrs, attr)
			}
			t.Attr = safeAttrs
			if err := enc.EncodeToken(t); err != nil {
				return nil, nil, err
			}

		case xml.EndElement:
			name := strings.ToLower(t.Name.Local)
			if skipDepth > 0 {
				if name == skipElem {
					skipDepth--
					if skipDepth == 0 {
						skipElem = ""
					}
				}
				continue
			}
			if err := enc.EncodeToken(t); err != nil {
				return nil, nil, err
			}

		default:
			if skipDepth > 0 {
				continue
			}
			if err := enc.EncodeToken(t); err != nil {
				return nil, nil, err
			}
		}
	}

	if err := enc.Flush(); err != nil {
		return nil, nil, err
	}
	return out.Bytes(), findings, nil
}

func isDangerousOrExternalURI(valLower string) bool {
	if strings.HasPrefix(valLower, "javascript:") ||
		strings.HasPrefix(valLower, "vbscript:") ||
		strings.HasPrefix(valLower, "data:text/html") ||
		strings.HasPrefix(valLower, "http://") ||
		strings.HasPrefix(valLower, "https://") ||
		strings.HasPrefix(valLower, "//") {
		return true
	}
	return false
}
