package cleandoc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
)

// PDFOptions configures Content Disarm & Reconstruction behavior for PDFs.
type PDFOptions struct {
	NeutralizeURIs bool `json:"neutralize_uris"`
}

// PDFFinding describes a potentially dangerous PDF structure discovered during scanning.
type PDFFinding struct {
	Token    string `json:"token"`
	Severity string `json:"severity"`
	Count    int    `json:"count"`
	Summary  string `json:"summary"`
	Disarmed bool   `json:"disarmed"`
}

// PDFReport summarizes threats found and disarmed inside a PDF binary.
type PDFReport struct {
	ValidPDF       bool         `json:"valid_pdf"`
	OriginalBytes  int          `json:"original_bytes"`
	CleanedBytes   int          `json:"cleaned_bytes"`
	OriginalSHA256 string       `json:"original_sha256"`
	CleanedSHA256  string       `json:"cleaned_sha256"`
	RiskLevel      string       `json:"risk_level"` // clean | low | medium | high | critical
	Findings       []PDFFinding `json:"findings"`
	ExtractedURIs  []string     `json:"extracted_uris"`
	CleanVerified  bool         `json:"clean_verified"`
}

var (
	errInvalidPDF = errors.New("invalid PDF: missing %PDF- header")
	pdfURIRegex   = regexp.MustCompile(`/URI\s*\(([^)]{1,256})\)`)
)

type pdfRule struct {
	token       []byte
	replacement []byte // MUST match len(token) to preserve xref byte offsets
	severity    string
	summary     string
	optionalURI bool
}

var pdfRules = []pdfRule{
	{
		token:       []byte("/JavaScript"),
		replacement: []byte("/NoJavaScrp"),
		severity:    "critical",
		summary:     "Embedded JavaScript dictionary entry (/JavaScript)",
	},
	{
		token:       []byte("/JS"),
		replacement: []byte("/No"),
		severity:    "critical",
		summary:     "Inline JavaScript script key (/JS)",
	},
	{
		token:       []byte("/Launch"),
		replacement: []byte("/NoLnch"),
		severity:    "critical",
		summary:     "External command/application launch action (/Launch)",
	},
	{
		token:       []byte("/OpenAction"),
		replacement: []byte("/SafeAction"),
		severity:    "high",
		summary:     "Automatic trigger executed when document opens (/OpenAction)",
	},
	{
		token:       []byte("/AA"),
		replacement: []byte("/No"),
		severity:    "high",
		summary:     "Additional Actions page/document trigger (/AA)",
	},
	{
		token:       []byte("/SubmitForm"),
		replacement: []byte("/SafeNoForm"),
		severity:    "high",
		summary:     "Network form exfiltration action (/SubmitForm)",
	},
	{
		token:       []byte("/ImportData"),
		replacement: []byte("/SafeNoData"),
		severity:    "high",
		summary:     "External form data import trigger (/ImportData)",
	},
	{
		token:       []byte("/RichMedia"),
		replacement: []byte("/NoRichMed"),
		severity:    "high",
		summary:     "Embedded RichMedia/Flash active stream (/RichMedia)",
	},
	{
		token:       []byte("/EmbeddedFile"),
		replacement: []byte("/NoEmbedFiles"),
		severity:    "medium",
		summary:     "Embedded file attachment stream (/EmbeddedFile)",
	},
	{
		token:       []byte("/URI"),
		replacement: []byte("/NoU"),
		severity:    "low",
		summary:     "Clickable or beacon external URI action (/URI)",
		optionalURI: true,
	},
}

// InspectAndDisarmPDF scans a PDF for active threats (JS, OpenAction, Launch, EmbeddedFile,
// SubmitForm, RichMedia, URIs) and neutralizes dangerous keys with exact-length
// replacements so cross-reference (xref) offsets remain intact.
func InspectAndDisarmPDF(raw []byte, opts PDFOptions) ([]byte, *PDFReport, error) {
	headerLimit := len(raw)
	if headerLimit > 1024 {
		headerLimit = 1024
	}
	if !bytes.Contains(raw[:headerLimit], []byte("%PDF-")) {
		return nil, nil, errInvalidPDF
	}

	cleaned := make([]byte, len(raw))
	copy(cleaned, raw)

	rep := &PDFReport{
		ValidPDF:       true,
		OriginalBytes:  len(raw),
		CleanedBytes:   len(cleaned),
		OriginalSHA256: sha256HexBytes(raw),
		RiskLevel:      "clean",
		Findings:       []PDFFinding{},
		ExtractedURIs:  extractPDFURIs(raw),
	}

	maxRank := 0
	for _, rule := range pdfRules {
		if len(rule.token) != len(rule.replacement) {
			return nil, nil, fmt.Errorf("internal PDF rule length mismatch for %s", string(rule.token))
		}
		positions := findPDFTokenOffsets(cleaned, rule.token)
		if len(positions) == 0 {
			continue
		}
		disarmThis := !rule.optionalURI || opts.NeutralizeURIs
		if disarmThis {
			for _, pos := range positions {
				copy(cleaned[pos:pos+len(rule.token)], rule.replacement)
			}
		}
		rep.Findings = append(rep.Findings, PDFFinding{
			Token:    string(rule.token),
			Severity: rule.severity,
			Count:    len(positions),
			Summary:  rule.summary,
			Disarmed: disarmThis,
		})
		if r := severityRank(rule.severity); r > maxRank {
			maxRank = r
		}
	}

	rep.RiskLevel = rankToRisk(maxRank)
	rep.CleanedSHA256 = sha256HexBytes(cleaned)
	rep.CleanVerified = verifyDisarmedPDF(cleaned, opts)
	return cleaned, rep, nil
}

func verifyDisarmedPDF(cleaned []byte, opts PDFOptions) bool {
	for _, rule := range pdfRules {
		if rule.optionalURI && !opts.NeutralizeURIs {
			continue
		}
		if len(findPDFTokenOffsets(cleaned, rule.token)) > 0 {
			return false
		}
	}
	return true
}

// findPDFTokenOffsets finds exact PDF name tokens avoiding prefix collisions such as /JS inside /JSON.
func findPDFTokenOffsets(data, token []byte) []int {
	var offsets []int
	searchFrom := 0
	for searchFrom < len(data) {
		idx := bytes.Index(data[searchFrom:], token)
		if idx < 0 {
			break
		}
		abs := searchFrom + idx
		after := abs + len(token)
		if after >= len(data) || isPDFDelimiterOrWhitespace(data[after]) {
			offsets = append(offsets, abs)
		}
		searchFrom = abs + len(token)
	}
	return offsets
}

func isPDFDelimiterOrWhitespace(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '\f', 0x00,
		'(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	default:
		return false
	}
}

func extractPDFURIs(raw []byte) []string {
	matches := pdfURIRegex.FindAllSubmatch(raw, 25)
	seen := make(map[string]struct{}, len(matches))
	uris := make([]string, 0, len(matches))
	for _, m := range matches {
		u := string(m[1])
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		uris = append(uris, u)
	}
	return uris
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func rankToRisk(rank int) string {
	switch rank {
	case 4:
		return "critical"
	case 3:
		return "high"
	case 2:
		return "medium"
	case 1:
		return "low"
	default:
		return "clean"
	}
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
