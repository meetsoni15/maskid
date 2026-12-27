package maskid

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// RemovedSegment records one metadata block stripped from an image.
type RemovedSegment struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Size     int    `json:"size"`
	Detail   string `json:"detail,omitempty"`
}

// ScrubReport summarizes metadata findings and verification for a scrubbed image.
type ScrubReport struct {
	Format          string           `json:"format"`
	OriginalBytes   int              `json:"original_bytes"`
	CleanedBytes    int              `json:"cleaned_bytes"`
	BytesRemoved    int              `json:"bytes_removed"`
	OriginalSHA256  string           `json:"original_sha256"`
	CleanedSHA256   string           `json:"cleaned_sha256"`
	HasGPS          bool             `json:"has_gps"`
	RemovedSegments []RemovedSegment `json:"removed_segments"`
	Findings        []string         `json:"findings"`
	CleanVerified   bool             `json:"clean_verified"`
}

var (
	errUnsupportedImage = errors.New("unsupported image format: expected JPEG or PNG")
	errMalformedImage   = errors.New("malformed image container")
	pngSignature        = []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}
)

// ScrubImage strips EXIF, GPS, XMP, IPTC, comment, and ancillary metadata segments
// from JPEG and PNG binaries without re-encoding image pixel streams.
func ScrubImage(raw []byte) ([]byte, *ScrubReport, error) {
	if len(raw) < 8 {
		return nil, nil, errUnsupportedImage
	}
	origHash := sha256Hex(raw)

	var (
		cleaned []byte
		report  *ScrubReport
		err     error
	)
	switch {
	case raw[0] == 0xFF && raw[1] == 0xD8:
		cleaned, report, err = scrubJPEG(raw)
	case bytes.Equal(raw[:8], pngSignature):
		cleaned, report, err = scrubPNG(raw)
	default:
		return nil, nil, errUnsupportedImage
	}
	if err != nil {
		return nil, nil, err
	}

	report.OriginalBytes = len(raw)
	report.CleanedBytes = len(cleaned)
	report.BytesRemoved = len(raw) - len(cleaned)
	report.OriginalSHA256 = origHash
	report.CleanedSHA256 = sha256Hex(cleaned)

	// Re-inspect the cleaned binary to prove zero targeted metadata survives.
	_, verifyRep, verifyErr := inspectCleanOnly(cleaned, report.Format)
	report.CleanVerified = verifyErr == nil && len(verifyRep.RemovedSegments) == 0
	if len(report.Findings) == 0 {
		report.Findings = []string{"No sensitive EXIF, GPS, XMP, or comment metadata segments detected."}
	}
	return cleaned, report, nil
}

func inspectCleanOnly(cleaned []byte, format string) ([]byte, *ScrubReport, error) {
	if format == "jpeg" {
		return scrubJPEG(cleaned)
	}
	return scrubPNG(cleaned)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func scrubJPEG(raw []byte) ([]byte, *ScrubReport, error) {
	if len(raw) < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
		return nil, nil, fmt.Errorf("%w: missing JPEG SOI", errMalformedImage)
	}

	rep := &ScrubReport{
		Format:          "jpeg",
		RemovedSegments: []RemovedSegment{},
		Findings:        []string{},
	}
	var out bytes.Buffer
	out.Write([]byte{0xFF, 0xD8})

	i := 2
	for i < len(raw) {
		// Skip padding 0xFF bytes before marker code.
		for i < len(raw) && raw[i] != 0xFF {
			out.WriteByte(raw[i])
			i++
		}
		if i >= len(raw) {
			break
		}
		markerStart := i
		for i < len(raw) && raw[i] == 0xFF {
			i++
		}
		if i >= len(raw) {
			out.Write(raw[markerStart:])
			break
		}
		marker := raw[i]
		i++

		if marker == 0x00 || (marker >= 0xD0 && marker <= 0xD9) || marker == 0x01 {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			if marker == 0xD9 { // EOI
				break
			}
			continue
		}

		// SOS marks start of entropy-coded scan; copy remainder verbatim.
		if marker == 0xDA {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			out.Write(raw[i:])
			break
		}

		if i+2 > len(raw) {
			return nil, nil, fmt.Errorf("%w: truncated JPEG segment length", errMalformedImage)
		}
		segLen := int(binary.BigEndian.Uint16(raw[i : i+2]))
		if segLen < 2 || i+segLen > len(raw) {
			return nil, nil, fmt.Errorf("%w: invalid JPEG segment length %d", errMalformedImage, segLen)
		}
		payload := raw[i+2 : i+segLen]
		totalSegSize := 2 + segLen

		strip, segInfo, hasGPS := classifyJPEGSegment(marker, payload, totalSegSize)
		if strip {
			rep.RemovedSegments = append(rep.RemovedSegments, segInfo)
			if hasGPS {
				rep.HasGPS = true
				rep.Findings = append(rep.Findings, "Removed GPS location metadata inside EXIF APP1 segment.")
			} else if segInfo.Detail != "" {
				rep.Findings = append(rep.Findings, fmt.Sprintf("Removed %s (%s).", segInfo.Name, segInfo.Detail))
			}
		} else {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			out.Write(raw[i : i+segLen])
		}
		i += segLen
	}

	return out.Bytes(), rep, nil
}

func classifyJPEGSegment(marker byte, payload []byte, totalSize int) (bool, RemovedSegment, bool) {
	switch {
	case marker == 0xE1:
		detail := "EXIF/XMP container"
		hasGPS := false
		if bytes.HasPrefix(payload, []byte("Exif\x00\x00")) {
			detail = "EXIF camera & device metadata"
			hasGPS = detectEXIFGPS(payload[6:])
		} else if bytes.HasPrefix(payload, []byte("http://ns.adobe.com/xap/1.0/\x00")) {
			detail = "Adobe XMP XML packet"
			low := strings.ToLower(string(payload))
			if strings.Contains(low, "gpslatitude") || strings.Contains(low, "gpslongitude") {
				hasGPS = true
			}
		}
		return true, RemovedSegment{Name: "APP1", Category: "EXIF/XMP", Size: totalSize, Detail: detail}, hasGPS

	case marker == 0xE2:
		// Preserve ICC color profiles so skin tones / passport colors stay accurate.
		if bytes.HasPrefix(payload, []byte("ICC_PROFILE\x00")) {
			return false, RemovedSegment{}, false
		}
		return true, RemovedSegment{Name: "APP2", Category: "Extended Metadata", Size: totalSize, Detail: "FPXR / multi-picture segment"}, false

	case marker >= 0xE3 && marker <= 0xEF:
		cat := "Application Metadata"
		detail := fmt.Sprintf("APP%d segment", marker-0xE0)
		if marker == 0xED {
			cat = "IPTC/Photoshop"
			detail = "IPTC / Photoshop IRB tags"
		} else if marker == 0xEC {
			detail = "Picture info / Ducky tag"
		}
		return true, RemovedSegment{Name: fmt.Sprintf("APP%d", marker-0xE0), Category: cat, Size: totalSize, Detail: detail}, false

	case marker == 0xFE:
		return true, RemovedSegment{Name: "COM", Category: "Comment", Size: totalSize, Detail: "Embedded JPEG comment"}, false
	}
	return false, RemovedSegment{}, false
}

// detectEXIFGPS walks the TIFF 0th IFD to detect GPSInfo IFD pointer tag (0x8825)
// or literal GPS strings in the payload.
func detectEXIFGPS(tiff []byte) bool {
	if len(tiff) < 8 {
		return false
	}
	var order binary.ByteOrder
	switch {
	case tiff[0] == 'I' && tiff[1] == 'I':
		order = binary.LittleEndian
	case tiff[0] == 'M' && tiff[1] == 'M':
		order = binary.BigEndian
	default:
		return bytes.Contains(tiff, []byte("GPS"))
	}
	if order.Uint16(tiff[2:4]) != 42 {
		return false
	}
	ifdOffset := int(order.Uint32(tiff[4:8]))
	if ifdOffset < 8 || ifdOffset+2 > len(tiff) {
		return false
	}
	entryCount := int(order.Uint16(tiff[ifdOffset : ifdOffset+2]))
	pos := ifdOffset + 2
	for j := 0; j < entryCount && pos+12 <= len(tiff); j++ {
		tag := order.Uint16(tiff[pos : pos+2])
		if tag == 0x8825 { // GPSInfoIFDPointer
			return true
		}
		pos += 12
	}
	return bytes.Contains(tiff, []byte("GPSLatitude")) || bytes.Contains(tiff, []byte("GPSLongitude"))
}

func scrubPNG(raw []byte) ([]byte, *ScrubReport, error) {
	if len(raw) < 8 || !bytes.Equal(raw[:8], pngSignature) {
		return nil, nil, fmt.Errorf("%w: invalid PNG header", errMalformedImage)
	}
	rep := &ScrubReport{
		Format:          "png",
		RemovedSegments: []RemovedSegment{},
		Findings:        []string{},
	}

	var out bytes.Buffer
	out.Write(pngSignature)

	i := 8
	for i < len(raw) {
		if i+12 > len(raw) {
			return nil, nil, fmt.Errorf("%w: truncated PNG chunk header", errMalformedImage)
		}
		chunkLen := binary.BigEndian.Uint32(raw[i : i+4])
		if uint64(i)+12+uint64(chunkLen) > uint64(len(raw)) {
			return nil, nil, fmt.Errorf("%w: invalid PNG chunk length", errMalformedImage)
		}
		chunkType := string(raw[i+4 : i+8])
		chunkData := raw[i+8 : i+8+int(chunkLen)]
		totalSize := 12 + int(chunkLen)

		switch chunkType {
		case "eXIf", "tEXt", "zTXt", "iTXt", "tIME":
			hasGPS := chunkType == "eXIf" && detectEXIFGPS(chunkData)
			low := strings.ToLower(string(chunkData))
			if strings.Contains(low, "gps") {
				hasGPS = true
			}
			if hasGPS {
				rep.HasGPS = true
				rep.Findings = append(rep.Findings, fmt.Sprintf("Removed PNG %s chunk containing GPS metadata.", chunkType))
			} else {
				rep.Findings = append(rep.Findings, fmt.Sprintf("Removed PNG %s metadata chunk.", chunkType))
			}
			rep.RemovedSegments = append(rep.RemovedSegments, RemovedSegment{
				Name:     chunkType,
				Category: "PNG Metadata",
				Size:     totalSize,
				Detail:   "Embedded text/EXIF/timestamp chunk",
			})
		default:
			out.Write(raw[i : i+totalSize])
		}
		i += totalSize
		if chunkType == "IEND" {
			break
		}
	}
	return out.Bytes(), rep, nil
}
