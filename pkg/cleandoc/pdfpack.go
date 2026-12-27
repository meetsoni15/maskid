package cleandoc

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"image/jpeg"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/meetsoni15/maskid/pkg/maskid"
)

// ImagesToPDFOptions configures multi-image clean PDF assembly.
type ImagesToPDFOptions struct {
	PageSize string `json:"page_size"` // "a4" | "fit"
	MaxWidth int    `json:"max_width"` // pixel cap per image (default 1400)
	Quality  int    `json:"quality"`   // JPEG quality 1-100 (default 80)
	TargetKB int    `json:"target_kb"` // total target PDF KB (best-effort)
}

// PDFBuildReport summarizes an assembled multi-page clean PDF.
type PDFBuildReport struct {
	PageCount    int     `json:"page_count"`
	OutputBytes  int     `json:"output_bytes"`
	OutputSHA256 string  `json:"output_sha256"`
	PageSize     string  `json:"page_size"`
	TargetMet    bool    `json:"target_met"`
	InputBytes   int     `json:"input_bytes"`
	SavedPercent float64 `json:"saved_percent"`
}

// PDFCompressOptions configures image/stream compression inside an existing PDF.
type PDFCompressOptions struct {
	MaxImageWidth int  `json:"max_image_width"` // default 1200
	ImageQuality  int  `json:"image_quality"`   // default 72
	StripMetadata bool `json:"strip_metadata"`  // strip /Metadata XMP streams
	DisarmThreats bool `json:"disarm_threats"`  // also neutralize active PDF actions
}

// PDFCompressReport reports compression, metadata stripped, and threats neutralized.
type PDFCompressReport struct {
	OriginalBytes     int     `json:"original_bytes"`
	CompressedBytes   int     `json:"compressed_bytes"`
	SavedPercent      float64 `json:"saved_percent"`
	ImagesReencoded   int     `json:"images_reencoded"`
	StreamsCompressed int     `json:"streams_compressed"`
	MetadataStripped  int     `json:"metadata_stripped"`
	ThreatsDisarmed   int     `json:"threats_disarmed"`
	Mode              string  `json:"mode"` // "repacked_xref" | "preserved_objstm"
	OutputSHA256      string  `json:"output_sha256"`
}

var (
	errNoImagesProvided = errors.New("at least one JPEG or PNG image is required")
	objHeaderRegex      = regexp.MustCompile(`(?m)^(\d+)\s+(\d+)\s+obj\b`)
	lengthKeyRegex      = regexp.MustCompile(`/Length\s+\d+`)
	widthKeyRegex       = regexp.MustCompile(`/Width\s+\d+`)
	heightKeyRegex      = regexp.MustCompile(`/Height\s+\d+`)
	rootRefRegex        = regexp.MustCompile(`/Root\s+\d+\s+\d+\s+R`)
)

// ImagesToPDF scrubs EXIF/GPS, compresses/resizes each image cleanly, and builds
// an action-free, standards-compliant PDF 1.4 document in pure Go.
func ImagesToPDF(images [][]byte, opts ImagesToPDFOptions) ([]byte, *PDFBuildReport, error) {
	if len(images) == 0 {
		return nil, nil, errNoImagesProvided
	}
	maxW := opts.MaxWidth
	if maxW <= 0 {
		maxW = 1400
	}
	q := opts.Quality
	if q <= 0 || q > 100 {
		q = 80
	}
	pageSize := strings.ToLower(strings.TrimSpace(opts.PageSize))
	if pageSize != "a4" {
		pageSize = "fit"
	}

	perImageKB := 0
	if opts.TargetKB > 0 {
		perImageKB = (opts.TargetKB - 2) / len(images)
		if perImageKB < 8 {
			perImageKB = 8
		}
	}

	inputTotal := 0
	type pageImage struct {
		jpegBytes []byte
		w         int
		h         int
	}
	pages := make([]pageImage, 0, len(images))
	for _, raw := range images {
		inputTotal += len(raw)
		compressed, rep, err := maskid.ScrubAndCompressImage(raw, maskid.ResizeOptions{
			MaxWidth:   maxW,
			Quality:    q,
			TargetKB:   perImageKB,
			OutputMime: "image/jpeg",
		})
		if err != nil {
			return nil, nil, fmt.Errorf("process image: %w", err)
		}
		pages = append(pages, pageImage{jpegBytes: compressed, w: rep.OutputWidth, h: rep.OutputHeight})
	}

	// Build objects: 1=Catalog, 2=Pages, then for each page i: (3+3i)=Page, (4+3i)=Content, (5+3i)=ImageXObject
	objects := make([][]byte, 2+3*len(pages))
	var kids strings.Builder
	for i := range pages {
		if i > 0 {
			kids.WriteByte(' ')
		}
		kids.WriteString(fmt.Sprintf("%d 0 R", 3+3*i))
	}
	objects[0] = []byte("<< /Type /Catalog /Pages 2 0 R >>")
	objects[1] = []byte(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids.String(), len(pages)))

	for i, pg := range pages {
		pageObjID := 3 + 3*i
		contentObjID := 4 + 3*i
		imgObjID := 5 + 3*i

		var boxW, boxH, drawW, drawH, offX, offY float64
		if pageSize == "a4" {
			boxW, boxH = 595.0, 842.0
			margin := 24.0
			availW, availH := boxW-2*margin, boxH-2*margin
			scale := math.Min(availW/float64(pg.w), availH/float64(pg.h))
			drawW = float64(pg.w) * scale
			drawH = float64(pg.h) * scale
			offX = (boxW - drawW) / 2.0
			offY = (boxH - drawH) / 2.0
		} else {
			boxW, boxH = float64(pg.w), float64(pg.h)
			drawW, drawH = boxW, boxH
		}

		objects[pageObjID-1] = []byte(fmt.Sprintf(
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /XObject << /Im0 %d 0 R >> >> /Contents %d 0 R >>",
			boxW, boxH, imgObjID, contentObjID,
		))

		content := fmt.Sprintf("q\n%.2f 0 0 %.2f %.2f %.2f cm\n/Im0 Do\nQ\n", drawW, drawH, offX, offY)
		var contentObj bytes.Buffer
		fmt.Fprintf(&contentObj, "<< /Length %d >>\nstream\n%sendstream", len(content), content)
		objects[contentObjID-1] = contentObj.Bytes()

		var imgObj bytes.Buffer
		fmt.Fprintf(&imgObj, "<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n",
			pg.w, pg.h, len(pg.jpegBytes))
		imgObj.Write(pg.jpegBytes)
		imgObj.WriteString("\nendstream")
		objects[imgObjID-1] = imgObj.Bytes()
	}

	pdfBytes := assembleClassicPDF(objects, "1 0 R")
	saved := 0.0
	if inputTotal > 0 {
		saved = math.Round((float64(inputTotal-len(pdfBytes))/float64(inputTotal))*1000) / 10
	}
	return pdfBytes, &PDFBuildReport{
		PageCount:    len(pages),
		OutputBytes:  len(pdfBytes),
		OutputSHA256: sha256HexBytes(pdfBytes),
		PageSize:     pageSize,
		TargetMet:    opts.TargetKB <= 0 || len(pdfBytes) <= opts.TargetKB*1024,
		InputBytes:   inputTotal,
		SavedPercent: saved,
	}, nil
}

// CompressAndCleanPDF optionally disarms active PDF actions, re-encodes embedded
// /DCTDecode JPEG images at smaller dimensions/quality, compresses uncompressed
// non-image streams with zlib (/FlateDecode), strips /Metadata XMP bloat, and
// rebuilds a valid cross-reference table when the PDF does not rely on /ObjStm.
func CompressAndCleanPDF(raw []byte, opts PDFCompressOptions) ([]byte, *PDFCompressReport, error) {
	working := raw
	threatsDisarmed := 0
	if opts.DisarmThreats {
		disarmed, disRep, err := InspectAndDisarmPDF(raw, PDFOptions{NeutralizeURIs: false})
		if err != nil {
			return nil, nil, err
		}
		working = disarmed
		for _, f := range disRep.Findings {
			if f.Disarmed {
				threatsDisarmed += f.Count
			}
		}
	} else {
		headerLimit := len(raw)
		if headerLimit > 1024 {
			headerLimit = 1024
		}
		if !bytes.Contains(raw[:headerLimit], []byte("%PDF-")) {
			return nil, nil, errInvalidPDF
		}
	}

	maxW := opts.MaxImageWidth
	if maxW <= 0 {
		maxW = 1200
	}
	q := opts.ImageQuality
	if q <= 0 || q > 100 {
		q = 72
	}

	// PDF 1.5+ files using /ObjStm pack objects inside compressed streams; don't rebuild their xref blindly.
	if bytes.Contains(working, []byte("/ObjStm")) || bytes.Contains(working, []byte("/Type /XRef")) {
		return working, &PDFCompressReport{
			OriginalBytes:   len(raw),
			CompressedBytes: len(working),
			SavedPercent:    calcSaved(len(raw), len(working)),
			ThreatsDisarmed: threatsDisarmed,
			Mode:            "preserved_objstm",
			OutputSHA256:    sha256HexBytes(working),
		}, nil
	}

	rootMatch := rootRefRegex.Find(working)
	rootRef := "1 0 R"
	if len(rootMatch) > 0 {
		rootRef = strings.TrimSpace(strings.TrimPrefix(string(rootMatch), "/Root"))
	}

	locs := objHeaderRegex.FindAllSubmatchIndex(working, -1)
	if len(locs) == 0 {
		return working, &PDFCompressReport{
			OriginalBytes:   len(raw),
			CompressedBytes: len(working),
			SavedPercent:    calcSaved(len(raw), len(working)),
			ThreatsDisarmed: threatsDisarmed,
			Mode:            "repacked_xref",
			OutputSHA256:    sha256HexBytes(working),
		}, nil
	}

	type parsedObj struct {
		num  int
		gen  int
		body []byte
	}
	var parsed []parsedObj
	maxObjNum := 0
	imgCount, streamCompCount, metaCount := 0, 0, 0

	for idx, loc := range locs {
		objNum, _ := strconv.Atoi(string(working[loc[2]:loc[3]]))
		genNum, _ := strconv.Atoi(string(working[loc[4]:loc[5]]))
		bodyStart := loc[1]
		endIdx := bytes.Index(working[bodyStart:], []byte("endobj"))
		if endIdx < 0 {
			continue
		}
		if idx+1 < len(locs) && bodyStart+endIdx > locs[idx+1][0] {
			continue
		}
		body := bytes.TrimSpace(working[bodyStart : bodyStart+endIdx])

		newBody, didImg, didZlib, didMeta := optimizePDFObject(body, maxW, q, opts.StripMetadata)
		if didImg {
			imgCount++
		}
		if didZlib {
			streamCompCount++
		}
		if didMeta {
			metaCount++
		}

		parsed = append(parsed, parsedObj{num: objNum, gen: genNum, body: newBody})
		if objNum > maxObjNum {
			maxObjNum = objNum
		}
	}

	if len(parsed) == 0 {
		return working, &PDFCompressReport{
			OriginalBytes:   len(raw),
			CompressedBytes: len(working),
			SavedPercent:    calcSaved(len(raw), len(working)),
			ThreatsDisarmed: threatsDisarmed,
			Mode:            "repacked_xref",
			OutputSHA256:    sha256HexBytes(working),
		}, nil
	}

	// Assemble numbered object table cleanly preserving original object IDs.
	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xff\xff\xff\xff\n")
	offsets := make(map[int]int, len(parsed))
	for _, po := range parsed {
		offsets[po.num] = out.Len()
		fmt.Fprintf(&out, "%d %d obj\n", po.num, po.gen)
		out.Write(po.body)
		out.WriteString("\nendobj\n")
	}

	xrefOffset := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n", maxObjNum+1)
	out.WriteString("0000000000 65535 f \n")
	for n := 1; n <= maxObjNum; n++ {
		if off, ok := offsets[n]; ok {
			fmt.Fprintf(&out, "%010d 00000 n \n", off)
		} else {
			out.WriteString("0000000000 65535 f \n")
		}
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root %s >>\nstartxref\n%d\n%%%%EOF\n",
		maxObjNum+1, rootRef, xrefOffset)

	result := out.Bytes()
	// Keep smaller of disarmed vs repacked if already heavily compressed, unless metadata stripped.
	if len(result) > len(working) && metaCount == 0 && imgCount == 0 {
		result = working
	}
	return result, &PDFCompressReport{
		OriginalBytes:     len(raw),
		CompressedBytes:   len(result),
		SavedPercent:      calcSaved(len(raw), len(result)),
		ImagesReencoded:   imgCount,
		StreamsCompressed: streamCompCount,
		MetadataStripped:  metaCount,
		ThreatsDisarmed:   threatsDisarmed,
		Mode:              "repacked_xref",
		OutputSHA256:      sha256HexBytes(result),
	}, nil
}

func optimizePDFObject(body []byte, maxW, quality int, stripMeta bool) ([]byte, bool, bool, bool) {
	streamMarker := []byte("stream")
	sIdx := bytes.Index(body, streamMarker)
	if sIdx < 0 {
		return body, false, false, false
	}
	dict := body[:sIdx]
	afterStream := sIdx + len(streamMarker)
	if afterStream < len(body) && body[afterStream] == '\r' {
		afterStream++
	}
	if afterStream < len(body) && body[afterStream] == '\n' {
		afterStream++
	}
	eIdx := bytes.LastIndex(body, []byte("endstream"))
	if eIdx < afterStream {
		return body, false, false, false
	}
	streamData := bytes.TrimSuffix(bytes.TrimSuffix(body[afterStream:eIdx], []byte("\n")), []byte("\r"))

	if stripMeta && bytes.Contains(dict, []byte("/Type /Metadata")) && bytes.Contains(dict, []byte("/Subtype /XML")) {
		emptyMeta := []byte("<?xpacket begin='' id='W5M0MpCehiHzreSzNTczkc9d'?><x:xmpmeta xmlns:x='adobe:ns:meta/'/><?xpacket end='r'?>")
		newDict := replaceDictLength(dict, len(emptyMeta))
		return wrapPDFStream(newDict, emptyMeta), false, false, true
	}

	if bytes.Contains(dict, []byte("/Subtype /Image")) && bytes.Contains(dict, []byte("/Filter /DCTDecode")) {
		if _, err := jpeg.DecodeConfig(bytes.NewReader(streamData)); err == nil {
			reenc, rep, err := maskid.ScrubAndCompressImage(streamData, maskid.ResizeOptions{
				MaxWidth:   maxW,
				Quality:    quality,
				OutputMime: "image/jpeg",
			})
			if err == nil && len(reenc) < len(streamData) {
				newDict := replaceDictLength(dict, len(reenc))
				newDict = widthKeyRegex.ReplaceAll(newDict, []byte(fmt.Sprintf("/Width %d", rep.OutputWidth)))
				newDict = heightKeyRegex.ReplaceAll(newDict, []byte(fmt.Sprintf("/Height %d", rep.OutputHeight)))
				return wrapPDFStream(newDict, reenc), true, false, false
			}
		}
		return body, false, false, false
	}

	if !bytes.Contains(dict, []byte("/Filter")) && len(streamData) > 128 && lengthKeyRegex.Match(dict) {
		var zbuf bytes.Buffer
		zw, err := zlib.NewWriterLevel(&zbuf, zlib.BestCompression)
		if err == nil {
			_, _ = zw.Write(streamData)
			_ = zw.Close()
			if zbuf.Len() < len(streamData) {
				newDict := replaceDictLength(dict, zbuf.Len())
				newDict = bytes.Replace(newDict, []byte(">>"), []byte(" /Filter /FlateDecode >>"), 1)
				return wrapPDFStream(newDict, zbuf.Bytes()), false, true, false
			}
		}
	}

	return body, false, false, false
}

func replaceDictLength(dict []byte, newLen int) []byte {
	return lengthKeyRegex.ReplaceAll(dict, []byte(fmt.Sprintf("/Length %d", newLen)))
}

func wrapPDFStream(dict, stream []byte) []byte {
	var b bytes.Buffer
	b.Write(bytes.TrimSpace(dict))
	b.WriteString("\nstream\n")
	b.Write(stream)
	b.WriteString("\nendstream")
	return b.Bytes()
}

func assembleClassicPDF(objects [][]byte, rootRef string) []byte {
	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xff\xff\xff\xff\n")
	offsets := make([]int, len(objects))
	for i, obj := range objects {
		offsets[i] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n", i+1)
		out.Write(obj)
		out.WriteString("\nendobj\n")
	}
	xrefOff := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n", len(objects)+1)
	out.WriteString("0000000000 65535 f \n")
	for _, off := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root %s >>\nstartxref\n%d\n%%%%EOF\n",
		len(objects)+1, rootRef, xrefOff)
	return out.Bytes()
}

func calcSaved(orig, now int) float64 {
	if orig <= 0 {
		return 0
	}
	return math.Round((float64(orig-now)/float64(orig))*1000) / 10
}
