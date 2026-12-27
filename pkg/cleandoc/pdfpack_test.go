package cleandoc

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

func makeTestPNG(w, h int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x % 256), G: uint8(y % 256), B: 140, A: 255})
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

func makeTestJPEG(w, h, q int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8((x * 3) % 256), G: uint8((y * 5) % 256), B: 90, A: 255})
		}
	}
	var b bytes.Buffer
	_ = jpeg.Encode(&b, img, &jpeg.Options{Quality: q})
	return b.Bytes()
}

func TestImagesToPDFBuildsMultiPageCleanPDF(t *testing.T) {
	img1 := makeTestPNG(400, 300)
	img2 := makeTestJPEG(500, 350, 95)

	pdfBytes, rep, err := ImagesToPDF([][]byte{img1, img2}, ImagesToPDFOptions{
		PageSize: "a4",
		MaxWidth: 300,
		Quality:  75,
	})
	if err != nil {
		t.Fatalf("ImagesToPDF failed: %v", err)
	}
	if rep.PageCount != 2 || !bytes.HasPrefix(pdfBytes, []byte("%PDF-1.4")) {
		t.Fatalf("unexpected PDF build report: %+v", rep)
	}
	if !bytes.Contains(pdfBytes, []byte("/Count 2")) || !bytes.Contains(pdfBytes, []byte("startxref")) {
		t.Fatal("generated PDF missing page count or xref table")
	}
	_, cdrRep, err := InspectAndDisarmPDF(pdfBytes, PDFOptions{})
	if err != nil || cdrRep.RiskLevel != "clean" {
		t.Fatalf("generated PDF failed cleanliness check: err=%v rep=%+v", err, cdrRep)
	}
}

func TestCompressAndCleanPDFReencodesEmbeddedJPEGAndStripsXMP(t *testing.T) {
	bigJPG := makeTestJPEG(800, 600, 98)
	xmp := strings.Repeat("<!-- verbose adobe xmp padding metadata -->", 40)

	objects := [][]byte{
		[]byte("<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R >>"),
		[]byte("<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
		[]byte("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 800 600] /Resources << /XObject << /Im0 5 0 R >> >> >>"),
		[]byte(fmt.Sprintf("<< /Type /Metadata /Subtype /XML /Length %d >>\nstream\n%s\nendstream", len(xmp), xmp)),
		append(append([]byte(fmt.Sprintf("<< /Type /XObject /Subtype /Image /Width 800 /Height 600 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n", len(bigJPG))), bigJPG...), []byte("\nendstream")...),
	}
	inputPDF := assembleClassicPDF(objects, "1 0 R")

	compressed, rep, err := CompressAndCleanPDF(inputPDF, PDFCompressOptions{
		MaxImageWidth: 300,
		ImageQuality:  60,
		StripMetadata: true,
		DisarmThreats: true,
	})
	if err != nil {
		t.Fatalf("CompressAndCleanPDF failed: %v", err)
	}
	if rep.ImagesReencoded != 1 || rep.MetadataStripped != 1 {
		t.Fatalf("expected 1 image reencoded and 1 XMP stripped, got %+v", rep)
	}
	if len(compressed) >= len(inputPDF) {
		t.Fatalf("expected compressed PDF (%d) < input PDF (%d)", len(compressed), len(inputPDF))
	}
	if !bytes.Contains(compressed, []byte("startxref")) {
		t.Fatal("compressed PDF missing startxref")
	}
}
