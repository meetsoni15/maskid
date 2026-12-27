package maskid

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func buildTestJPEGWithEXIFAndGPS() []byte {
	var b bytes.Buffer
	b.Write([]byte{0xFF, 0xD8}) // SOI

	// Build minimal TIFF payload inside APP1 containing GPSInfo tag 0x8825
	var tiff bytes.Buffer
	tiff.WriteString("II")
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(42))
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(8))
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(1))      // 1 IFD entry
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(0x8825)) // GPSInfoIFDPointer
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(4))      // LONG
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(1))
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(26))

	app1 := append([]byte("Exif\x00\x00"), tiff.Bytes()...)
	b.Write([]byte{0xFF, 0xE1})
	_ = binary.Write(&b, binary.BigEndian, uint16(2+len(app1)))
	b.Write(app1)

	// Comment marker (COM)
	com := []byte("Shot on Private Phone")
	b.Write([]byte{0xFF, 0xFE})
	_ = binary.Write(&b, binary.BigEndian, uint16(2+len(com)))
	b.Write(com)

	// Preserve ICC_PROFILE inside APP2
	icc := append([]byte("ICC_PROFILE\x00"), []byte{1, 2, 3, 4}...)
	b.Write([]byte{0xFF, 0xE2})
	_ = binary.Write(&b, binary.BigEndian, uint16(2+len(icc)))
	b.Write(icc)

	// Minimal SOS + entropy payload + EOI
	b.Write([]byte{0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00})
	b.Write([]byte{0x12, 0x34, 0x56, 0x78})
	b.Write([]byte{0xFF, 0xD9})
	return b.Bytes()
}

func TestScrubJPEGStripsEXIFGPSAndPreservesICC(t *testing.T) {
	raw := buildTestJPEGWithEXIFAndGPS()
	cleaned, rep, err := ScrubImage(raw)
	if err != nil {
		t.Fatalf("ScrubImage(JPEG) failed: %v", err)
	}
	if rep.Format != "jpeg" {
		t.Fatalf("expected format jpeg, got %q", rep.Format)
	}
	if !rep.HasGPS {
		t.Fatal("expected HasGPS=true for APP1 with 0x8825 GPS tag")
	}
	if len(rep.RemovedSegments) != 2 {
		t.Fatalf("expected 2 removed segments (APP1, COM), got %d", len(rep.RemovedSegments))
	}
	if !rep.CleanVerified {
		t.Fatal("expected CleanVerified=true after scrub")
	}
	if !bytes.Contains(cleaned, []byte("ICC_PROFILE")) {
		t.Fatal("expected ICC_PROFILE APP2 to be preserved")
	}
	if bytes.Contains(cleaned, []byte("Exif\x00\x00")) || bytes.Contains(cleaned, []byte("Private Phone")) {
		t.Fatal("expected EXIF and COM metadata bytes to be absent from cleaned output")
	}
}

func TestScrubPNGStripsTextAndEXIFChunksAndDecodesCleanly(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	img.Set(1, 1, color.RGBA{R: 120, G: 200, B: 80, A: 255})
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatal(err)
	}
	base := pngBuf.Bytes()

	// Inject a tEXt chunk right before IEND (last 12 bytes).
	textPayload := []byte("Comment\x00GPSLatitude=37.7749,Software=SecretScanner")
	var injected bytes.Buffer
	injected.Write(base[:len(base)-12])
	_ = binary.Write(&injected, binary.BigEndian, uint32(len(textPayload)))
	injected.WriteString("tEXt")
	injected.Write(textPayload)
	_ = binary.Write(&injected, binary.BigEndian, uint32(0x12345678)) // dummy CRC ignored by scrubber
	injected.Write(base[len(base)-12:])

	cleaned, rep, err := ScrubImage(injected.Bytes())
	if err != nil {
		t.Fatalf("ScrubImage(PNG) failed: %v", err)
	}
	if rep.Format != "png" {
		t.Fatalf("expected format png, got %q", rep.Format)
	}
	if !rep.HasGPS || !rep.CleanVerified {
		t.Fatalf("expected HasGPS=true and CleanVerified=true, got %+v", rep)
	}
	if bytes.Contains(cleaned, []byte("SecretScanner")) {
		t.Fatal("expected tEXt chunk contents to be removed")
	}
	decoded, err := png.Decode(bytes.NewReader(cleaned))
	if err != nil {
		t.Fatalf("cleaned PNG failed stdlib png.Decode: %v", err)
	}
	if decoded.Bounds().Dx() != 16 {
		t.Fatalf("unexpected decoded PNG dimensions: %v", decoded.Bounds())
	}
}
