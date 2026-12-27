package maskid

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func buildNoisyTestPNG(w, h int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{
				R: uint8((x*7 + y*13) % 256),
				G: uint8((x*11 + y*3) % 256),
				B: uint8((x*5 + y*17) % 256),
				A: 255,
			})
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

func TestScrubAndCompressImageDownscalesAndHitsTargetKB(t *testing.T) {
	raw := buildNoisyTestPNG(640, 480)
	out, rep, err := ScrubAndCompressImage(raw, ResizeOptions{
		MaxWidth:   320,
		TargetKB:   12,
		OutputMime: "image/jpeg",
	})
	if err != nil {
		t.Fatalf("ScrubAndCompressImage failed: %v", err)
	}
	if rep.OutputWidth > 320 || rep.OutputHeight > 240 || rep.OutputWidth <= 0 {
		t.Fatalf("expected downscaled dimensions <= 320x240, got %dx%d", rep.OutputWidth, rep.OutputHeight)
	}
	if !rep.TargetMet || len(out) > 12*1024 {
		t.Fatalf("expected output <= 12 KB, got %d bytes (TargetMet=%v)", len(out), rep.TargetMet)
	}
	if rep.OutputFormat != "jpeg" || !rep.EXIFStripped {
		t.Fatalf("unexpected report fields: %+v", rep)
	}
}

func TestScrubAndCompressImageExactMaxWidthWithoutTargetKB(t *testing.T) {
	raw := buildNoisyTestPNG(640, 480)
	_, rep, err := ScrubAndCompressImage(raw, ResizeOptions{
		MaxWidth:   320,
		Quality:    80,
		OutputMime: "image/jpeg",
	})
	if err != nil {
		t.Fatalf("ScrubAndCompressImage failed: %v", err)
	}
	if rep.OutputWidth != 320 || rep.OutputHeight != 240 {
		t.Fatalf("expected exact 320x240 output, got %dx%d", rep.OutputWidth, rep.OutputHeight)
	}
}
