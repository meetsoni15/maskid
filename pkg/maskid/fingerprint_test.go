package maskid

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
	"time"
)

func TestEmbedAndVerifyLeakTracePNG(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			img.Set(x, y, color.RGBA{R: uint8((x * 4) % 256), G: uint8((y * 4) % 256), B: 180, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}

	ts := time.Date(2026, 12, 27, 11, 45, 0, 0, time.UTC)
	tracedPNG, embedded, err := EmbedTracePNG(buf.Bytes(), "skyline-realty@example.com", "Apartment Lease KYC", ts)
	if err != nil {
		t.Fatalf("EmbedTracePNG failed: %v", err)
	}
	if embedded.Recipient != "skyline-realty@example.com" || embedded.TokenID == "" {
		t.Fatalf("unexpected embedded payload: %+v", embedded)
	}

	verified, err := VerifyTracePNG(tracedPNG)
	if err != nil {
		t.Fatalf("VerifyTracePNG failed: %v", err)
	}
	if verified.Recipient != embedded.Recipient || verified.TokenID != embedded.TokenID || verified.Purpose != embedded.Purpose {
		t.Fatalf("mismatch between embedded (%+v) and verified (%+v)", embedded, verified)
	}
}

func TestVerifyTraceReturnsErrorOnUntracedPNG(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	if _, err := VerifyTracePNG(buf.Bytes()); err == nil {
		t.Fatal("expected error for PNG without MaskID trace")
	}
}
