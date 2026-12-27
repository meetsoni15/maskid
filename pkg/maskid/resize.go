package maskid

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math"
)

// ResizeOptions controls image dimension caps, quality, and optional target file size.
type ResizeOptions struct {
	MaxWidth   int    `json:"max_width"`
	MaxHeight  int    `json:"max_height"`
	Quality    int    `json:"quality"`     // 1-100 for JPEG (default 82)
	TargetKB   int    `json:"target_kb"`   // >0 runs binary/step search to fit under TargetKB
	OutputMime string `json:"output_mime"` // "image/jpeg" or "image/png" (defaults to jpeg when TargetKB > 0)
}

// ResizeReport details original vs optimized dimensions and byte reduction.
type ResizeReport struct {
	OriginalWidth  int     `json:"original_width"`
	OriginalHeight int     `json:"original_height"`
	OutputWidth    int     `json:"output_width"`
	OutputHeight   int     `json:"output_height"`
	OriginalBytes  int     `json:"original_bytes"`
	OutputBytes    int     `json:"output_bytes"`
	SavedPercent   float64 `json:"saved_percent"`
	AppliedQuality int     `json:"applied_quality"`
	OutputFormat   string  `json:"output_format"`
	TargetMet      bool    `json:"target_met"`
	EXIFStripped   bool    `json:"exif_stripped"`
}

// ScaleRGBA performs bilinear downscaling/resizing on any image.Image without external dependencies.
func ScaleRGBA(src image.Image, newW, newH int) *image.RGBA {
	sb := src.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	if newW <= 0 || newH <= 0 || (newW == sw && newH == sh) {
		out := image.NewRGBA(image.Rect(0, 0, sw, sh))
		for y := 0; y < sh; y++ {
			for x := 0; x < sw; x++ {
				out.Set(x, y, src.At(sb.Min.X+x, sb.Min.Y+y))
			}
		}
		return out
	}

	dst := image.NewRGBA(image.Rect(0, 0, newW, newH))
	xRatio := float64(sw) / float64(newW)
	yRatio := float64(sh) / float64(newH)

	for y := 0; y < newH; y++ {
		sy := (float64(y)+0.5)*yRatio - 0.5
		if sy < 0 {
			sy = 0
		}
		y0 := int(math.Floor(sy))
		y1 := y0 + 1
		if y1 >= sh {
			y1 = sh - 1
		}
		fy := sy - float64(y0)

		for x := 0; x < newW; x++ {
			sx := (float64(x)+0.5)*xRatio - 0.5
			if sx < 0 {
				sx = 0
			}
			x0 := int(math.Floor(sx))
			x1 := x0 + 1
			if x1 >= sw {
				x1 = sw - 1
			}
			fx := sx - float64(x0)

			c00 := color.RGBAModel.Convert(src.At(sb.Min.X+x0, sb.Min.Y+y0)).(color.RGBA)
			c10 := color.RGBAModel.Convert(src.At(sb.Min.X+x1, sb.Min.Y+y0)).(color.RGBA)
			c01 := color.RGBAModel.Convert(src.At(sb.Min.X+x0, sb.Min.Y+y1)).(color.RGBA)
			c11 := color.RGBAModel.Convert(src.At(sb.Min.X+x1, sb.Min.Y+y1)).(color.RGBA)

			dst.SetRGBA(x, y, color.RGBA{
				R: bilerpByte(c00.R, c10.R, c01.R, c11.R, fx, fy),
				G: bilerpByte(c00.G, c10.G, c01.G, c11.G, fx, fy),
				B: bilerpByte(c00.B, c10.B, c01.B, c11.B, fx, fy),
				A: bilerpByte(c00.A, c10.A, c01.A, c11.A, fx, fy),
			})
		}
	}
	return dst
}

func bilerpByte(c00, c10, c01, c11 uint8, fx, fy float64) uint8 {
	top := float64(c00)*(1-fx) + float64(c10)*fx
	bot := float64(c01)*(1-fx) + float64(c11)*fx
	val := math.Round(top*(1-fy) + bot*fy)
	if val < 0 {
		return 0
	}
	if val > 255 {
		return 255
	}
	return uint8(val)
}

func fitDimensions(w, h, maxW, maxH int) (int, int) {
	if w <= 0 || h <= 0 {
		return w, h
	}
	scale := 1.0
	if maxW > 0 && w > maxW {
		scale = math.Min(scale, float64(maxW)/float64(w))
	}
	if maxH > 0 && h > maxH {
		scale = math.Min(scale, float64(maxH)/float64(h))
	}
	nw := int(math.Round(float64(w) * scale))
	nh := int(math.Round(float64(h) * scale))
	if nw < 1 {
		nw = 1
	}
	if nh < 1 {
		nh = 1
	}
	return nw, nh
}

// ScrubAndCompressImage decodes JPEG/PNG pixels (inherently stripping EXIF/GPS/XMP),
// downscales to MaxWidth/MaxHeight, and optionally hits TargetKB via quality + scale search.
func ScrubAndCompressImage(raw []byte, opts ResizeOptions) ([]byte, *ResizeReport, error) {
	img, srcFmt, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, err
	}
	sb := img.Bounds()
	origW, origH := sb.Dx(), sb.Dy()

	targetFormat := srcFmt
	if opts.OutputMime == "image/jpeg" || (opts.OutputMime == "" && opts.TargetKB > 0) {
		targetFormat = "jpeg"
	} else if opts.OutputMime == "image/png" {
		targetFormat = "png"
	}

	quality := opts.Quality
	if quality <= 0 || quality > 100 {
		quality = 82
	}

	curW, curH := fitDimensions(origW, origH, opts.MaxWidth, opts.MaxHeight)
	var outBytes []byte
	appliedQ := quality

	if targetFormat == "png" {
		scaled := ScaleRGBA(img, curW, curH)
		outBytes, err = encodePNGBytes(scaled)
		if err != nil {
			return nil, nil, err
		}
		if opts.TargetKB > 0 {
			maxBytes := opts.TargetKB * 1024
			for attempt := 0; attempt < 5 && len(outBytes) > maxBytes && curW > 64 && curH > 64; attempt++ {
				curW = int(math.Round(float64(curW) * 0.78))
				curH = int(math.Round(float64(curH) * 0.78))
				scaled = ScaleRGBA(img, curW, curH)
				outBytes, err = encodePNGBytes(scaled)
				if err != nil {
					return nil, nil, err
				}
			}
		}
	} else {
		// JPEG: binary-search quality first, then proportionally downscale if TargetKB still exceeded.
		targetFormat = "jpeg"
		maxBytes := opts.TargetKB * 1024
		scaled := ScaleRGBA(img, curW, curH)

		if opts.TargetKB <= 0 {
			outBytes, err = encodeJPEGBytes(scaled, quality)
			if err != nil {
				return nil, nil, err
			}
		} else {
			for scaleStep := 0; scaleStep < 5; scaleStep++ {
				bestBytes, bestQ, fit, err := searchJPEGQuality(scaled, maxBytes, quality)
				if err != nil {
					return nil, nil, err
				}
				outBytes = bestBytes
				appliedQ = bestQ
				if fit || curW <= 96 || curH <= 96 {
					break
				}
				curW = int(math.Round(float64(curW) * 0.8))
				curH = int(math.Round(float64(curH) * 0.8))
				scaled = ScaleRGBA(img, curW, curH)
			}
		}
	}

	targetMet := opts.TargetKB <= 0 || len(outBytes) <= opts.TargetKB*1024
	saved := 0.0
	if len(raw) > 0 {
		saved = math.Round((float64(len(raw)-len(outBytes))/float64(len(raw)))*1000) / 10
	}

	return outBytes, &ResizeReport{
		OriginalWidth:  origW,
		OriginalHeight: origH,
		OutputWidth:    curW,
		OutputHeight:   curH,
		OriginalBytes:  len(raw),
		OutputBytes:    len(outBytes),
		SavedPercent:   saved,
		AppliedQuality: appliedQ,
		OutputFormat:   targetFormat,
		TargetMet:      targetMet,
		EXIFStripped:   true,
	}, nil
}

func searchJPEGQuality(img image.Image, maxBytes, maxQ int) ([]byte, int, bool, error) {
	lowQ, highQ := 25, maxQ
	if highQ < lowQ {
		lowQ = 10
	}
	var bestBytes []byte
	bestQ := lowQ

	for lowQ <= highQ {
		mid := (lowQ + highQ) / 2
		buf, err := encodeJPEGBytes(img, mid)
		if err != nil {
			return nil, 0, false, err
		}
		if len(buf) <= maxBytes {
			bestBytes = buf
			bestQ = mid
			lowQ = mid + 1
		} else {
			if bestBytes == nil || len(buf) < len(bestBytes) {
				bestBytes = buf
				bestQ = mid
			}
			highQ = mid - 1
		}
	}
	return bestBytes, bestQ, len(bestBytes) <= maxBytes, nil
}

func encodeJPEGBytes(img image.Image, q int) ([]byte, error) {
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: q}); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func encodePNGBytes(img image.Image) ([]byte, error) {
	var b bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&b, img); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
