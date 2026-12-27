package maskid

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/draw"
	"image/png"
	"time"
)

var (
	traceMagic             = [4]byte{'M', 'K', 'I', 'D'}
	errImageTooSmallForLSB = errors.New("image pixel area too small to embed invisible leak trace")
	errNoLeakTraceFound    = errors.New("no valid MaskID LSB leak trace found in PNG")
)

// TracePayload records the hidden recipient tag embedded inside PNG RGB least-significant bits.
type TracePayload struct {
	Recipient string `json:"recipient"`
	Purpose   string `json:"purpose,omitempty"`
	IssuedAt  string `json:"issued_at"`
	TokenID   string `json:"token_id"`
}

// EmbedTracePNG embeds a CRC32-verified recipient fingerprint into RGB pixel LSBs of a PNG
// and outputs a clean PNG free of EXIF/tEXt chunks.
func EmbedTracePNG(rawPNG []byte, recipient, purpose string, now time.Time) ([]byte, *TracePayload, error) {
	decoded, err := png.Decode(bytes.NewReader(rawPNG))
	if err != nil {
		return nil, nil, fmt.Errorf("decode PNG for trace embedding: %w", err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	bounds := decoded.Bounds()
	rgba := image.NewRGBA(bounds)
	draw.Draw(rgba, bounds, decoded, bounds.Min, draw.Src)

	issuedStr := now.UTC().Format(time.RFC3339)
	tokenSum := sha256.Sum256([]byte(recipient + "|" + purpose + "|" + issuedStr))
	payload := TracePayload{
		Recipient: recipient,
		Purpose:   purpose,
		IssuedAt:  issuedStr,
		TokenID:   hex.EncodeToString(tokenSum[:8]),
	}
	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, err
	}

	// Wire packet: [4B magic "MKID"][2B big-endian length][payload][4B CRC32 of payload]
	packet := make([]byte, 4+2+len(jsonBytes)+4)
	copy(packet[0:4], traceMagic[:])
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(jsonBytes)))
	copy(packet[6:6+len(jsonBytes)], jsonBytes)
	binary.BigEndian.PutUint32(packet[6+len(jsonBytes):], crc32.ChecksumIEEE(jsonBytes))

	totalBits := len(packet) * 8
	pixelCount := bounds.Dx() * bounds.Dy()
	capacityBits := pixelCount * 3 // R, G, B LSBs (preserve Alpha channel)
	if totalBits > capacityBits {
		return nil, nil, fmt.Errorf("%w: need %d bits, have %d bits", errImageTooSmallForLSB, totalBits, capacityBits)
	}

	bitIdx := 0
	for y := bounds.Min.Y; y < bounds.Max.Y && bitIdx < totalBits; y++ {
		for x := bounds.Min.X; x < bounds.Max.X && bitIdx < totalBits; x++ {
			off := rgba.PixOffset(x, y)
			for ch := 0; ch < 3 && bitIdx < totalBits; ch++ {
				bytePos := bitIdx / 8
				bitShift := 7 - (bitIdx % 8)
				bit := (packet[bytePos] >> bitShift) & 1
				rgba.Pix[off+ch] = (rgba.Pix[off+ch] & 0xFE) | bit
				bitIdx++
			}
		}
	}

	var out bytes.Buffer
	if err := png.Encode(&out, rgba); err != nil {
		return nil, nil, err
	}
	return out.Bytes(), &payload, nil
}

// VerifyTracePNG extracts and CRC-verifies an embedded MaskID LSB leak trace from a PNG.
func VerifyTracePNG(rawPNG []byte) (*TracePayload, error) {
	decoded, err := png.Decode(bytes.NewReader(rawPNG))
	if err != nil {
		return nil, fmt.Errorf("decode PNG for trace verification: %w", err)
	}
	bounds := decoded.Bounds()
	rgba := image.NewRGBA(bounds)
	draw.Draw(rgba, bounds, decoded, bounds.Min, draw.Src)

	pixelCount := bounds.Dx() * bounds.Dy()
	maxBytes := (pixelCount * 3) / 8
	if maxBytes < 10 {
		return nil, errNoLeakTraceFound
	}

	// Read first 6 header bytes (48 bits) to verify magic and length.
	header, err := readLSBBits(rgba, bounds, 0, 6)
	if err != nil || !bytes.Equal(header[0:4], traceMagic[:]) {
		return nil, errNoLeakTraceFound
	}
	payloadLen := int(binary.BigEndian.Uint16(header[4:6]))
	totalLen := 6 + payloadLen + 4
	if payloadLen == 0 || payloadLen > 8192 || totalLen > maxBytes {
		return nil, errNoLeakTraceFound
	}

	fullPacket, err := readLSBBits(rgba, bounds, 0, totalLen)
	if err != nil {
		return nil, errNoLeakTraceFound
	}
	payloadBytes := fullPacket[6 : 6+payloadLen]
	expectedCRC := binary.BigEndian.Uint32(fullPacket[6+payloadLen:])
	if crc32.ChecksumIEEE(payloadBytes) != expectedCRC {
		return nil, errNoLeakTraceFound
	}

	var payload TracePayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, errNoLeakTraceFound
	}
	return &payload, nil
}

func readLSBBits(rgba *image.RGBA, bounds image.Rectangle, startByte, numBytes int) ([]byte, error) {
	startBit := startByte * 8
	endBit := (startByte + numBytes) * 8
	out := make([]byte, numBytes)

	bitIdx := 0
	for y := bounds.Min.Y; y < bounds.Max.Y && bitIdx < endBit; y++ {
		for x := bounds.Min.X; x < bounds.Max.X && bitIdx < endBit; x++ {
			off := rgba.PixOffset(x, y)
			for ch := 0; ch < 3 && bitIdx < endBit; ch++ {
				if bitIdx >= startBit {
					rel := bitIdx - startBit
					bit := rgba.Pix[off+ch] & 1
					out[rel/8] |= bit << (7 - (rel % 8))
				}
				bitIdx++
			}
		}
	}
	if bitIdx < endBit {
		return nil, errNoLeakTraceFound
	}
	return out, nil
}
