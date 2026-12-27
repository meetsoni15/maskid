//go:build js && wasm

package main

import (
	"encoding/json"
	"syscall/js"
	"time"

	"github.com/meetsoni15/maskid/pkg/cleandoc"
	"github.com/meetsoni15/maskid/pkg/maskid"
)

const version = "0.1.0"

func main() {
	global := js.Global()
	global.Set("maskidVersion", js.FuncOf(func(this js.Value, args []js.Value) any {
		return version
	}))
	global.Set("maskidScrubImage", js.FuncOf(jsScrubImage))
	global.Set("maskidInspectDisarmPDF", js.FuncOf(jsInspectDisarmPDF))
	global.Set("maskidSanitizeSVG", js.FuncOf(jsSanitizeSVG))
	global.Set("maskidEmbedTracePNG", js.FuncOf(jsEmbedTracePNG))
	global.Set("maskidVerifyTracePNG", js.FuncOf(jsVerifyTracePNG))

	select {}
}

func readUint8Array(val js.Value) []byte {
	length := val.Get("length").Int()
	buf := make([]byte, length)
	js.CopyBytesToGo(buf, val)
	return buf
}

func toUint8Array(b []byte) js.Value {
	arr := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(arr, b)
	return arr
}

func makeErrorResult(err error) map[string]any {
	return map[string]any{
		"ok":    false,
		"error": err.Error(),
	}
}

func jsScrubImage(this js.Value, args []js.Value) any {
	if len(args) < 1 {
		return map[string]any{"ok": false, "error": "missing Uint8Array argument"}
	}
	cleaned, rep, err := maskid.ScrubImage(readUint8Array(args[0]))
	if err != nil {
		return makeErrorResult(err)
	}
	repJSON, _ := json.Marshal(rep)
	return map[string]any{
		"ok":     true,
		"report": string(repJSON),
		"data":   toUint8Array(cleaned),
	}
}

func jsInspectDisarmPDF(this js.Value, args []js.Value) any {
	if len(args) < 1 {
		return map[string]any{"ok": false, "error": "missing Uint8Array argument"}
	}
	neutralizeURIs := true
	if len(args) >= 2 && args[1].Type() == js.TypeBoolean {
		neutralizeURIs = args[1].Bool()
	}
	cleaned, rep, err := cleandoc.InspectAndDisarmPDF(readUint8Array(args[0]), cleandoc.PDFOptions{
		NeutralizeURIs: neutralizeURIs,
	})
	if err != nil {
		return makeErrorResult(err)
	}
	repJSON, _ := json.Marshal(rep)
	return map[string]any{
		"ok":     true,
		"report": string(repJSON),
		"data":   toUint8Array(cleaned),
	}
}

func jsSanitizeSVG(this js.Value, args []js.Value) any {
	if len(args) < 1 {
		return map[string]any{"ok": false, "error": "missing Uint8Array argument"}
	}
	cleaned, rep, err := cleandoc.SanitizeSVG(readUint8Array(args[0]))
	if err != nil {
		return makeErrorResult(err)
	}
	repJSON, _ := json.Marshal(rep)
	return map[string]any{
		"ok":     true,
		"report": string(repJSON),
		"data":   toUint8Array(cleaned),
	}
}

func jsEmbedTracePNG(this js.Value, args []js.Value) any {
	if len(args) < 2 {
		return map[string]any{"ok": false, "error": "expected (pngBytes, recipient, [purpose])"}
	}
	recipient := args[1].String()
	purpose := ""
	if len(args) >= 3 && args[2].Type() == js.TypeString {
		purpose = args[2].String()
	}
	traced, payload, err := maskid.EmbedTracePNG(readUint8Array(args[0]), recipient, purpose, time.Now().UTC())
	if err != nil {
		return makeErrorResult(err)
	}
	payloadJSON, _ := json.Marshal(payload)
	return map[string]any{
		"ok":      true,
		"payload": string(payloadJSON),
		"data":    toUint8Array(traced),
	}
}

func jsVerifyTracePNG(this js.Value, args []js.Value) any {
	if len(args) < 1 {
		return map[string]any{"ok": false, "error": "missing Uint8Array argument"}
	}
	payload, err := maskid.VerifyTracePNG(readUint8Array(args[0]))
	if err != nil {
		return makeErrorResult(err)
	}
	payloadJSON, _ := json.Marshal(payload)
	return map[string]any{
		"ok":      true,
		"payload": string(payloadJSON),
	}
}
