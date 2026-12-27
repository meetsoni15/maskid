```text
 __  __           _    ___ ____       ____ _                  ____
|  \/  | __ _ ___| | _|_ _|  _ \  _  / ___| | ___  __ _ _ __ |  _ \  ___   ___
| |\/| |/ _` / __| |/ /| || | | || || |   | |/ _ \/ _` | '_ \| | | |/ _ \ / __|
| |  | | (_| \__ \   < | || |_| || || |___| |  __/ (_| | | | | |_| | (_) | (__
|_|  |_|\__,_|___/_|\_\___|____/ |_| \____|_|\___|\__,_|_| |_|____/ \___/ \___|
```

# MaskID + CleanDoc — Zero-Server Privacy Document Firewall (Go + WebAssembly SPA)

**MaskID + CleanDoc** runs **100% locally in your browser** via Go compiled to WebAssembly (`GOOS=js GOARCH=wasm`). Files never leave your device — no backend uploads, no API servers, no accounts.

## Core Capabilities

1. **MaskID — Safe Document Sharing & Leak Tracing (`pkg/maskid`)**
   - Interactive drag-and-drop **PII Redaction** (blackout or blur sensitive digits/MRZ/signatures)
   - Zero-dependency binary **EXIF / GPS / Camera / XMP Metadata Scrubber** for JPEG and PNG
   - Un-croppable repeating **Diagonal Purpose & Date Watermarks** (`FOR XYZ REALTY ONLY · 27 DEC 2026`)
   - **Invisible PNG LSB Steganographic Leak Tracer**: embeds a recipient + timestamp + SHA-256 tag into pixel LSBs so leaked copies can be traced back to the recipient offline
2. **CleanDoc — Client-Side Content Disarm & Reconstruction (`pkg/cleandoc`)**
   - **PDF Threat Scanner & Disarmer**: detects `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/SubmitForm`, `/EmbeddedFile`, `/RichMedia`, and `/URI` triggers and neutralizes active triggers in-place without breaking valid cross-reference byte offsets
   - **SVG Active-Content Sanitizer**: detects and strips `<!DOCTYPE`/`<!ENTITY` XXE, `<script>`, `<foreignObject>`, `on*=` event handlers, `javascript:` URIs, and external tracking beacons
   - **Safe QR Inspector**: inspects QR payloads offline without auto-opening URLs

## Development

```sh
make test-race   # Run pure Go core unit tests
make wasm        # Build web/maskid.wasm + copy web/wasm_exec.js
make serve       # Preview locally at http://127.0.0.1:8081
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
