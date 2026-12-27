.PHONY: test test-race vet wasm serve clean

test:
	go test -v ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

wasm:
	GOOS=js GOARCH=wasm go build -ldflags="-s -w" -o web/maskid.wasm ./cmd/wasm
	@WASM_EXEC="$$(go env GOROOT)/lib/wasm/wasm_exec.js"; \
	if [ ! -f "$$WASM_EXEC" ]; then WASM_EXEC="$$(go env GOROOT)/misc/wasm/wasm_exec.js"; fi; \
	install -m 0644 "$$WASM_EXEC" web/wasm_exec.js
	@echo "Built web/maskid.wasm and copied web/wasm_exec.js"

serve: wasm
	python3 -m http.server 8081 --directory web

clean:
	rm -f web/maskid.wasm web/wasm_exec.js
