GO ?= go
.DEFAULT_GOAL := check

.PHONY: check demo cross inspect macos

macos:
	sh macos/scripts/build.sh

inspect:
	$(GO) run ./cmd/hvpn-import

check:
	$(GO) vet ./...
	$(GO) test -race -timeout=60s ./...

demo:
	$(GO) run ./cmd/hvpn-demo

# Compile the portable packages only. Do not link or install OS applications.
cross:
	@set -e; for target in darwin/arm64 darwin/amd64 android/arm64 android/arm android/amd64 linux/amd64; do \
		echo "$$target"; \
		GOOS=$${target%/*} GOARCH=$${target#*/} CGO_ENABLED=0 $(GO) build ./core ./drivers/... ./catalog; \
	done
