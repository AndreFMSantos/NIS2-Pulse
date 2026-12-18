.PHONY: all test lint build dist check-sources clean

all: test lint build

test:
	go test -v -race ./...

lint:
	golangci-lint run

# Confirms that every RFC quote cited by the report catalog exists in the RFC text.
# Reads the RFCs from rfc-editor.org, or from $(NIS2_RFC_DIR) (files rfcNNNN.txt) when set.
check-sources:
	NIS2_CHECK_SOURCES=1 go test -count=1 -run TestRFCQuotesExist -v ./internal/catalog

build:
	CGO_ENABLED=0 go build -ldflags="-s -w -X main.Version=$$(git describe --tags --always --dirty 2>/dev/null || echo dev)" -o bin/nis2-pulse ./cmd/nis2-pulse

# Static binaries for the platforms people run it on, one tar.gz each plus SHA256SUMS, in dist/.
# The version is the git description (a tag once one exists, else the commit); a dirty tree says so.
DIST_VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
DIST_TARGETS := linux/amd64 linux/arm64 darwin/arm64 darwin/amd64

dist:
	rm -rf dist
	mkdir -p dist
	@set -e; for t in $(DIST_TARGETS); do \
	  os=$${t%/*}; arch=$${t#*/}; name=nis2-pulse_$(DIST_VERSION)_$${os}_$${arch}; \
	  mkdir -p dist/$$name; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags="-s -w -X main.Version=$(DIST_VERSION)" -o dist/$$name/nis2-pulse ./cmd/nis2-pulse; \
	  mkdir -p dist/$$name/docs; \
	  cp LICENSE README.md dist/$$name/; \
	  cp docs/quick-check-guide.md docs/guia-verificacao-rapida.pt.md dist/$$name/docs/; \
	  tar -C dist -czf dist/$$name.tar.gz $$name; \
	  rm -rf dist/$$name; \
	done
	cd dist && sha256sum *.tar.gz > SHA256SUMS

clean:
	rm -rf bin/ dist/
