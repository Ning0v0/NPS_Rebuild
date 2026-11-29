SOURCE_FILES ?= ./...
TEST_PATTERN ?= .
TEST_OPTIONS ?=

export PATH := $(CURDIR)/bin:$(PATH)
export GO111MODULE := on
export GOPROXY ?= https://proxy.golang.org,direct

.PHONY: build build-all setup test cover fmt vet lint go-mod-tidy ci todo clean

# Build nps and npc binaries for current platform
build:
	go build -o nps ./cmd/nps
	go build -o npc ./cmd/npc

# Build with stripped symbols
build-release:
	CGO_ENABLED=0 go build -ldflags="-s -w" -o nps ./cmd/nps
	CGO_ENABLED=0 go build -ldflags="-s -w" -o npc ./cmd/npc

# Install development/lint tools and download Go module dependencies
setup:
	go mod download
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

# Run all tests with race detector
test:
	go test $(TEST_OPTIONS) -race -coverpkg=./... -covermode=atomic -coverprofile=coverage.txt $(SOURCE_FILES) -run $(TEST_PATTERN) -timeout=2m

# Run tests and open coverage report
cover: test
	go tool cover -html=coverage.txt

# Format all Go files
fmt:
	gofmt -w -s .

# Run go vet
vet:
	go vet ./bridge/... ./client/... ./cmd/npc/... ./cmd/npc-sdk/... ./cmd/nps/... ./lib/... ./server/... ./web/...

# Run golangci-lint if installed
lint:
	golangci-lint run ./...

# Verify go.mod and go.sum are tidy
go-mod-tidy:
	go mod tidy
	git diff --exit-code go.mod go.sum

# Run full CI checks locally
ci: build vet test

# Show to-do items per file
todo:
	@grep \
		--exclude-dir=.git \
		--exclude-dir=vendor \
		--exclude-dir=node_modules \
		--exclude=Makefile \
		--text \
		--color \
		-nRo -E ' TODO:.*|SkipNow' . || true

clean:
	rm -f npc nps npc.exe nps.exe coverage.txt

.DEFAULT_GOAL := build
