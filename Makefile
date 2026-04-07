BINARY := dockerscanner
VERSION := 1.0.0
BUILD_TIME := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -ldflags "-X main.Version=$(VERSION) -X main.BuildTime=$(BUILD_TIME) -s -w"

.PHONY: build build-all clean test lint install

## Build for current platform
build:
	go build $(LDFLAGS) -o $(BINARY) .

## Build for all major platforms
build-all:
	@echo "Building for all platforms..."
	GOOS=linux   GOARCH=amd64  go build $(LDFLAGS) -o dist/$(BINARY)-linux-amd64 .
	GOOS=linux   GOARCH=arm64  go build $(LDFLAGS) -o dist/$(BINARY)-linux-arm64 .
	GOOS=darwin  GOARCH=amd64  go build $(LDFLAGS) -o dist/$(BINARY)-darwin-amd64 .
	GOOS=darwin  GOARCH=arm64  go build $(LDFLAGS) -o dist/$(BINARY)-darwin-arm64 .
	GOOS=windows GOARCH=amd64  go build $(LDFLAGS) -o dist/$(BINARY)-windows-amd64.exe .
	@echo "Binaries in dist/"
	@ls -lh dist/

## Install to GOPATH/bin
install:
	go install $(LDFLAGS) .

## Run tests
test:
	go test ./... -v -race -coverprofile=coverage.out
	go tool cover -html=coverage.out -o coverage.html

## Lint
lint:
	golangci-lint run ./...

## Clean build artifacts
clean:
	rm -f $(BINARY)
	rm -rf dist/
	rm -f coverage.out coverage.html

## Scan a test image (requires docker)
demo:
	docker pull nginx:latest
	go run . --severity LOW nginx:latest

## Generate all reports for demo
demo-reports:
	docker pull nginx:latest
	go run . \
		--format all \
		--output demo-scan \
		--severity LOW \
		nginx:latest

## Tidy dependencies
deps:
	go mod tidy
	go mod download

help:
	@echo "Available targets:"
	@grep -E '^## ' Makefile | sed 's/## /  /'
