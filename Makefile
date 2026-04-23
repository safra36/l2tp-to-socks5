BINARY = l2tpproxy
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
BUILD_TIME = $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS = -ldflags "-s -w -X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME)"

.PHONY: build test lint clean

build:
	CGO_ENABLED=0 go build $(LDFLAGS) -o $(BINARY) ./cmd/l2tpproxy

build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(BINARY)-linux-amd64 ./cmd/l2tpproxy

test:
	go test -v -race ./...

lint:
	go vet ./...

clean:
	rm -f $(BINARY) $(BINARY)-linux-amd64

run: build
	./$(BINARY) -config l2tpproxy.conf -debug
