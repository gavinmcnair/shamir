# Makefile for github.com/gavinmcnair/shamir
#
# License: Apache 2.0 License
#
# Top-level Makefile for building and testing the Shamir project.

.PHONY: all build test bench clean

BIN_DIR := bin

all: test build

## Run unit tests (pkg/shamir)
test:
	go test -v ./pkg/shamir

## Run unit tests & benchmarks (pkg/shamir)
bench:
	go test -v -bench=. ./pkg/shamir

## Build example binaries (struct and byte demos)
build: $(BIN_DIR)/byte $(BIN_DIR)/struct

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(BIN_DIR)/byte: $(BIN_DIR) cmd/byte/main.go
	go build -o $(BIN_DIR)/byte ./cmd/byte

$(BIN_DIR)/struct: $(BIN_DIR) cmd/struct/main.go
	go build -o $(BIN_DIR)/struct ./cmd/struct

## Remove build artifacts
clean:
	rm -rf $(BIN_DIR)

