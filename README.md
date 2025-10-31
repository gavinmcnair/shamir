# Shamir Secret Sharing in Go

[![Go Reference](https://pkg.go.dev/badge/github.com/gavinmcnair/shamir.svg)](https://pkg.go.dev/github.com/gavinmcnair/shamir)

A simple, robust, and high-performance implementation of [Shamir's Secret Sharing](https://en.wikipedia.org/wiki/Shamir%27s_Secret_Sharing) in Go.

This library allows you to split a secret into multiple pieces (shares), such that only a minimum threshold number of shares are needed to reconstruct the original secret. It is suitable for password vaults, secrets management, key sharding, and any use case where cryptographic secret splitting is required.

- **License:** [Apache 2.0](LICENSE)
- **Go version:** 1.21+ recommended
- **No dependencies outside the standard library**

---

## Features

- Pure-Go, type-safe, easy-to-read code
- Fast table-based Galois Field (GF(256)) arithmetic
- Flexible API: use high-level structs or raw `[]byte` shares
- CLI examples included for quick testing and scripting support
- Thorough test coverage and benchmarks

---

## Installation

```
go get github.com/gavinmcnair/shamir/pkg/shamir
```

---

## Usage

### Library

Split a secret into N shares, require K to reconstruct:

```go
package main

import (
    "crypto/rand"
    "fmt"
    "github.com/gavinmcnair/shamir/pkg/shamir"
)

func main() {
    secret := []byte("my secret phrase")
    n, k := 5, 3

    // Split into shares
    shares, err := shamir.Split(secret, n, k, rand.Reader)
    if err != nil {
        panic(err)
    }

    // Reconstruct from any k shares
    recovered, err := shamir.Combine(shares[:k])
    if err != nil {
        panic(err)
    }

    fmt.Printf("Recovered: %s\n", recovered)
}
```

You can also work with raw `[]byte`-encoded shares for serialization or cross-language compatibility:

```go
rawShares, _ := shamir.SplitRaw(secret, n, k)
reconstructed, _ := shamir.CombineRaw(rawShares[:k])
```

---

### CLI Usage

The repository includes two CLI examples:

- **Struct-based**: `cmd/struct/main.go`
- **Raw-byte-based**: `cmd/byte/main.go`

Build with:

```
make build
```

Run:

```
./bin/struct --secret="a test secret" --n=5 --k=3
./bin/byte   --secret="another secret" --n=6 --k=3
```

---

### Benchmarks

Performance on an Apple M2 Max (Go 1.21):

| Benchmark                 | Runs     | Time per op     |
|---------------------------|----------|-----------------|
| SplitSmall (32 bytes)     | 419,426  | ~2.9 μs         |
| Split1MB (1MB secret)     | 13       | 88 ms           |
| CombineSmall (32 bytes)   | 1,536,826| ~0.8 μs         |
| Combine1MB (1MB secret)   | 45       | 25 ms           |

---

## License

[Apache License 2.0](LICENSE)

---

## Disclaimer

This software is provided as-is, without warranty, for educational and practical cryptographic key handling use. Review for your threat model before using in high-risk environments.
