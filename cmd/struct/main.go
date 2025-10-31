package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
    
        "github.com/gavinmcnair/shamir/pkg/shamir"
)

func main() {
	secret := flag.String("secret", "", "The secret to split (as string)")
	shares := flag.Int("n", 5, "Total number of shares")
	threshold := flag.Int("k", 3, "Threshold for recovery")
	flag.Parse()

	if *secret == "" {
		fmt.Fprintf(os.Stderr, "Must supply --secret\n")
		os.Exit(1)
	}
	fmt.Printf("Splitting secret: %q into %d shares (%d needed to recover)\n", *secret, *shares, *threshold)
	// Split
	structShares, err := shamir.Split([]byte(*secret), *shares, *threshold, rand.Reader)
	if err != nil {
		log.Fatal("Split error:", err)
	}
	for i, s := range structShares {
		fmt.Printf("Share %d: X=%d Y=%s (hex:%s)\n", i+1, s.X, hex.EncodeToString(s.Y), hex.EncodeToString(s.MarshalBinary()))
	}

	// Pick k shares (simulate recovery)
	var recovery []shamir.Share
	fmt.Printf("\nSimulating recovery from first %d shares...\n", *threshold)
	for i := 0; i < *threshold; i++ {
		recovery = append(recovery, structShares[i])
	}
	recovered, err := shamir.Combine(recovery)
	if err != nil {
		log.Fatal("Combine error:", err)
	}
	fmt.Printf("Recovered: %q\n", recovered)
	if string(recovered) == *secret {
		fmt.Println("Success: Secret correctly recovered.")
	} else {
		fmt.Println("FAIL: Secret did not match.")
	}
}

