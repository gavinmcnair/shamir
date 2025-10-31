package main

import (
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
	// Split using the raw []byte API (each share: []byte{X, Y...})
	rawShares, err := shamir.SplitRaw([]byte(*secret), *shares, *threshold)
	if err != nil {
		log.Fatal("SplitRaw error:", err)
	}
	for i, s := range rawShares {
		fmt.Printf("Share %d: %s\n", i+1, hex.EncodeToString(s))
	}

	fmt.Printf("\nSimulating recovery from first %d raw shares...\n", *threshold)
	recovery := rawShares[:*threshold]
	recovered, err := shamir.CombineRaw(recovery)
	if err != nil {
		log.Fatal("CombineRaw error:", err)
	}
	fmt.Printf("Recovered: %q\n", recovered)
	if string(recovered) == *secret {
		fmt.Println("Success: Secret correctly recovered.")
	} else {
		fmt.Println("FAIL: Secret did not match.")
	}
}

