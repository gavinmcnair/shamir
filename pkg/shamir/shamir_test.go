package shamir

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// Helper: generate k-of-n index combinations
func selectIndices(n, k int) [][]int {
	var out [][]int
	var helper func(start int, curr []int)
	helper = func(start int, curr []int) {
		if len(curr) == k {
			t := make([]int, k)
			copy(t, curr)
			out = append(out, t)
			return
		}
		for i := start; i < n; i++ {
			helper(i+1, append(curr, i))
		}
	}
	helper(0, []int{})
	return out
}

func TestBasicRoundTrip(t *testing.T) {
	secret := []byte("testsupersecret42")
	n, k := 5, 3
	shares, err := Split(secret, n, k, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	combos := selectIndices(n, k)
	for _, idx := range combos {
		var sel []Share
		for _, i := range idx {
			sel = append(sel, shares[i])
		}
		s2, err := Combine(sel)
		if err != nil {
			t.Fatalf("Combine failed: %v", err)
		}
		if !bytes.Equal(secret, s2) {
			t.Fatalf("Recovered does not match: got %x, want %x", s2, secret)
		}
	}
}

func TestEdgeCases(t *testing.T) {
	_, err := Split([]byte{}, 3, 2, rand.Reader)
	if err == nil {
		t.Error("Expected error on empty secret")
	}
	_, err = Split([]byte("secret"), 1, 1, rand.Reader)
	if err == nil {
		t.Error("Expected error on n=1")
	}
	_, err = Split([]byte("secret"), 300, 3, rand.Reader)
	if err == nil {
		t.Error("Expected error on n too high")
	}
	_, err = Split([]byte("secret"), 3, 0, rand.Reader)
	if err == nil {
		t.Error("Expected error on k too low")
	}
	_, err = Split([]byte("secret"), 3, 5, rand.Reader)
	if err == nil {
		t.Error("Expected error when k>n")
	}
	// Combine with too few shares
	_, err = Combine([]Share{})
	if err == nil {
		t.Error("Expected error on too few shares")
	}
	// Combine with share length mismatch
	shares, _ := Split([]byte("1234"), 3, 2, rand.Reader)
	shares[0].Y = shares[0].Y[:1]
	_, err = Combine(shares)
	if err == nil {
		t.Error("Expected error on share length mismatch")
	}
}

func TestDuplicateShares(t *testing.T) {
	secret := []byte("dupes")
	shares, _ := Split(secret, 5, 3, rand.Reader)
	comb := []Share{shares[0], shares[1], shares[1]}
	_, err := Combine(comb)
	if err == nil {
		t.Error("Expected error on duplicate shares")
	}
}

func TestCorruptShares(t *testing.T) {
	secret := []byte("corrupttest!@")
	n, k := 6, 4
	shares, _ := Split(secret, n, k, rand.Reader)
	corrupted := append([]Share(nil), shares[0:k]...)
	// Corrupt the data
	corrupted[1].Y[0] ^= 0xFF
	got, err := Combine(corrupted)
	if err == nil && bytes.Equal(got, secret) {
		t.Fatal("Recovered corrupted secret without error")
	}
}

func TestAllSharesRecovery(t *testing.T) {
	secret := []byte("allsharesrecovery")
	n, k := 7, 3
	shares, _ := Split(secret, n, k, rand.Reader)
	got, err := Combine(shares[:k])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("k-of-n recovery failed, got %x, want %x", got, secret)
	}

	got, err = Combine(shares)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("all n-of-n recovery failed, got %x, want %x", got, secret)
	}
}

func TestFuzzRandomSecrets(t *testing.T) {
	for l := 1; l <= 128; l *= 2 {
		secret := make([]byte, l)
		_, _ = rand.Read(secret)
		n, k := 8, 3
		shares, err := Split(secret, n, k, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		for _, idx := range selectIndices(n, k) {
			var sel []Share
			for _, i := range idx {
				sel = append(sel, shares[i])
			}
			rec, err := Combine(sel)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(rec, secret) {
				t.Errorf("Recovered secret mismatch for len=%d", l)
			}
		}
	}
}

// Additional: not enough shares = can't recover (error or random)
func TestNotEnoughSharesCantRecoverSecret(t *testing.T) {
	secret := []byte("topsecret42")
	n, k := 5, 4
	shares, _ := Split(secret, n, k, rand.Reader)
	if len(shares) < k {
		t.Fatalf("Not enough shares produced")
	}
	selected := shares[:k-1]
	rec, err := Combine(selected)
	if err == nil && bytes.Equal(rec, secret) {
		t.Error("Incorrectly recovered the secret with too few shares")
	}
}

// Large secret test (1 MB)
func TestLargeSecret(t *testing.T) {
	const size = 1 << 20 // 1MB
	secret := make([]byte, size)
	_, _ = rand.Read(secret)
	n, k := 7, 3
	shares, err := Split(secret, n, k, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	selected := []Share{shares[0], shares[2], shares[5]}
	recovered, err := Combine(selected)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secret, recovered) {
		t.Fatal("Large secret roundtrip failed")
	}
}

// All-zero and all-FF secret roundtrips
func TestAllZeroSecret(t *testing.T) {
	secret := make([]byte, 32)
	n, k := 5, 3
	shares, err := Split(secret, n, k, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := Combine(shares[:k])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secret, recovered) {
		t.Fatal("All-zero secret roundtrip failed")
	}
}

func TestAllFFSecret(t *testing.T) {
	secret := bytes.Repeat([]byte{0xFF}, 16)
	n, k := 5, 3
	shares, err := Split(secret, n, k, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := Combine(shares[:k])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secret, recovered) {
		t.Fatal("All-FF secret roundtrip failed")
	}
}

// Share X uniqueness
func TestNoShareXCollision(t *testing.T) {
	secret := []byte("collisiontest")
	n, k := 128, 7
	shares, err := Split(secret, n, k, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[byte]struct{}{}
	for _, s := range shares {
		if _, ok := seen[s.X]; ok {
			t.Fatalf("Two shares have the same X: %d", s.X)
		}
		seen[s.X] = struct{}{}
	}
}

// MarshalBinary/ParseShare roundtrip
func TestShareMarshalParse(t *testing.T) {
	s := Share{X: 5, Y: []byte("chunky")}
	b := s.MarshalBinary()
	out, err := ParseShare(b)
	if err != nil {
		t.Fatal(err)
	}
	if out.X != s.X || !bytes.Equal(out.Y, s.Y) {
		t.Fatalf("Marshal/Parse roundtrip mismatch")
	}
}

// Test raw API
func TestSplitCombineRawAPI(t *testing.T) {
	secret := []byte("foobarbar")
	raw, err := SplitRaw(secret, 6, 4)
	if err != nil {
		t.Fatal(err)
	}
	result, err := CombineRaw(raw[:4])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secret, result) {
		t.Fatal("Raw API roundtrip failed")
	}
}

// Benchmarks (fast/slow)
func BenchmarkSplitSmall(b *testing.B) {
	secret := make([]byte, 32)
	n, k := 5, 3
	for i := 0; i < b.N; i++ {
		Split(secret, n, k, rand.Reader)
	}
}
func BenchmarkSplit1MB(b *testing.B) {
	secret := make([]byte, 1<<20)
	n, k := 5, 3
	for i := 0; i < b.N; i++ {
		Split(secret, n, k, rand.Reader)
	}
}
func BenchmarkCombineSmall(b *testing.B) {
	secret := make([]byte, 32)
	n, k := 5, 3
	shares, _ := Split(secret, n, k, rand.Reader)
	for i := 0; i < b.N; i++ {
		Combine(shares[:k])
	}
}
func BenchmarkCombine1MB(b *testing.B) {
	secret := make([]byte, 1<<20)
	n, k := 5, 3
	shares, _ := Split(secret, n, k, rand.Reader)
	for i := 0; i < b.N; i++ {
		Combine(shares[:k])
	}
}

