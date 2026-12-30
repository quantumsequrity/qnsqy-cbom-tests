// Key blinding with Ed448 and Ed448ph a second time, from the text of sections 4 and 5 of
// draft-irtf-cfrg-signature-key-blinding. The curve, the key generation and the verification are those of CIRCL.
// The program reads ed448.json and computes every value in it again. It takes nothing from make.py.
//
//	go run . ed448.json ed448.txt
package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"os"
	"slices"
	"strings"

	"github.com/cloudflare/circl/ecc/goldilocks"
	"github.com/cloudflare/circl/sign/ed448"
)

const size = 57 // octets of a private key, of a point, and of half a digest

var curve goldilocks.Curve

type octets []byte

func (o *octets) UnmarshalText(text []byte) (err error) {
	*o, err = hex.DecodeString(string(text))
	return err
}

type vector struct {
	Algorithm string `json:"algorithm"`
	Number    int    `json:"vector"`
	SkS       octets `json:"skS"`
	PkS       octets `json:"pkS"`
	Bk        octets `json:"bk"`
	PkR       octets `json:"pkR"`
	Message   octets `json:"message"`
	Context   octets `json:"context"`
	Signature octets `json:"signature"`
}

// integer reads a little-endian integer and reduces it modulo L.
func integer(b []byte) *goldilocks.Scalar {
	s := new(goldilocks.Scalar)
	s.FromBytes(b)
	return s
}

// modInverse is ModInverse(s, L).
func modInverse(s *goldilocks.Scalar) *goldilocks.Scalar {
	number := func(little []byte) *big.Int {
		b := slices.Clone(little)
		slices.Reverse(b)
		return new(big.Int).SetBytes(b)
	}
	order := curve.Order()
	b := new(big.Int).ModInverse(number(s[:]), number(order[:])).FillBytes(make([]byte, goldilocks.ScalarSize))
	slices.Reverse(b)
	return integer(b)
}

func encode(p *goldilocks.Point) []byte {
	b, err := p.MarshalBinary()
	if err != nil {
		log.Fatal(err)
	}
	return b
}

// scalarMult is ScalarMult(pk, s). An encoding that is not a point gives nil.
func scalarMult(pk []byte, s *goldilocks.Scalar) []byte {
	p, err := goldilocks.FromBytes(pk)
	if err != nil {
		return nil
	}
	return encode(curve.ScalarMult(s, p))
}

// blind hashes blind_ctx. The lower 57 octets are the scalar, without pruning, the upper 57 are prefix2.
func blind(bk, ctx []byte) (s2 *goldilocks.Scalar, prefix2 []byte) {
	h2 := sha3.SumSHAKE256(slices.Concat(bk, []byte{0x00}, ctx), 2*size)
	return integer(h2[:size]), h2[size:]
}

// Section 5.1

func blindPublicKey(pk, bk, ctx []byte) []byte {
	s, _ := blind(bk, ctx)
	return scalarMult(pk, s)
}

func unblindPublicKey(pkR, bk, ctx []byte) []byte {
	s, _ := blind(bk, ctx)
	return scalarMult(pkR, modInverse(s))
}

// Section 5.2, step by step

func blindKeySign(algorithm string, skS, bk, ctx, msg []byte) []byte {
	// 1. s1 is pruned as in RFC 8032, 5.2.5.
	h1 := sha3.SumSHAKE256(skS, 2*size)
	h1[0] &= 0xfc
	h1[55] |= 0x80
	h1[56] = 0
	s1, prefix1 := integer(h1[:size]), h1[size:]
	a1 := curve.ScalarBaseMult(s1)
	// 2.
	s2, prefix2 := blind(bk, ctx)
	// 3.
	s := new(goldilocks.Scalar)
	s.Mul(s1, s2)
	a := encode(curve.ScalarMult(s2, a1))
	// 4.
	prefix := slices.Concat(prefix1, prefix2)
	// 5. RFC 8032, 5.2.6, from step 2 onwards. F is 0 or 1, C is empty: ctx does not go in here.
	dom4 := []byte("SigEd448\x00\x00")
	if algorithm == "Ed448ph" {
		dom4 = []byte("SigEd448\x01\x00")
		msg = sha3.SumSHAKE256(msg, 64)
	}
	r := integer(sha3.SumSHAKE256(slices.Concat(dom4, prefix, msg), 114))
	bigR := encode(curve.ScalarBaseMult(r))
	k := integer(sha3.SumSHAKE256(slices.Concat(dom4, bigR, a, msg), 114))
	bigS := new(goldilocks.Scalar)
	bigS.Mul(k, s)
	bigS.Add(bigS, r)
	return slices.Concat(bigR, bigS[:], []byte{0})
}

// verify is the ordinary verification of CIRCL. It knows nothing of blinding.
func verify(algorithm string, pk, msg, signature []byte) bool {
	switch algorithm {
	case "Ed448":
		return ed448.Verify(pk, msg, signature, "")
	case "Ed448ph":
		return ed448.VerifyPh(pk, msg, signature, "")
	}
	return false
}

// seed is the SHAKE256 of a sentence of README.md.
func seed(algorithm string, number int, name string, length int) []byte {
	sentence := fmt.Sprintf("draft-irtf-cfrg-signature-key-blinding, %s test vector %d, %s", algorithm, number, name)
	return sha3.SumSHAKE256([]byte(sentence), length)
}

// changed gives every string that differs in one octet. An empty one gets an octet.
func changed(b []byte) (all [][]byte) {
	for i := range b {
		c := slices.Clone(b)
		c[i] ^= 0x01
		all = append(all, c)
	}
	if len(b) == 0 {
		all = append(all, []byte{0x01})
	}
	return all
}

// count counts comparisons, and knows how many there have to be.
type count struct {
	title                    string
	planned, done, different int
}

func (c *count) check(ok bool, v vector, what string) {
	c.done++
	if !ok {
		c.different++
		fmt.Printf("  different: %s, vector %d, %s\n", v.Algorithm, v.Number, what)
	}
}

func (c *count) close() bool {
	fmt.Printf("%s: %d of %d comparisons, %d different\n", c.title, c.done, c.planned, c.different)
	return c.different == 0 && c.done == c.planned
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: verify ed448.json ed448.txt")
	}
	file, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	var vectors []vector
	if err := json.Unmarshal(file, &vectors); err != nil {
		log.Fatal(err)
	}
	text, err := os.ReadFile(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	rest := strings.Join(strings.Fields(string(text)), "") // a long value stands on several lines there

	inputs := count{title: "inputs, from their sentences", planned: 8 * 5}
	outputs := count{title: "pkS, pkR, signature, UnblindPublicKey, Verify", planned: 8 * 5}
	changes := count{title: "one octet changed", planned: 8*(11+114+57+57) + 4*32 + 4}
	same := count{title: "the same values in ed448.txt", planned: 8}

	for i, v := range vectors {
		// The inputs: four cases for each algorithm, bk is zero in the second and fourth, ctx is empty in the first two.
		algorithm, number := "Ed448", i+1
		if i >= 4 {
			algorithm, number = "Ed448ph", i-3
		}
		bk, ctx := make([]byte, size), []byte{}
		if number%2 == 1 {
			bk = seed(algorithm, number, "bk", size)
		}
		if number > 2 {
			ctx = seed(algorithm, number, "context", 32)
		}
		inputs.check(v.Algorithm == algorithm && v.Number == number, v, "algorithm and number")
		inputs.check(bytes.Equal(v.SkS, seed(algorithm, number, "skS", size)), v, "skS")
		inputs.check(bytes.Equal(v.Bk, bk), v, "bk")
		inputs.check(bytes.Equal(v.Context, ctx), v, "context")
		inputs.check(string(v.Message) == "hello world", v, "message")

		// The outputs
		pkS := ed448.NewKeyFromSeed(v.SkS).Public().(ed448.PublicKey)
		outputs.check(bytes.Equal(v.PkS, pkS), v, "pkS")
		outputs.check(bytes.Equal(v.PkR, blindPublicKey(v.PkS, v.Bk, v.Context)), v, "pkR")
		outputs.check(bytes.Equal(v.Signature, blindKeySign(v.Algorithm, v.SkS, v.Bk, v.Context, v.Message)), v, "signature")
		outputs.check(bytes.Equal(v.PkS, unblindPublicKey(v.PkR, v.Bk, v.Context)), v, "UnblindPublicKey")
		outputs.check(verify(v.Algorithm, v.PkR, v.Message, v.Signature), v, "Verify")

		// One octet changed: refused, or another value
		for _, x := range changed(v.Message) {
			changes.check(!verify(v.Algorithm, v.PkR, x, v.Signature), v, "changed message")
		}
		for _, x := range changed(v.Signature) {
			changes.check(!verify(v.Algorithm, v.PkR, v.Message, x), v, "changed signature")
		}
		for _, x := range changed(v.PkR) {
			changes.check(!verify(v.Algorithm, x, v.Message, v.Signature), v, "changed pkR")
		}
		for _, x := range changed(v.Bk) {
			changes.check(!bytes.Equal(v.PkR, blindPublicKey(v.PkS, x, v.Context)), v, "changed bk")
		}
		for _, x := range changed(v.Context) {
			changes.check(!bytes.Equal(v.PkR, blindPublicKey(v.PkS, v.Bk, x)), v, "changed context")
		}

		// ed448.txt: the next block has these values, and the first of four stands under the heading of its algorithm.
		block := fmt.Sprintf("skS:%xpkS:%xbk:%xpkR:%xmessage:%xcontext:%xsignature:%x~~~",
			v.SkS, v.PkS, v.Bk, v.PkR, v.Message, v.Context, v.Signature)
		before, after, found := strings.Cut(rest, block)
		heading := strings.Contains(before, "##"+algorithm+"TestVectors")
		same.check(found && heading == (number == 1) && !strings.Contains(before, "skS:"), v, "block of ed448.txt")
		rest = after
	}

	good := !strings.Contains(rest, "skS:") // no block is left over
	for _, c := range []*count{&inputs, &outputs, &changes, &same} {
		good = c.close() && good
	}
	if !good {
		os.Exit(1)
	}
}
