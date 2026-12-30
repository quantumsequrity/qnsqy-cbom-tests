// SPAKE2 of RFC 9382 a second time, for the vectors of a file like spake2.json, written from the RFC.
// The group arithmetic is that of libraries: P-384 and P-521 of Go's crypto/elliptic, edwards25519 of
// filippo.io/edwards25519, edwards448 of CIRCL.
//
// Prints one line for each value: VECTOR SIDE FIELD HEX. SIDE is A or B, who computes it: from w, the own
// secret number and the message of the other one in the file. Or it is "refuse": one bit of that message is
// changed, and the point has to be refused, or the confirmation of the other one has to be wrong.
package main

import (
	"bytes"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"os"
	"slices"

	"filippo.io/edwards25519"
	"github.com/cloudflare/circl/ecc/goldilocks"
)

// group is what SPAKE2 needs. Points go in and out as their encodings, P is the base point.
type group interface {
	message(k, w *big.Int, m []byte) []byte            // k*P + w*M
	shared(k, w *big.Int, t, m []byte) ([]byte, error) // h*k*(T - w*M)
}

type suite struct {
	group
	hash     func() hash.Hash
	m, n     string // RFC 9382, section 6
	lengthOf int    // the bytes of the order, and so of w in the transcript
}

const (
	m384 = "030ff0895ae5ebf6187080a82d82b42e2765e3b2f8749c7e05eba366434b363d3dc36f15314739074d2eb8613fceec2853"
	n384 = "02c72cf2e390853a1c1c4ad816a62fd15824f56078918f43f922ca21518f9c543bb252c5490214cf9aa3f0baab4b665c10"
	m521 = "02003f06f38131b2ba2600791e82488e8d20ab889af753a41806c5db18d37d85608" +
		"cfae06b82e4a72cd744c719193562a653ea1f119eef9356907edc9b56979962d7aa"
	n521 = "0200c7924b9ec017f3094562894336a53c50167ba8c5963876880542bc669e494b25" +
		"32d76c5b53dfb349fdf69154b9e0048c58a42e8ed04cef052a3bc349d95575cd25"
	m25519 = "d048032c6ea0b6d697ddc2e86bda85a33adac920f1bf18e1b0c6d166a5cecdaf"
	n25519 = "d3bfb518f44f3430f29d0c92af503865a1ed3281dc69b35dd868ba85f886c4ab"
	m448   = "b6221038a775ecd007a4e4dde39fd76ae91d3cf0cc92be8f0c2fa6d6b66f9a12" +
		"942f5a92646109152292464f3e63d354701c7848d9fc3b8880"
	n448 = "6034c65b66e4cd7a49b0edec3e3c9ccc4588afd8cf324e29f0a84a072531c4db" +
		"f97ff9af195ed714a689251f08f8e06e2d1f24a0ffc0146600"
)

var suites = map[string]suite{
	"SPAKE2-P384-SHA256-HKDF-HMAC":         {nist{elliptic.P384()}, sha256.New, m384, n384, 48},
	"SPAKE2-P384-SHA512-HKDF-HMAC":         {nist{elliptic.P384()}, sha512.New, m384, n384, 48},
	"SPAKE2-P521-SHA512-HKDF-HMAC":         {nist{elliptic.P521()}, sha512.New, m521, n521, 66},
	"SPAKE2-edwards25519-SHA256-HKDF-HMAC": {ed25519{}, sha256.New, m25519, n25519, 32},
	"SPAKE2-edwards448-SHA512-HKDF-HMAC":   {ed448{}, sha512.New, m448, n448, 56},
}

var errPoint = errors.New("not a point of the curve")

type nist struct{ elliptic.Curve }

func (c nist) message(k, w *big.Int, m []byte) []byte {
	mx, my := elliptic.UnmarshalCompressed(c, m)
	mx, my = c.ScalarMult(mx, my, w.Bytes())
	x, y := c.ScalarBaseMult(k.Bytes())
	x, y = c.Add(x, y, mx, my)
	return elliptic.Marshal(c, x, y)
}

func (c nist) shared(k, w *big.Int, t, m []byte) ([]byte, error) {
	x, y := elliptic.Unmarshal(c, t)
	if x == nil {
		return nil, errPoint
	}
	mx, my := elliptic.UnmarshalCompressed(c, m)
	mx, my = c.ScalarMult(mx, my, w.Bytes())
	x, y = c.Add(x, y, mx, my.Sub(c.Params().P, my))
	x, y = c.ScalarMult(x, y, k.Bytes())
	return elliptic.Marshal(c, x, y), nil
}

type ed25519 struct{}

func (ed25519) scalar(n *big.Int) *edwards25519.Scalar {
	return must(edwards25519.NewScalar().SetCanonicalBytes(little(n, 32)))
}

func (c ed25519) message(k, w *big.Int, m []byte) []byte {
	p := must(new(edwards25519.Point).SetBytes(m))
	p.ScalarMult(c.scalar(w), p)
	return p.Add(p, new(edwards25519.Point).ScalarBaseMult(c.scalar(k))).Bytes()
}

func (c ed25519) shared(k, w *big.Int, t, m []byte) ([]byte, error) {
	p, err := new(edwards25519.Point).SetBytes(t)
	if err != nil {
		return nil, err
	}
	q := must(new(edwards25519.Point).SetBytes(m))
	p.Subtract(p, q.ScalarMult(c.scalar(w), q))
	return p.MultByCofactor(p.ScalarMult(c.scalar(k), p)).Bytes(), nil
}

type ed448 struct{ goldilocks.Curve }

func (ed448) scalar(n *big.Int) *goldilocks.Scalar {
	return (*goldilocks.Scalar)(little(n, goldilocks.ScalarSize))
}

func (c ed448) message(k, w *big.Int, m []byte) []byte {
	p := c.ScalarMult(c.scalar(w), must(goldilocks.FromBytes(m)))
	return must(c.Add(c.ScalarBaseMult(c.scalar(k)), p).MarshalBinary())
}

func (c ed448) shared(k, w *big.Int, t, m []byte) ([]byte, error) {
	p, err := goldilocks.FromBytes(t)
	if err != nil {
		return nil, err
	}
	q := c.ScalarMult(c.scalar(w), must(goldilocks.FromBytes(m)))
	q.Neg()
	p = c.ScalarMult(c.scalar(k), c.Add(p, q))
	return c.Double(c.Double(p)).MarshalBinary() // times the cofactor 4
}

func little(n *big.Int, size int) []byte {
	b := n.FillBytes(make([]byte, size))
	slices.Reverse(b)
	return b
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func unhex(s string) []byte { return must(hex.DecodeString(s)) }

type value struct {
	name string
	data []byte
}

// schedule is section 3.3, the transcript, and section 4. No additional data, as in appendix B.
func (s suite) schedule(a, b string, pA, pB, k []byte, w *big.Int) []value {
	var tt []byte
	for _, part := range [][]byte{[]byte(a), []byte(b), pA, pB, k, w.FillBytes(make([]byte, s.lengthOf))} {
		tt = binary.LittleEndian.AppendUint64(tt, uint64(len(part)))
		tt = append(tt, part...)
	}
	h := s.hash()
	h.Write(tt)
	sum := h.Sum(nil)
	half := len(sum) / 2
	keys := must(hkdf.Key(s.hash, sum[half:], nil, "ConfirmationKeys", 2*half))
	mac := func(key []byte) []byte {
		m := hmac.New(s.hash, key)
		m.Write(tt)
		return m.Sum(nil)
	}
	return []value{{"K", k}, {"TT", tt}, {"Hash(TT)", sum}, {"Ke", sum[:half]}, {"Ka", sum[half:]},
		{"KcA", keys[:half]}, {"KcB", keys[half:]}, {"A_conf", mac(keys[:half])}, {"B_conf", mac(keys[half:])}}
}

func main() {
	var vectors []map[string]string
	if err := json.Unmarshal(must(os.ReadFile(os.Args[1])), &vectors); err != nil {
		panic(err)
	}
	for i, v := range vectors {
		s, ok := suites[v["ciphersuite"]]
		if !ok {
			panic("ciphersuite " + v["ciphersuite"])
		}
		m, n := unhex(s.m), unhex(s.n)
		number := func(name string) *big.Int { return new(big.Int).SetBytes(unhex(v[name])) }
		w, x, y := number("w"), number("x"), number("y")
		pA, pB := unhex(v["pA"]), unhex(v["pB"])

		sideA := func(pB []byte) ([]value, error) {
			k, err := s.shared(x, w, pB, n)
			if err != nil {
				return nil, err
			}
			return s.schedule(v["A"], v["B"], pA, pB, k, w), nil
		}
		sideB := func(pA []byte) ([]value, error) {
			k, err := s.shared(y, w, pA, m)
			if err != nil {
				return nil, err
			}
			return s.schedule(v["A"], v["B"], pA, pB, k, w), nil
		}
		show := func(side string, own value, values []value, err error) {
			fmt.Printf("%d %s %s %x\n", i, side, own.name, own.data)
			if err != nil {
				fmt.Printf("%d %s error %q\n", i, side, err)
			}
			for _, x := range values {
				fmt.Printf("%d %s %s %x\n", i, side, x.name, x.data)
			}
		}
		values, err := sideA(pB)
		show("A", value{"pA", s.message(x, w, m)}, values, err)
		values, err = sideB(pA)
		show("B", value{"pB", s.message(y, w, n)}, values, err)

		refuse := func(name string, side func([]byte) ([]value, error), message []byte, conf int, sent string) {
			message = bytes.Clone(message)
			message[len(message)/2] ^= 1
			answer := "refused"
			if values, err := side(message); err == nil && hmac.Equal(values[conf].data, unhex(sent)) {
				answer = "accepted"
			}
			fmt.Printf("%d refuse %s %s\n", i, name, answer)
		}
		refuse("pA", sideB, pA, 7, v["A conf"])
		refuse("pB", sideA, pB, 8, v["B conf"])
	}
}
