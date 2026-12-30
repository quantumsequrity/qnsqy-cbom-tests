// Second implementation of ECVRF (RFC 9381), to check ecvrf-p384.json and ecvrf-p521.json. Written from the text of the
// RFCs, not from make.py: the points go through crypto/elliptic, the rest is math/big and the hash functions of the
// standard library.
//
//	go run verify.go RFC_FOLDER ecvrf-p384.json ecvrf-p521.json
//
// First it has to give back what RFC 9381, RFC 9380 and RFC 6979 print. Then it computes every value of the new vectors
// again, from the secret key and from the proof, and tries changed proofs and keys, which all have to be refused.
// It prints what was planned and what was done, and fails when one case is wrong or missing.
//
// Numbers in brackets are sections of the RFC. Every key here is a public test value.
package main

import (
	"bytes"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

func os2ip(b []byte) *big.Int                { return new(big.Int).SetBytes(b) }
func i2osp(n *big.Int, length int) []byte    { return n.FillBytes(make([]byte, length)) }
func digest(h hash.Hash, b ...[]byte) []byte { h.Write(slices.Concat(b...)); return h.Sum(nil) }

// ---------------------------------------------------------------------------------------------------- RFC 6979

// nonce is the generation of k [3.2]. RFC 9381 [5.4.2.1] leaves out the check of r in step h.3.
func nonce(q *big.Int, newHash func() hash.Hash, x *big.Int, m []byte) *big.Int {
	qlen, rlen, hlen := q.BitLen(), (q.BitLen()+7)/8, newHash().Size()
	bits2int := func(b []byte) *big.Int { // [2.3.2] the leftmost qlen bits
		n := os2ip(b)
		return n.Rsh(n, uint(max(0, 8*len(b)-qlen)))
	}
	h1 := bits2int(digest(newHash(), m))
	seed := slices.Concat(i2osp(x, rlen), i2osp(h1.Mod(h1, q), rlen))

	v, key := bytes.Repeat([]byte{1}, hlen), make([]byte, hlen)
	update := func(more ...[]byte) { // steps d and e, f and g, and the end of step h.3
		key = digest(hmac.New(newHash, key), append([][]byte{v}, more...)...)
		v = digest(hmac.New(newHash, key), v)
	}
	update([]byte{0}, seed)
	update([]byte{1}, seed)
	for {
		var t []byte
		for 8*len(t) < qlen {
			v = digest(hmac.New(newHash, key), v)
			t = append(t, v...)
		}
		if k := bits2int(t); k.Sign() > 0 && k.Cmp(q) < 0 {
			return k
		}
		update([]byte{0})
	}
}

// ---------------------------------------------------------------------------------------------------- RFC 9380

// A point at infinity is (0, 0), as in crypto/elliptic.
type point struct{ x, y *big.Int }

// encoding is a suite with encode_to_curve ("NU") for a curve with cofactor 1 [8].
type encoding struct {
	id      string
	curve   elliptic.Curve
	newHash func() hash.Hash
	k       int   // security level in bits
	z       int64 // the constant Z of the map
}

var (
	p256NU = &encoding{"P256_XMD:SHA-256_SSWU_NU_", elliptic.P256(), sha256.New, 128, -10}    // [8.2]
	p384NU = &encoding{"P384_XMD:SHA-384_SSWU_NU_", elliptic.P384(), sha512.New384, 192, -12} // [8.3]
	p521NU = &encoding{"P521_XMD:SHA-512_SSWU_NU_", elliptic.P521(), sha512.New, 256, -4}     // [8.4]
)

// steps are the values on the way to H.
type steps struct {
	ctr     int    // try and increment
	uniform []byte // SSWU, like the next four
	u, x1   *big.Int
	square  bool
	q       point
}

func (e *encoding) expandMessageXMD(msg, dst []byte, length int) []byte { // [5.3.1]
	size := e.newHash().Size()
	ell := (length + size - 1) / size
	if ell > 255 || length > 65535 || len(dst) > 255 {
		panic("expand_message_xmd: too long")
	}
	dstPrime := slices.Concat(dst, []byte{byte(len(dst))})
	zPad := make([]byte, e.newHash().BlockSize())
	b0 := digest(e.newHash(), zPad, msg, []byte{byte(length >> 8), byte(length)}, []byte{0}, dstPrime)
	bi := digest(e.newHash(), b0, []byte{1}, dstPrime)
	out := slices.Clone(bi)
	for i := 2; i <= ell; i++ {
		mixed := make([]byte, size)
		subtle.XORBytes(mixed, b0, bi)
		bi = digest(e.newHash(), mixed, []byte{byte(i)}, dstPrime)
		out = append(out, bi...)
	}
	return out[:length]
}

// mapToCurve is map_to_curve_simple_swu, operations 1 to 10 [6.6.2].
func (e *encoding) mapToCurve(u *big.Int) (q point, x1 *big.Int, square bool) {
	p, b := e.curve.Params().P, e.curve.Params().B
	mod := func(n *big.Int) *big.Int { return n.Mod(n, p) }
	mul := func(a, b *big.Int) *big.Int { return mod(new(big.Int).Mul(a, b)) }
	add := func(a, b *big.Int) *big.Int { return mod(new(big.Int).Add(a, b)) }
	inv0 := func(a *big.Int) *big.Int { // the inverse, and 0 for 0
		if a.Sign() == 0 {
			return new(big.Int)
		}
		return new(big.Int).ModInverse(a, p)
	}
	a, z := mod(big.NewInt(-3)), mod(big.NewInt(e.z))
	g := func(x *big.Int) *big.Int { return add(add(mul(x, mul(x, x)), mul(a, x)), b) }

	zu2 := mul(z, mul(u, u))
	tv1 := inv0(add(mul(zu2, zu2), zu2))
	x1 = mul(mul(new(big.Int).Sub(p, b), inv0(a)), add(big.NewInt(1), tv1))
	if tv1.Sign() == 0 {
		x1 = mul(b, inv0(mul(z, a)))
	}
	x := x1
	y := new(big.Int).ModSqrt(g(x1), p) // nil when g(x1) is not a square
	if square = y != nil; !square {
		x = mul(zu2, x1)
		y = new(big.Int).ModSqrt(g(x), p)
	}
	if u.Bit(0) != y.Bit(0) { // sgn0 [4.1]
		y = mod(new(big.Int).Neg(y))
	}
	return point{x, y}, x1, square
}

func (e *encoding) encodeToCurve(msg, dst []byte) (point, steps) { // [3], with hash_to_field [5.2] for one element
	p := e.curve.Params().P
	uniform := e.expandMessageXMD(msg, dst, (p.BitLen()+e.k+7)/8)
	u := os2ip(uniform)
	u.Mod(u, p)
	q, x1, square := e.mapToCurve(u)
	return q, steps{uniform: uniform, u: u, x1: x1, square: square, q: q}
}

// ---------------------------------------------------------------------------------------------------- RFC 9381

type suite struct {
	name    string
	octet   byte // suite_string
	curve   elliptic.Curve
	newHash func() hash.Hash
	cLen    int
	h2c     *encoding // nil for try and increment
}

var (
	p256TAI   = &suite{"ECVRF-P256-SHA256-TAI", 0x01, elliptic.P256(), sha256.New, 16, nil}
	p256SSWU  = &suite{"ECVRF-P256-SHA256-SSWU", 0x02, elliptic.P256(), sha256.New, 16, p256NU}
	p384TAI   = &suite{"ECVRF-P384-SHA384-TAI", 0x05, elliptic.P384(), sha512.New384, 24, nil}
	p384SSWU  = &suite{"ECVRF-P384-SHA384-SSWU", 0x06, elliptic.P384(), sha512.New384, 24, p384NU}
	p521SSWU  = &suite{"ECVRF-P521-SHA512-SSWU", 0x07, elliptic.P521(), sha512.New, 33, p521NU}
	p521with6 = &suite{"suite_string 0x06 instead", 0x06, elliptic.P521(), sha512.New, 33, p521NU}
)

// size is fLen and qLen, which are equal for all three curves.
func (s *suite) size() int { return (s.curve.Params().BitSize + 7) / 8 }

func (s *suite) pointToString(p point) []byte { // SEC 1 [2.3.3]
	if p.x.Sign() == 0 && p.y.Sign() == 0 {
		return []byte{0}
	}
	return elliptic.MarshalCompressed(s.curve, p.x, p.y)
}

func (s *suite) stringToPoint(b []byte) (p point, valid bool) { // SEC 1 [2.3.4], without the uncompressed form
	if bytes.Equal(b, []byte{0}) {
		return point{new(big.Int), new(big.Int)}, true
	}
	p.x, p.y = elliptic.UnmarshalCompressed(s.curve, b)
	return p, p.x != nil
}

func (s *suite) mult(n *big.Int, p point) point {
	x, y := s.curve.ScalarMult(p.x, p.y, n.Bytes())
	return point{x, y}
}

// combine is n*P - c*R, for the steps 8 and 9 of verifying.
func (s *suite) combine(n *big.Int, p point, c *big.Int, r point) point {
	left, right := s.mult(n, p), s.mult(c, r)
	minusY := new(big.Int).Neg(right.y)
	x, y := s.curve.Add(left.x, left.y, right.x, minusY.Mod(minusY, s.curve.Params().P))
	return point{x, y}
}

func (s *suite) generator() point { return point{s.curve.Params().Gx, s.curve.Params().Gy} }

func (s *suite) encodeToCurve(salt, alpha []byte) (point, steps) {
	if s.h2c != nil { // [5.4.1.2]
		return s.h2c.encodeToCurve(slices.Concat(salt, alpha), append([]byte("ECVRF_"+s.h2c.id), s.octet))
	}
	for ctr := 0; ctr < 256; ctr++ { // [5.4.1.1]
		h := digest(s.newHash(), []byte{s.octet, 0x01}, salt, alpha, []byte{byte(ctr), 0x00})
		if p, valid := s.stringToPoint(append([]byte{0x02}, h...)); valid {
			return p, steps{ctr: ctr}
		}
	}
	panic("try and increment: no point")
}

func (s *suite) challenge(points ...point) *big.Int { // [5.4.3]
	str := []byte{s.octet, 0x02}
	for _, p := range points {
		str = append(str, s.pointToString(p)...)
	}
	return os2ip(digest(s.newHash(), str, []byte{0x00})[:s.cLen])
}

func (s *suite) proofToHash(gamma point) []byte { // [5.2], cofactor 1
	return digest(s.newHash(), []byte{s.octet, 0x03}, s.pointToString(gamma), []byte{0x00})
}

type proof struct {
	pk, h, k, kB, kH, pi, beta []byte
	steps
}

// prove is ECVRF_prove [5.1]. The nonce is nil except for the one proof below that needs its own.
func (s *suite) prove(x *big.Int, alpha []byte, k *big.Int) proof {
	q := s.curve.Params().N
	y := s.mult(x, s.generator())
	pk := s.pointToString(y)
	h, way := s.encodeToCurve(pk, alpha)
	hString := s.pointToString(h)
	gamma := s.mult(x, h)
	if k == nil {
		k = nonce(q, s.newHash, x, hString)
	}
	kB, kH := s.mult(k, s.generator()), s.mult(k, h)
	c := s.challenge(y, h, gamma, kB, kH)
	sum := new(big.Int).Mul(c, x)
	sum.Add(sum, k).Mod(sum, q)
	pi := slices.Concat(s.pointToString(gamma), i2osp(c, s.cLen), i2osp(sum, s.size()))
	return proof{pk, hString, i2osp(k, s.size()), s.pointToString(kB), s.pointToString(kH), pi, s.proofToHash(gamma), way}
}

// Why a proof is refused, in the order of the steps of ECVRF_verify.
var (
	errKey      = errors.New("the key is no point")
	errInfinity = errors.New("the key is the point at infinity")
	errLength   = errors.New("pi has the wrong length")
	errGamma    = errors.New("Gamma is no point")
	errS        = errors.New("s is not smaller than q")
	errC        = errors.New("the challenge is a different one")
)

// verify is ECVRF_verify with validate_key = TRUE [5.3]. It gives beta, or the reason why the proof is refused.
func (s *suite) verify(pk, alpha, pi []byte) ([]byte, error) {
	y, valid := s.stringToPoint(pk)
	if !valid {
		return nil, errKey
	}
	if y.x.Sign() == 0 && y.y.Sign() == 0 { // [5.4.5]
		return nil, errInfinity
	}
	n := s.size()
	if len(pi) != 1+n+s.cLen+n { // [5.4.4]
		return nil, errLength
	}
	gamma, valid := s.stringToPoint(pi[:1+n])
	if !valid {
		return nil, errGamma
	}
	c, sNumber := os2ip(pi[1+n:1+n+s.cLen]), os2ip(pi[1+n+s.cLen:])
	if sNumber.Cmp(s.curve.Params().N) >= 0 {
		return nil, errS
	}
	h, _ := s.encodeToCurve(pk, alpha)
	u := s.combine(sNumber, s.generator(), c, y)
	v := s.combine(sNumber, h, c, gamma)
	if s.challenge(y, h, gamma, u, v).Cmp(c) != 0 {
		return nil, errC
	}
	return s.proofToHash(gamma), nil
}

// ---------------------------------------------------------------------------------------------------- the count

type group struct {
	name  string
	cases int
}

// Everything that has to be compared.
var plan = []group{
	{"RFC 9381, B.1: 3 vectors of ECVRF-P256-SHA256-TAI, all values", 3 * 9},
	{"RFC 9381, B.2: 3 vectors of ECVRF-P256-SHA256-SSWU, all values", 3 * 12},
	{"RFC 9380, J.1.2: 5 messages for P-256, u, Q and P", 5 * 5},
	{"RFC 9380, J.2.2: 5 messages for P-384, u, Q and P", 5 * 5},
	{"RFC 9380, J.3.2: 5 messages for P-521, u, Q and P", 5 * 5},
	{"RFC 6979, A.2.5: P-256, public key, k and r of 10 signatures", 2 + 10*2},
	{"RFC 6979, A.2.6: P-384, public key, k and r of 10 signatures", 2 + 10*2},
	{"RFC 6979, A.2.7: P-521, public key, k and r of 10 signatures", 2 + 10*2},
	{"ECVRF-P384-SHA384-TAI: 3 vectors, all values", 3 * 9},
	{"ECVRF-P384-SHA384-SSWU: 3 vectors, all values", 3 * 13},
	{"ECVRF-P521-SHA512-SSWU: 3 vectors, all values", 3 * 13},
	{"ECVRF-P384-SHA384-TAI: 256 more proofs, one hash over all", 256 + 1},
	{"ECVRF-P384-SHA384-SSWU: 256 more proofs, one hash over all", 256 + 1},
	{"ECVRF-P521-SHA512-SSWU: 256 more proofs, one hash over all", 256 + 1},
	{"ECVRF-P384-SHA384-TAI: refused", 3*18 + 1},
	{"ECVRF-P384-SHA384-SSWU: refused", 3*18 + 1},
	{"ECVRF-P521-SHA512-SSWU: refused", 3 * 21},
}

type tally struct {
	done   map[string]int
	failed int
}

// check counts one case for the group whose name in the plan starts with prefix.
func (t *tally) check(prefix, what string, ok bool) {
	i := slices.IndexFunc(plan, func(g group) bool { return strings.HasPrefix(g.name, prefix) })
	t.done[plan[i].name]++
	if !ok {
		t.failed++
		fmt.Printf("WRONG: %s: %s\n", prefix, what)
	}
}

func (t *tally) equal(prefix, what string, got, want []byte) {
	t.check(prefix, fmt.Sprintf("%s is %x, expected %x", what, got, want), len(want) > 0 && bytes.Equal(got, want))
}

func (t *tally) print() (good bool) {
	good = t.failed == 0
	fmt.Print("| verify.go | planned | done |\n|---|---:|---:|\n")
	for _, g := range plan {
		fmt.Printf("| %s | %d | %d |\n", g.name, g.cases, t.done[g.name])
		good = good && g.cases == t.done[g.name]
	}
	fmt.Printf("\nWrong: %d\n", t.failed)
	return good
}

// ---------------------------------------------------------------------------------------------------- what the RFCs print

func must[T any](v T, err error) T {
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	return v
}

// part is the text between two headings. The table of contents is indented, so it does not match.
func part(text, from, to string) string {
	_, text, _ = strings.Cut(text, "\n"+from)
	text, _, _ = strings.Cut(text, "\n"+to)
	return text
}

// printed gives the hex digits after "label =", which may go on in the next lines. A number with an odd count of digits,
// as RFC 6979 prints them for P-521, gets a zero in front.
func printed(text, label string) []byte {
	m := regexp.MustCompile(`(?m)^ *` + regexp.QuoteMeta(label) + ` *=\s*((?:[0-9A-Fa-f]+\s+)+)`).FindStringSubmatch(text + "\n")
	if m == nil {
		return nil
	}
	digits := strings.Join(strings.Fields(m[1]), "")
	return must(hex.DecodeString(strings.Repeat("0", len(digits)%2) + digits))
}

func checkRFC9381(t *tally, text string) {
	for _, c := range []struct {
		s        *suite
		from, to string
	}{{p256TAI, "B.1.  ", "B.2.  "}, {p256SSWU, "B.2.  ", "B.3.  "}} {
		group := "RFC 9381, " + c.from[:3]
		for _, example := range regexp.MustCompile(`(?m)^ +Example \d+:$`).Split(part(text, c.from, c.to), -1)[1:] {
			alpha := printed(example, "alpha")
			got := c.s.prove(os2ip(printed(example, "SK = x")), alpha, nil)
			t.equal(group, "PK", got.pk, printed(example, "PK"))
			t.equal(group, "H", got.h, printed(example, "H"))
			t.equal(group, "k", got.k, printed(example, "k"))
			t.equal(group, "U", got.kB, printed(example, "U = k*B"))
			t.equal(group, "V", got.kH, printed(example, "V = k*H"))
			t.equal(group, "pi", got.pi, printed(example, "pi"))
			t.equal(group, "beta", got.beta, printed(example, "beta"))
			if c.s.h2c == nil {
				t.check(group, "ctr", strings.Contains(example, fmt.Sprintf("succeeded on ctr = %d\n", got.ctr)))
			} else {
				t.equal(group, "uniform_bytes", got.uniform, printed(example, "In SSWU: uniform_bytes"))
				t.equal(group, "u", i2osp(got.u, 32), printed(example, "In SSWU: u"))
				t.equal(group, "x1", i2osp(got.x1, 32), printed(example, "In SSWU: x1"))
				t.check(group, "gx1", strings.Contains(example, "gx1 is a "+map[bool]string{true: "square", false: "nonsquare"}[got.square]))
			}
			beta, err := c.s.verify(printed(example, "PK"), alpha, printed(example, "pi"))
			t.check(group, "verify", err == nil && bytes.Equal(beta, printed(example, "beta")))
		}
	}
}

func checkRFC9380(t *tally, text string) {
	for _, c := range []struct {
		e        *encoding
		from, to string
	}{{p256NU, "J.1.2.", "J.2."}, {p384NU, "J.2.2.", "J.3."}, {p521NU, "J.3.2.", "J.4."}} {
		vectors := part(text, c.from, c.to)
		dst := regexp.MustCompile(`(?m)^ +dst += (\S+)$`).FindStringSubmatch(vectors)[1]
		for _, block := range regexp.MustCompile(`(?m)^ +msg +=`).Split(vectors, -1)[1:] {
			msg, values, _ := strings.Cut(block, "P.x")
			q, way := c.e.encodeToCurve([]byte(strings.Join(strings.Fields(msg), "")), []byte(dst))
			for label, n := range map[string]*big.Int{"P.x": q.x, "P.y": q.y, "u[0]": way.u, "Q.x": way.q.x, "Q.y": way.q.y} {
				t.equal("RFC 9380, "+c.from[:5], label, i2osp(n, (c.e.curve.Params().BitSize+7)/8), printed("P.x"+values, label))
			}
		}
	}
}

func checkRFC6979(t *tally, text string) {
	hashes := map[string]func() hash.Hash{"1": sha1.New, "224": sha256.New224, "256": sha256.New, "384": sha512.New384, "512": sha512.New}
	for _, c := range []struct {
		s        *suite
		from, to string
	}{{p256TAI, "A.2.5.", "A.2.6."}, {p384TAI, "A.2.6.", "A.2.7."}, {p521SSWU, "A.2.7.", "A.2.8."}} {
		group, q, keys := "RFC 6979, "+c.from[:5], c.s.curve.Params().N, part(text, c.from, c.to)
		x := os2ip(printed(keys, "x"))
		public := c.s.mult(x, c.s.generator())
		t.equal(group, "Ux", i2osp(public.x, c.s.size()), printed(keys, "Ux"))
		t.equal(group, "Uy", i2osp(public.y, c.s.size()), printed(keys, "Uy"))
		heading := regexp.MustCompile(`With SHA-(\d+), message = "(\w+)":`)
		for _, at := range heading.FindAllStringSubmatchIndex(keys, -1) {
			k := nonce(q, hashes[keys[at[2]:at[3]]], x, []byte(keys[at[4]:at[5]]))
			r := c.s.mult(k, c.s.generator()).x
			t.equal(group, "k", i2osp(k, c.s.size()), printed(keys[at[1]:], "k"))
			t.equal(group, "r", i2osp(r.Mod(r, q), c.s.size()), printed(keys[at[1]:], "r"))
		}
	}
}

// ---------------------------------------------------------------------------------------------------- the new vectors

type octets []byte

func (o *octets) UnmarshalText(text []byte) (err error) {
	*o, err = hex.DecodeString(string(text))
	return err
}

type document struct {
	Suites []struct {
		Name    string   `json:"suite"`
		Octet   octets   `json:"suite_string"`
		Vectors []vector `json:"vectors"`
		More    struct {
			Count  int    `json:"count"`
			SHA384 octets `json:"sha384"`
			SHA512 octets `json:"sha512"`
		} `json:"more_cases"`
	} `json:"suites"`
}

type vector struct {
	SK      octets `json:"SK"`
	PK      octets `json:"PK"`
	Alpha   octets `json:"alpha"`
	Ctr     *int   `json:"ctr"`
	Uniform octets `json:"uniform_bytes"`
	U       octets `json:"u"`
	X1      octets `json:"x1"`
	Square  *bool  `json:"gx1_is_square"`
	Q       struct {
		X octets `json:"x"`
		Y octets `json:"y"`
	} `json:"Q"`
	H    octets `json:"H"`
	K    octets `json:"k"`
	KB   octets `json:"kB"`
	KH   octets `json:"kH"`
	Pi   octets `json:"pi"`
	Beta octets `json:"beta"`
}

func checkVectors(t *tally, s *suite, vectors []vector) {
	group := s.name + ": 3 vectors"
	for _, v := range vectors {
		got := s.prove(os2ip(v.SK), v.Alpha, nil)
		t.equal(group, "PK", got.pk, v.PK)
		t.equal(group, "H", got.h, v.H)
		t.equal(group, "k", got.k, v.K)
		t.equal(group, "k*B", got.kB, v.KB)
		t.equal(group, "k*H", got.kH, v.KH)
		t.equal(group, "pi", got.pi, v.Pi)
		t.equal(group, "beta", got.beta, v.Beta)
		if s.h2c == nil {
			t.check(group, "ctr", v.Ctr != nil && *v.Ctr == got.ctr)
		} else {
			t.equal(group, "uniform_bytes", got.uniform, v.Uniform)
			t.equal(group, "u", i2osp(got.u, s.size()), v.U)
			t.equal(group, "x1", i2osp(got.x1, s.size()), v.X1)
			t.check(group, "gx1", v.Square != nil && *v.Square == got.square)
			t.equal(group, "Q", append(i2osp(got.q.x, s.size()), i2osp(got.q.y, s.size())...), slices.Concat(v.Q.X, v.Q.Y))
		}
		beta, err := s.verify(v.PK, v.Alpha, v.Pi)
		t.check(group, "verify", err == nil && bytes.Equal(beta, v.Beta))
	}
}

// checkMore makes the keys and inputs of the rule that stands in the JSON file. For P-384 a hash gives the keys, for
// P-521 they are those of the first and the third vector in turn.
func checkMore(t *tally, s *suite, vectors []vector, count int, want []byte) {
	group, all := s.name+": 256 more", s.newHash()
	for i := range count {
		number := []byte{byte(i >> 8), byte(i)}
		x := os2ip(digest(s.newHash(), []byte("ECVRF test key"), number))
		x.Mod(x, s.curve.Params().N)
		if s == p521SSWU {
			if len(vectors) != 3 {
				return
			}
			x = os2ip(vectors[2*(i%2)].SK)
		}
		hashed := digest(s.newHash(), []byte("ECVRF test alpha"), number)
		alpha := hashed[:i%(len(hashed)+1)]
		got := s.prove(x, alpha, nil)
		beta, err := s.verify(got.pk, alpha, got.pi)
		t.check(group, fmt.Sprintf("verify, case %d", i), err == nil && bytes.Equal(beta, got.beta))
		all.Write(slices.Concat(got.pk, got.pi, got.beta))
	}
	t.equal(group, "hash over all", all.Sum(nil), want)
}

func checkRefused(t *tally, s, other *suite, vectors []vector) {
	n := s.size()
	p, q := s.curve.Params().P, s.curve.Params().N
	compressed := func(x *big.Int) []byte { return append([]byte{0x02}, i2osp(x, n)...) }
	onCurve := func(x *big.Int) bool { _, valid := s.stringToPoint(compressed(x)); return valid }
	one := big.NewInt(1)
	room := p.BitLen() < 8*n-1 // for P-521, 66 octets hold every number + p or + q too

	try := func(name string, pk, alpha, pi []byte, want error) {
		beta, err := s.verify(pk, alpha, pi)
		t.check(s.name+": refused", fmt.Sprintf("%s: got %v, expected %v", name, err, want), err == want && beta == nil)
	}
	for _, v := range vectors {
		gamma, c, sString := v.Pi[:1+n], v.Pi[1+n:1+n+s.cLen], v.Pi[1+n+s.cLen:]
		changed := func(b []byte, at int) []byte {
			b = slices.Clone(b)
			b[at] ^= 1
			return b
		}
		try("alpha with another first octet", v.PK, changed(v.Alpha, 0), v.Pi, errC)
		try("alpha without its last octet", v.PK, v.Alpha[:len(v.Alpha)-1], v.Pi, errC)
		try("Gamma with the other sign", v.PK, v.Alpha, slices.Concat(changed(gamma, 0), c, sString), errC)
		try("c with another first octet", v.PK, v.Alpha, slices.Concat(gamma, changed(c, 0), sString), errC)
		try("s with another last octet", v.PK, v.Alpha, slices.Concat(gamma, c, changed(sString, n-1)), errC)

		if k := slices.IndexFunc(vectors, func(o vector) bool { return !bytes.Equal(o.PK, v.PK) }); k >= 0 {
			try("the key of another vector", vectors[k].PK, v.Alpha, v.Pi, errC)
		}
		try("the proof of the other suite", v.PK, v.Alpha, other.prove(os2ip(v.SK), v.Alpha, nil).pi, errC)

		try("s = q", v.PK, v.Alpha, slices.Concat(gamma, c, i2osp(q, n)), errS)
		try("s with all bits set", v.PK, v.Alpha, slices.Concat(gamma, c, bytes.Repeat([]byte{0xff}, n)), errS)

		off := os2ip(gamma[1:])
		for onCurve(off) {
			off.Add(off, one)
		}
		try("Gamma not on the curve", v.PK, v.Alpha, slices.Concat(compressed(off), c, sString), errGamma)
		try("the key not on the curve", compressed(off), v.Alpha, v.Pi, errKey)
		small := new(big.Int)
		for !onCurve(small) {
			small.Add(small, one)
		}
		try("Gamma with x + p for x", v.PK, v.Alpha, slices.Concat(compressed(small.Add(small, p)), c, sString), errGamma)

		try("Gamma at infinity, one octet 0x00", v.PK, v.Alpha, slices.Concat([]byte{0}, c, sString), errLength)
		try("Gamma at infinity, filled up with zeros", v.PK, v.Alpha, slices.Concat(make([]byte, 1+n), c, sString), errGamma)
		try("the key at infinity, one octet 0x00", []byte{0}, v.Alpha, v.Pi, errInfinity)
		try("the key at infinity, filled up with zeros", make([]byte, 1+n), v.Alpha, v.Pi, errKey)

		try("pi without its last octet", v.PK, v.Alpha, v.Pi[:len(v.Pi)-1], errLength)
		try("pi with one octet more", v.PK, v.Alpha, append(slices.Clone(v.Pi), 0), errLength)

		if room {
			plus := func(b []byte, m *big.Int) []byte { return i2osp(new(big.Int).Add(os2ip(b), m), n) }
			try("s + q", v.PK, v.Alpha, slices.Concat(gamma, c, plus(sString, q)), errS)
			try("Gamma with its own x + p", v.PK, v.Alpha, slices.Concat(gamma[:1], plus(gamma[1:], p), c, sString), errGamma)
			try("the key with its own x + p", slices.Concat(v.PK[:1], plus(v.PK[1:], p)), v.Alpha, v.Pi, errKey)
		}
	}
	if room {
		return
	}

	// s + q leaves U and V as they are, so only the check "s >= q" [5.4.4, step 8] can refuse it. For P-384 it has room
	// in qLen octets only when s is very small, which a secret key of 1 and a small nonce give after a few tries.
	limit := new(big.Int).Lsh(one, uint(8*n))
	for k := int64(1); k < 1000; k++ {
		good := s.prove(one, []byte("sample"), big.NewInt(k))
		sum := new(big.Int).Add(os2ip(good.pi[1+n+s.cLen:]), q)
		if _, err := s.verify(good.pk, []byte("sample"), good.pi); err == nil && sum.Cmp(limit) < 0 {
			try("s + q", good.pk, []byte("sample"), slices.Concat(good.pi[:1+n+s.cLen], i2osp(sum, n)), errS)
			break
		}
	}
}

func main() {
	if len(os.Args) != 4 {
		fmt.Println("usage: go run verify.go RFC_FOLDER ecvrf-p384.json ecvrf-p521.json")
		os.Exit(2)
	}
	rfc := func(name string) string { return string(must(os.ReadFile(filepath.Join(os.Args[1], name)))) }
	t := &tally{done: map[string]int{}}

	checkRFC9381(t, rfc("rfc9381.txt"))
	checkRFC9380(t, rfc("rfc9380.txt"))
	checkRFC6979(t, rfc("rfc6979.txt"))

	for _, f := range []struct {
		path          string
		suites, other []*suite // proofs of the other suite have to be refused
	}{
		{os.Args[2], []*suite{p384TAI, p384SSWU}, []*suite{p384SSWU, p384TAI}},
		{os.Args[3], []*suite{p521SSWU}, []*suite{p521with6}},
	} {
		var file document
		if err := json.Unmarshal(must(os.ReadFile(f.path)), &file); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		for i, s := range f.suites {
			if len(file.Suites) != len(f.suites) || file.Suites[i].Name != s.name || !bytes.Equal(file.Suites[i].Octet, []byte{s.octet}) {
				fmt.Println(f.path, "does not have the suite", s.name)
				os.Exit(1)
			}
			vectors, more := file.Suites[i].Vectors, file.Suites[i].More
			checkVectors(t, s, vectors)
			checkMore(t, s, vectors, more.Count, map[int][]byte{48: more.SHA384, 64: more.SHA512}[s.newHash().Size()])
			checkRefused(t, s, f.other[i], vectors)
		}
	}

	if !t.print() {
		os.Exit(1)
	}
}
