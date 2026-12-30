// Computes the vectors with github.com/cloudflare/circl/hpke, prints VECTOR SIDE FIELD HEX.
// The curve arithmetic below it is crypto/ecdh of Go; DeriveKeyPair, the KEM, the key schedule and psk mode are CIRCL's.
package main

import (
	"bufio"
	"bytes"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/cloudflare/circl/hpke"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	b, err := hex.DecodeString(s)
	*h = b
	return err
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func must(m encoding.BinaryMarshaler) []byte {
	b, err := m.MarshalBinary()
	check(err)
	return b
}

func changed(value []byte, at int) []byte {
	bad := bytes.Clone(value)
	bad[at] ^= 1
	return bad
}

func main() {
	data, err := os.ReadFile(os.Args[1])
	check(err)
	var vectors []struct {
		Mode                                   int
		KEM                                    hpke.KEM  `json:"kem_id"`
		KDF                                    hpke.KDF  `json:"kdf_id"`
		AEAD                                   hpke.AEAD `json:"aead_id"`
		Info, IkmR, IkmE, Psk, SkRm, PkRm, Enc hexBytes
		PskID                                  hexBytes `json:"psk_id"`
		Encryptions                            []struct{ Aad, Pt, Ct hexBytes }
		Exports                                []struct {
			Context hexBytes `json:"exporter_context"`
			L       uint
		}
	}
	check(json.Unmarshal(data, &vectors))
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()

	for n, v := range vectors {
		put := func(side, field string, value []byte) {
			text := hex.EncodeToString(value)
			if text == "" {
				text = "-"
			}
			fmt.Fprintln(out, n, side, field, text)
		}
		refused := func(field string, err error) {
			result := "accepted"
			if err != nil {
				result = "refused"
			}
			fmt.Fprintln(out, n, "refuse", field, result)
		}

		// The KEM on the sender's side, from the seeds.
		scheme := v.KEM.Scheme()
		pkR, skR := scheme.DeriveKeyPair(v.IkmR)
		pkE, skE := scheme.DeriveKeyPair(v.IkmE)
		put("make", "skRm", must(skR))
		put("make", "pkRm", must(pkR))
		put("make", "skEm", must(skE))
		put("make", "pkEm", must(pkE))
		enc, sharedSecret, err := scheme.EncapsulateDeterministically(pkR, v.IkmE)
		check(err)
		put("make", "enc", enc)
		put("make", "shared_secret", sharedSecret)

		// On the receiver's side, from the file.
		sk, err := scheme.UnmarshalBinaryPrivateKey(v.SkRm)
		check(err)
		sharedSecret, err = scheme.Decapsulate(sk, v.Enc)
		check(err)
		put("open", "shared_secret", sharedSecret)
		_, err = scheme.Decapsulate(sk, changed(v.Enc, 40))
		refused("enc", err)
		_, err = scheme.UnmarshalBinaryPublicKey(changed(v.PkRm, 40))
		refused("pkRm", err)

		if v.AEAD == 0xffff {
			continue // CIRCL has no export-only AEAD
		}
		suite := hpke.NewSuite(v.KEM, v.KDF, v.AEAD)
		sender, err := suite.NewSender(pkR, v.Info)
		check(err)
		receiver, err := suite.NewReceiver(sk, v.Info)
		check(err)
		var sealer hpke.Sealer
		var opener hpke.Opener
		if v.Mode == 0 {
			enc, sealer, err = sender.Setup(bytes.NewReader(v.IkmE))
			check(err)
			opener, err = receiver.Setup(v.Enc)
		} else {
			enc, sealer, err = sender.SetupPSK(bytes.NewReader(v.IkmE), v.Psk, v.PskID)
			check(err)
			opener, err = receiver.SetupPSK(v.Enc, v.Psk, v.PskID)
		}
		check(err)
		if !bytes.Equal(enc, must(pkE)) {
			panic("Setup did not use the seed")
		}

		// The serialized context: role, three ids, then exporter_secret, key, base_nonce, sequence number.
		context := must(sealer)[7:]
		for _, field := range []string{"exporter_secret", "key", "base_nonce"} {
			size := int(context[0])
			put("make", field, context[1:1+size])
			context = context[1+size:]
		}

		_, err = opener.Open(changed(v.Encryptions[0].Ct, 0), v.Encryptions[0].Aad)
		refused("ct", err)
		for i, e := range v.Encryptions {
			ct, err := sealer.Seal(e.Pt, e.Aad)
			check(err)
			put("make", fmt.Sprintf("encryptions[%d].ct", i), ct)
			pt, err := opener.Open(e.Ct, e.Aad)
			check(err)
			put("open", fmt.Sprintf("encryptions[%d].pt", i), pt)
		}
		for i, x := range v.Exports {
			field := fmt.Sprintf("exports[%d].exported_value", i)
			put("make", field, sealer.Export(x.Context, x.L))
			put("open", field, opener.Export(x.Context, x.L))
		}
	}
}
