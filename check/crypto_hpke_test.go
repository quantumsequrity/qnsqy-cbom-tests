// Computes the vectors with crypto/hpke of the Go standard library, prints VECTOR SIDE FIELD HEX.
//
// The public functions of the package take no seed and do not show the shared secret, so this file is put into a copy
// of the package (src/crypto/hpke) and uses the door that the package's own test has: setupDerandomizedEncap in
// hpke_test.go. The package itself is not changed. It has the base mode only; for psk vectors this does the KEM.
package hpke

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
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

func TestVectorFile(t *testing.T) {
	data, err := os.ReadFile(os.Getenv("HPKE_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Mode                              int
		KEM                               uint16 `json:"kem_id"`
		KDF                               uint16 `json:"kdf_id"`
		AEAD                              uint16 `json:"aead_id"`
		Info, IkmR, IkmE, SkRm, PkRm, Enc hexBytes
		Encryptions                       []struct{ Aad, Pt, Ct hexBytes }
		Exports                           []struct {
			Context hexBytes `json:"exporter_context"`
			L       int
		}
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(os.Getenv("HPKE_OUT"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	out := bufio.NewWriter(file)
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
		must := func(value []byte, err error) []byte {
			if err != nil {
				t.Fatal(n, err)
			}
			return value
		}
		changed := func(value []byte, at int) []byte {
			bad := append([]byte(nil), value...)
			bad[at] ^= 1
			return bad
		}

		kem, err := NewKEM(v.KEM)
		if err != nil {
			t.Fatal(n, err)
		}

		// The KEM on the sender's side, from the seeds.
		skR, err := kem.DeriveKeyPair(v.IkmR)
		if err != nil {
			t.Fatal(n, err)
		}
		skE, err := kem.DeriveKeyPair(v.IkmE)
		if err != nil {
			t.Fatal(n, err)
		}
		pkR := skR.PublicKey()
		put("make", "skRm", must(skR.Bytes()))
		put("make", "pkRm", pkR.Bytes())
		put("make", "skEm", must(skE.Bytes()))
		put("make", "pkEm", skE.PublicKey().Bytes())
		setupDerandomizedEncap(t, v.IkmE, pkR)
		sharedSecret, enc, err := pkR.encap()
		if err != nil {
			t.Fatal(n, err)
		}
		put("make", "enc", enc)
		put("make", "shared_secret", sharedSecret)

		// On the receiver's side, from the file.
		sk, err := kem.NewPrivateKey(v.SkRm)
		if err != nil {
			t.Fatal(n, err)
		}
		put("open", "shared_secret", must(sk.decap(v.Enc)))
		_, err = sk.decap(changed(v.Enc, 40))
		refused("enc", err)
		_, err = kem.NewPublicKey(changed(v.PkRm, 40))
		refused("pkRm", err)

		if v.Mode != 0 {
			continue
		}
		kdf, err := NewKDF(v.KDF)
		if err != nil {
			t.Fatal(n, err)
		}
		aead, err := NewAEAD(v.AEAD)
		if err != nil {
			t.Fatal(n, err)
		}

		// The package keeps these four to itself. The same calls as in newContext in hpke.go.
		id := suiteID(v.KEM, v.KDF, v.AEAD)
		context := append([]byte{0}, must(kdf.labeledExtract(id, nil, "psk_id_hash", nil))...)
		context = append(context, must(kdf.labeledExtract(id, nil, "info_hash", v.Info))...)
		secret := must(kdf.labeledExtract(id, sharedSecret, "secret", nil))
		put("make", "key_schedule_context", context)
		put("make", "secret", secret)
		put("make", "key", must(kdf.labeledExpand(id, secret, "key", context, uint16(aead.keySize()))))
		put("make", "exporter_secret", must(kdf.labeledExpand(id, secret, "exp", context, uint16(kdf.size()))))

		enc, sender, err := NewSender(pkR, kdf, aead, v.Info)
		if err != nil {
			t.Fatal(n, err)
		}
		if string(enc) != string(skE.PublicKey().Bytes()) {
			t.Fatal(n, "NewSender did not use the seed")
		}
		put("make", "base_nonce", sender.baseNonce)
		for i, e := range v.Encryptions {
			put("make", fmt.Sprintf("encryptions[%d].nonce", i), sender.nextNonce())
			put("make", fmt.Sprintf("encryptions[%d].ct", i), must(sender.Seal(e.Aad, e.Pt)))
		}

		recipient, err := NewRecipient(v.Enc, sk, kdf, aead, v.Info)
		if err != nil {
			t.Fatal(n, err)
		}
		if len(v.Encryptions) > 0 {
			_, err = recipient.Open(v.Encryptions[0].Aad, changed(v.Encryptions[0].Ct, 0))
			refused("ct", err)
		}
		for i, e := range v.Encryptions {
			put("open", fmt.Sprintf("encryptions[%d].pt", i), must(recipient.Open(e.Aad, e.Ct)))
		}
		for i, x := range v.Exports {
			field := fmt.Sprintf("exports[%d].exported_value", i)
			put("make", field, must(sender.Export(string(x.Context), x.L)))
			put("open", field, must(recipient.Export(string(x.Context), x.L)))
		}
	}
}
