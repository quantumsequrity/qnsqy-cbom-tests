// The Go side of the trial: crypto/mldsa and crypto/x509 of the Go library, nothing else.
// It prints public values only, never a key.
package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

func check(err error) {
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func file(name string) []byte {
	b, err := os.ReadFile(name)
	check(err)
	return b
}

func base64File(name string) []byte {
	b, err := base64.StdEncoding.DecodeString(string(file(name)))
	check(err)
	return b
}

// privateKey returns the ML-DSA key of a PEM file that may hold other keys too.
func privateKey(name string) *mldsa.PrivateKey {
	rest := file(name)
	last := errors.New("no ML-DSA key in this file")
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			check(last)
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			last = err
			continue
		}
		if k, ok := key.(*mldsa.PrivateKey); ok {
			return k
		}
	}
}

func main() {
	arg := os.Args[1:]
	switch arg[0] {
	case "public": // KEYFILE: the public key in base64
		fmt.Println(base64.StdEncoding.EncodeToString(privateKey(arg[1]).PublicKey().Bytes()))
	case "sign", "sign-deterministic": // KEYFILE FILE: the signature in base64
		k := privateKey(arg[1])
		f := k.SignDeterministic
		if arg[0] == "sign" {
			f = func(m []byte, o crypto.SignerOpts) ([]byte, error) { return k.Sign(nil, m, o) }
		}
		sig, err := f(file(arg[2]), &mldsa.Options{})
		check(err)
		fmt.Println(base64.StdEncoding.EncodeToString(sig))
	case "verify": // PUBLIC FILE SIGNATURE, the first and the last as base64 files
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), base64File(arg[1]))
		check(err)
		check(mldsa.Verify(pk, file(arg[2]), base64File(arg[3]), nil))
		fmt.Println("accepted")
	case "write": // KEYFILE NEWFILE: the same key in the form that Go writes
		der, err := x509.MarshalPKCS8PrivateKey(privateKey(arg[1]))
		check(err)
		check(os.WriteFile(arg[2], pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	default:
		check(errors.New("public, sign, sign-deterministic, verify or write"))
	}
}
