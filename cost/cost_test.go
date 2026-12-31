// What a P-384 certificate authority costs in a TLS handshake where both sides show a certificate,
// as between the API server of Kubernetes, the kubelets and the other clients.
// Keys are made in memory for each run and nothing is written.
package cost

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

type holder struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func issue(b *testing.B, curve elliptic.Curve, by *holder, name string) *holder {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		b.Fatal(err)
	}
	want := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	parent, signer := want, key
	if by == nil {
		want.IsCA, want.BasicConstraintsValid = true, true
		want.KeyUsage, want.ExtKeyUsage, want.DNSNames = x509.KeyUsageCertSign, nil, nil
	} else {
		parent, signer = by.cert, by.key
	}
	der, err := x509.CreateCertificate(rand.Reader, want, parent, &key.PublicKey, signer)
	if err != nil {
		b.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		b.Fatal(err)
	}
	return &holder{cert, key}
}

func (h *holder) forTLS() []tls.Certificate {
	return []tls.Certificate{{Certificate: [][]byte{h.cert.Raw}, PrivateKey: h.key}}
}

func handshakes(b *testing.B, ca, leaf elliptic.Curve) {
	servers, clients := issue(b, ca, nil, "server-ca"), issue(b, ca, nil, "client-ca")
	server, client := issue(b, leaf, servers, "server"), issue(b, leaf, clients, "client")
	trustServers, trustClients := x509.NewCertPool(), x509.NewCertPool()
	trustServers.AddCert(servers.cert)
	trustClients.AddCert(clients.cert)
	forServer := &tls.Config{Certificates: server.forTLS(), ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trustClients, SessionTicketsDisabled: true}
	forClient := &tls.Config{Certificates: client.forTLS(), RootCAs: trustServers, ServerName: "server"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		one, two := net.Pipe()
		done := make(chan error, 1)
		s, c := tls.Server(one, forServer), tls.Client(two, forClient)
		go func() { done <- s.Handshake() }()
		if err := c.Handshake(); err != nil {
			b.Fatal(err)
		}
		if err := <-done; err != nil {
			b.Fatal(err)
		}
		state := c.ConnectionState()
		if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
			b.Fatalf("not the handshake that we want to measure: %v %v", state.Version, state.CurveID)
		}
		one.Close()
		two.Close()
	}
}

func BenchmarkMutualTLS(b *testing.B) {
	b.Run("CAs_P-256_certificates_P-256", func(b *testing.B) { handshakes(b, elliptic.P256(), elliptic.P256()) })
	b.Run("CAs_P-384_certificates_P-256", func(b *testing.B) { handshakes(b, elliptic.P384(), elliptic.P256()) })
	b.Run("CAs_P-384_certificates_P-384", func(b *testing.B) { handshakes(b, elliptic.P384(), elliptic.P384()) })
}
