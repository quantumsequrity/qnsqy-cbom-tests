// server.go: Go's own net/http over TLS. Without flags beside -port and -cert everything stays as Go sets it.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
)

func main() {
	addr := flag.String("addr", "", "address")
	certs := flag.String("cert", "", "names of certificates in certs/, with commas")
	version := flag.String("version", "", "1.2 or 1.3: only this one")
	groups := flag.String("groups", "", "p384 or mlkem: only this one")
	client := flag.Bool("client", false, "ask for a client certificate")
	sni := flag.String("sni", "", "refuse every other server name")
	flag.Parse()
	c := &tls.Config{}
	for _, n := range strings.Split(*certs, ",") {
		pair, err := tls.LoadX509KeyPair("certs/"+n+".crt", "certs/"+n+".key")
		if err != nil {
			log.Fatal(err)
		}
		c.Certificates = append(c.Certificates, pair)
	}
	switch *version {
	case "1.2":
		c.MaxVersion = tls.VersionTLS12
	case "1.3":
		c.MinVersion = tls.VersionTLS13
	}
	switch *groups {
	case "p384":
		c.CurvePreferences = []tls.CurveID{tls.CurveP384}
	case "mlkem":
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if *client {
		pem, err := os.ReadFile("certs/client.crt")
		if err != nil {
			log.Fatal(err)
		}
		c.ClientCAs = x509.NewCertPool()
		c.ClientCAs.AppendCertsFromPEM(pem)
		c.ClientAuth = tls.RequireAndVerifyClientCert
	}
	if *sni != "" {
		c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if h.ServerName != *sni {
				return nil, errors.New("no such name")
			}
			return nil, nil
		}
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	log.Fatal((&http.Server{Addr: *addr, TLSConfig: c}).ListenAndServeTLS("", ""))
}
