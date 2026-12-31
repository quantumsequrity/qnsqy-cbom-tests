// Which clients reach Serve and Funnel when tailscaled runs with GODEBUG=tlskex=pq, and what else does the setting touch?
//
// The Dockerfile puts this file into Tailscale's source as tstest/pqtrial/trial_test.go, because it uses Tailscale's own
// control server, DERP server and certificate authority for tests. The tailscaled programs are the released ones.
// Everything runs on 127.0.0.1. All keys are made at the start and go away with the container.
package pqtrial

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/tempfork/acme"
	"tailscale.com/tstest/acmetest"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/util/must"
)

const (
	planned = 61
	domain  = "tail-scale.ts.net"
	site    = "a." + domain // the node under test
	stable  = "1.106.6"     // the programs lie in /1.106.6 and /1.107.297
	dev     = "1.107.297"
)

var measured, good int

var hello = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello from the backend\n") })

func check(what, got, want string) {
	measured++
	if got == want {
		good++
		fmt.Printf("ok   %s: %s\n", what, got)
	} else {
		fmt.Printf("BAD  %s: %s\n     expected: %s\n", what, got, want)
	}
}

func name(version, tlskex string) string {
	if tlskex == "" {
		return version + " without the setting"
	}
	return version + " with GODEBUG=tlskex=" + tlskex
}

func TestTrial(t *testing.T) {
	fmt.Println("== the programs")
	for _, x := range []struct{ version, goVersion, wrong string }{
		{stable, "go1.27.4", "starts as if nothing was said"},
		{dev, "go1.27.5", "panic: crypto/tls: unknown GODEBUG setting tlskex=foo"},
	} {
		out := string(must.Get(exec.Command("/"+x.version+"/tailscaled", "--version").Output()))
		check("tailscaled "+x.version+" is built with", regexp.MustCompile(`go1\.\d+\.\d+`).FindString(out), x.goVersion)
		// A value that does not exist shows whether a program reads the setting at all.
		cmd := exec.Command("/"+x.version+"/tailscaled", "--version")
		cmd.Env = []string{"GODEBUG=tlskex=foo"}
		b, err := cmd.CombinedOutput()
		got, _, _ := strings.Cut(string(b), "\n")
		if err == nil && string(b) == out {
			got = "starts as if nothing was said"
		}
		check("GODEBUG=tlskex=foo tailscaled --version, "+x.version, got, x.wrong)
	}

	const refused40, refused70 = "refused, alert 40", "refused, alert 70"
	clients := []struct {
		what         string
		offer        []string
		open, strict string // what has to come out where the setting is missing or not known, and where it holds
	}{
		{"X25519MLKEM768", []string{"-tls1_3", "-groups", "X25519MLKEM768"}, "TLSv1.3 X25519MLKEM768, HTTP 200", "TLSv1.3 X25519MLKEM768, HTTP 200"},
		{"only X25519", []string{"-tls1_3", "-groups", "X25519"}, "TLSv1.3 X25519, HTTP 200", refused40},
		{"only P-384", []string{"-tls1_3", "-groups", "P-384"}, "TLSv1.3 secp384r1, HTTP 200", refused40},
		{"only TLS 1.2", []string{"-tls1_2"}, "TLSv1.2, HTTP 200", refused70},
	}
	for _, x := range []struct {
		version, tlskex string
		strict          bool
		counters, log   string
	}{
		{stable, "pq", false, "serve_tls_pq does not exist, serve_tls_classic does not exist", "none"},
		{dev, "", false, "serve_tls_pq 2, serve_tls_classic 6", "none"},
		{dev, "pq", true, "serve_tls_pq 2, serve_tls_classic 0", "tls: no key exchanges supported by both client and server; tls: client offered only unsupported versions: [303 302 301]"},
	} {
		t.Run(x.version+x.tlskex, func(t *testing.T) {
			n := newNetwork(t, tls.X25519MLKEM768, tls.X25519MLKEM768, tls.X25519MLKEM768)
			a := n.start("a", x.version, x.tlskex, n.control.address())
			b := n.start("b", dev, "", n.plain.URL, "--outbound-http-proxy-listen=127.0.0.1:18080") // the client's side
			a.up()
			b.up()
			n.allowFunnel(a)
			web := httptest.NewServer(hello)
			t.Cleanup(web.Close)

			want := func(open, strict string) string {
				if x.strict {
					return strict
				}
				return open
			}
			ask := func(what string, where ...string) {
				fmt.Printf("\n== %s, %s\n", what, name(x.version, x.tlskex))
				for _, c := range clients {
					check("client offers "+c.what, n.openssl(append(where, c.offer...)...), want(c.open, c.strict))
				}
			}
			a.must(a.certificate()...)
			a.must("serve", "--bg", web.URL)
			serve := []string{"-proxy", "127.0.0.1:18080", "-connect", a.must("ip", "-4") + ":443"}
			ask("Serve", serve...)
			a.must("funnel", "--bg", web.URL)
			funnel := a.relay("127.0.0.1:18080")
			ask("Funnel", "-connect", funnel)

			fmt.Println("\n== the node's own view,", name(x.version, x.tlskex))
			check("tailscale debug metrics", a.counter("serve_tls_pq")+", "+a.counter("serve_tls_classic"), x.counters)
			check("handshake errors in the log of tailscaled", a.logged(`TLS handshake error from [^ ]+: (.*)`), x.log)
			if x.version != dev {
				return // 1.106.6 does not know the setting
			}

			fmt.Println("\n== Funnel, the certificate authority checks the node at a renewal (tls-alpn-01),", name(x.version, x.tlskex))
			for _, c := range []struct {
				offer        []tls.CurveID
				open, strict string
			}{
				{[]tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}, "TLS 1.3 X25519MLKEM768; new certificate", "TLS 1.3 X25519MLKEM768; new certificate"},
				// Of the classical groups, Go 1.27.5 takes P-384 first: https://github.com/golang/go/blob/go1.27.5/doc/godebug.md?plain=1#L157-L165
				{[]tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}, "TLS 1.3 CurveP384; new certificate", "refused, alert 40; then dns-01; new certificate"},
			} {
				check(fmt.Sprint("the authority offers ", c.offer), a.renew(funnel, c.offer), want(c.open, c.strict))
			}
			check("tailscale debug metrics", a.counter("cert_acme_tls_alpn01_success")+", "+a.counter("cert_acme_tls_alpn01_failure")+", "+a.counter("cert_acme_dns01_success"), want(
				"cert_acme_tls_alpn01_success 2, cert_acme_tls_alpn01_failure 0, cert_acme_dns01_success 1", // dns-01 was the first certificate
				"cert_acme_tls_alpn01_success 1, cert_acme_tls_alpn01_failure 1, cert_acme_dns01_success 2"))

			fmt.Println("\n== Serve with a backend that speaks TLS,", name(x.version, x.tlskex))
			for _, scheme := range []string{"https+insecure", "https"} {
				for _, c := range []struct {
					group        tls.CurveID
					open, strict string
				}{
					{tls.X25519MLKEM768, "HTTP 200; Serve to the backend: TLS 1.3 X25519MLKEM768", "HTTP 200; Serve to the backend: TLS 1.3 X25519MLKEM768"},
					{tls.X25519, "HTTP 200; Serve to the backend: TLS 1.3 X25519", "HTTP 502; Serve to the backend: refused"},
				} {
					backend := newTLSServer(t, hello, n.cert, c.group)
					a.must("serve", "--bg", strings.Replace(backend.URL, "https", scheme, 1))
					page := n.openssl(append(serve, "-tls1_3", "-groups", "X25519MLKEM768")...)
					check(fmt.Sprintf("%s:// backend offers only %s", scheme, c.group), page+"; Serve to the backend: "+backend.saw(), "TLSv1.3 X25519MLKEM768, "+want(c.open, c.strict))
				}
			}
			check("proxy errors in the log of tailscaled", a.logged(`http: proxy error: (.*)`), want("none", "remote error: tls: handshake failure"))
		})
	}

	fmt.Println("\n== the other TLS connections of tailscaled", dev)
	for _, x := range []struct {
		tlskex, classic string // which server offers only X25519, the other two have the hybrid
		want            string
	}{
		{"", "nobody", "login: TLS 1.3 X25519MLKEM768, DERP: TLS 1.3 X25519MLKEM768, certificate: TLS 1.3 X25519MLKEM768"},
		{"pq", "nobody", "login: TLS 1.3 X25519MLKEM768, DERP: TLS 1.3 X25519MLKEM768, certificate: TLS 1.3 X25519MLKEM768"},
		{"", "control server", "login: TLS 1.3 X25519"},
		{"pq", "control server", "login: failed, refused"},
		{"", "DERP server", "DERP: TLS 1.3 X25519"},
		{"pq", "DERP server", "DERP: refused"},
		{"", "certificate authority", "certificate: TLS 1.3 X25519"},
		{"pq", "certificate authority", "certificate: failed, refused"},
	} {
		t.Run(x.tlskex+x.classic, func(t *testing.T) {
			group := func(server string) tls.CurveID {
				if server == x.classic {
					return tls.X25519
				}
				return tls.X25519MLKEM768
			}
			n := newNetwork(t, group("control server"), group("DERP server"), group("certificate authority"))
			a := n.start("a", dev, x.tlskex, n.control.address())
			step := func(s *tlsServer, args ...string) string {
				if _, err := a.cli(args...); err != nil {
					return "failed, " + s.saw()
				}
				return s.saw()
			}
			var got []string
			login := step(n.control, "up", "--hostname=a", "--login-server="+n.control.address(), "--timeout=15s")
			if x.classic == "nobody" || x.classic == "control server" {
				got = append(got, "login: "+login)
			}
			if x.classic == "nobody" || x.classic == "DERP server" {
				for i := 0; i < 100 && n.derp.saw() == "nobody came"; i++ {
					time.Sleep(100 * time.Millisecond)
				}
				got = append(got, "DERP: "+n.derp.saw())
			}
			if x.classic == "nobody" || x.classic == "certificate authority" {
				n.allowFunnel(a)
				got = append(got, "certificate: "+step(n.ca, a.certificate()...))
			}
			check(fmt.Sprintf("%s, only X25519 at: %s", name("tailscaled", x.tlskex), x.classic), strings.Join(got, ", "), x.want)
			// Without the setting, two counters tell beforehand whether login and DERP would survive it.
			if x.tlskex == "" && x.classic != "certificate authority" {
				var c []string
				for _, m := range []string{"controlhttp_dial_pq_https", "controlhttp_dial_classic_https", "derphttp_connect_tls_pq", "derphttp_connect_tls_classic"} {
					if !strings.HasSuffix(a.counter(m), " 0") {
						c = append(c, m)
					}
				}
				check("     counters that are not zero", strings.Join(c, ", "), map[string]string{
					"nobody":         "controlhttp_dial_pq_https, derphttp_connect_tls_pq",
					"control server": "controlhttp_dial_classic_https, derphttp_connect_tls_pq",
					"DERP server":    "controlhttp_dial_pq_https, derphttp_connect_tls_classic",
				}[x.classic])
			}
		})
	}

	fmt.Printf("\nplanned %d, measured %d, as expected %d\n", planned, measured, good)
	if measured != planned || good != planned {
		t.Fail()
	}
}

// ---- the servers

// tlsServer has one group for the key exchange and notes what came of the last connection.
type tlsServer struct {
	*httptest.Server
	mu   sync.Mutex
	last string
}

func (s *tlsServer) note(v string)   { s.mu.Lock(); defer s.mu.Unlock(); s.last = v }
func (s *tlsServer) saw() string     { s.mu.Lock(); defer s.mu.Unlock(); return s.last }
func (s *tlsServer) address() string { return strings.Replace(s.URL, "127.0.0.1", "localhost", 1) }
func (s *tlsServer) Write(b []byte) (int, error) { // the error log of the server
	if bytes.Contains(b, []byte("tls: no key exchanges supported by both client and server")) {
		s.note("refused")
	}
	return len(b), nil
}

func newTLSServer(t *testing.T, h http.Handler, cert tls.Certificate, group tls.CurveID) *tlsServer {
	s := &tlsServer{Server: httptest.NewUnstartedServer(h), last: "nobody came"}
	s.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){} // no HTTP/2: DERP and control upgrade HTTP/1.1
	s.Config.ErrorLog = log.New(s, "", 0)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{group}, VerifyConnection: func(cs tls.ConnectionState) error {
		s.note(tls.VersionName(cs.Version) + " " + cs.CurveID.String())
		return nil
	}}
	s.StartTLS()
	t.Cleanup(s.Server.CloseClientConnections)
	return s
}

// network is a tailnet of our own.
type network struct {
	t                 *testing.T
	dir, roots        string
	control, derp, ca *tlsServer
	plain             *httptest.Server // the same control server without TLS, for the node on the client's side
	state             *testcontrol.Server
	authority         *acmetest.Server
	token             string          // of the last check that a node asked the authority for
	cert              tls.Certificate // of all servers here, for localhost and 127.0.0.1
}

func newNetwork(t *testing.T, control, derp, authority tls.CurveID) *network {
	rootPEM, cert := certificates()
	n := &network{t: t, dir: t.TempDir(), cert: cert}

	d := derpserver.New(key.NewNode(), func(string, ...any) {})
	t.Cleanup(func() { d.Close() })
	n.derp = newTLSServer(t, derpserver.Handler(d), cert, derp)
	stun, stop := stuntest.Serve(t)
	t.Cleanup(stop)

	n.state = &testcontrol.Server{Logf: func(string, ...any) {}, MagicDNSDomain: domain, DNSConfig: &tailcfg.DNSConfig{Proxied: true}, AllNodesSameUser: true,
		DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1, RegionCode: "trial", Nodes: []*tailcfg.DERPNode{{
			Name: "1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", STUNPort: stun.Port, STUNTestIP: "127.0.0.1",
			DERPPort: n.derp.Listener.Addr().(*net.TCPAddr).Port, InsecureForTests: true}}}}}}
	n.plain = httptest.NewServer(n.state)
	t.Cleanup(n.plain.CloseClientConnections)
	n.state.HTTPTestServer = n.plain
	n.control = newTLSServer(t, n.state, cert, control)

	n.ca = newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/challenge/"); ok {
			n.token = "token-" + id // as acmetest names it
		}
		n.authority.ServeHTTP(w, r)
	}), cert, authority)
	n.authority = acmetest.New(n.ca.address())
	n.authority.Validate = func(string, string) error { return nil } // the check of the DNS record is not a part of this trial
	n.roots = filepath.Join(n.dir, "roots.pem")
	must.Do(os.WriteFile(n.roots, append(rootPEM, n.authority.RootPEM()...), 0600))
	return n
}

// allowFunnel switches on HTTPS and Funnel in the tailnet and waits until the node knows it.
func (n *network) allowFunnel(x *node) {
	for _, each := range n.state.AllNodes() {
		n.state.SetNodeCapMap(each.Key, tailcfg.NodeCapMap{tailcfg.CapabilityHTTPS: nil, tailcfg.NodeAttrFunnel: nil, tailcfg.CapabilityFunnelPorts + "?ports=443": nil})
	}
	for i := 0; i < 100 && !strings.Contains(x.must("status", "--json"), "/funnel-ports?ports=443"); i++ {
		time.Sleep(200 * time.Millisecond)
	}
}

func certificates() (rootPEM []byte, cert tls.Certificate) {
	keyCA, key := must.Get(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)), must.Get(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "trial authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	root := must.Get(x509.CreateCertificate(rand.Reader, ca, ca, keyCA.Public(), keyCA))
	cert = tls.Certificate{Certificate: [][]byte{must.Get(x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), keyCA))}, PrivateKey: key}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}), cert
}

// ---- the nodes

type node struct {
	n                              *network
	name, version, dir, login, log string
}

func (n *network) start(name, version, tlskex, login string, flags ...string) *node {
	x := &node{n: n, name: name, version: version, login: login, dir: filepath.Join(n.dir, name)}
	x.log = x.dir + "/log"
	must.Do(os.Mkdir(x.dir, 0700))
	out := must.Get(os.Create(x.log))
	cmd := exec.Command("/"+version+"/tailscaled", append([]string{"--tun=userspace-networking", "--no-logs-no-support", "--statedir=" + x.dir, "--socket=" + x.dir + "/s", "--port=0"}, flags...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + x.dir, "SSL_CERT_FILE=" + n.roots, "TS_DEBUG_ACME_DIRECTORY_URL=" + n.ca.address() + "/directory",
		"TS_ASSUME_NETWORK_UP_FOR_TEST=1", "TS_PANIC_IF_HIT_MAIN_CONTROL=1", "TS_DISABLE_PORTMAPPER=1", // as in tstest/integration/integration.go
		"TS_DEBUG_ACME_DNS_SETTLE=0", // our certificate authority does not wait for DNS
		"TS_ALLOW_SELF_INGRESS=1"}    // a node of the same user may do the part of Tailscale's Funnel relay
	if tlskex != "" {
		cmd.Env = append(cmd.Env, "GODEBUG=tlskex="+tlskex)
	}
	cmd.Stdout, cmd.Stderr = out, out
	must.Do(cmd.Start())
	n.t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if n.t.Failed() || good != measured || os.Getenv("SHOW_LOG") != "" {
			fmt.Printf("---- log of %s\n%s\n", name, must.Get(os.ReadFile(x.log)))
		}
	})
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(x.dir + "/s"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return x
}

func (x *node) cli(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/"+x.version+"/tailscale", append([]string{"--socket=" + x.dir + "/s"}, args...)...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (x *node) must(args ...string) string {
	out, err := x.cli(args...)
	if err != nil {
		x.n.t.Fatalf("%s: tailscale %v: %v\n%s", x.name, args, err, out)
	}
	return out
}

func (x *node) certificate() []string {
	return []string{"cert", "--cert-file=" + x.dir + "/site.crt", "--key-file=" + x.dir + "/site.key", site}
}

func (x *node) up() { x.must("up", "--hostname="+x.name, "--login-server="+x.login, "--timeout=30s") }

func (x *node) counter(name string) string {
	m := regexp.MustCompile(`(?m)^` + name + ` (\d+)$`).FindString(x.must("debug", "metrics"))
	if m == "" {
		return name + " does not exist"
	}
	return m
}

// logged finds a text in the log of tailscaled and gives every different one once.
func (x *node) logged(text string) string {
	var all []string
	for _, m := range regexp.MustCompile(text).FindAllStringSubmatch(string(must.Get(os.ReadFile(x.log))), -1) {
		if !slices.Contains(all, m[1]) {
			all = append(all, m[1])
		}
	}
	if all == nil {
		return "none"
	}
	return strings.Join(all, "; ")
}

// renew orders a certificate that is valid for 48 hours. The authority gives 24, so the node never takes the one it has. As it has one and
// Funnel is on, it wants to be checked by tls-alpn-01.
func (x *node) renew(funnel string, offer []tls.CurveID) string {
	var steps []string
	ca := x.n.authority
	ca.ChallengeType = "tls-alpn-01"
	ca.Validate = func(_, challenge string) error {
		if challenge == "dns-01" {
			steps = append(steps, "then dns-01")
			return nil
		}
		saw, err := x.tlsALPN01(funnel, offer)
		steps = append(steps, saw)
		if err != nil {
			ca.ChallengeType = "dns-01" // in the next order: this authority offers one way at a time, a real one offers all of them
		}
		return err
	}
	old, result := must.Get(os.ReadFile(x.dir+"/site.crt")), "new certificate"
	if out, err := x.cli(slices.Insert(x.certificate(), 1, "--min-validity=48h")...); err != nil {
		result = "failed: " + out
	} else if bytes.Equal(old, must.Get(os.ReadFile(x.dir+"/site.crt"))) {
		result = "old certificate"
	}
	return strings.Join(append(steps, result), "; ")
}

// tlsALPN01 is the check of RFC 8737. The authority comes in through Funnel and speaks only acme-tls/1. The node has to show a certificate
// for its name with the value that follows from the key of its account and the token of the order.
func (x *node) tlsALPN01(funnel string, offer []tls.CurveID) (string, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", funnel, &tls.Config{ServerName: site, NextProtos: []string{acme.ALPNProto}, CurvePreferences: offer, InsecureSkipVerify: true})
	if err != nil {
		if strings.Contains(err.Error(), "remote error: tls: handshake failure") {
			return "refused, alert 40", err
		}
		return err.Error(), err
	}
	defer conn.Close()
	block, _ := pem.Decode(must.Get(os.ReadFile(x.dir + "/certs/acme-account.key.pem")))
	account := &acme.Client{Key: must.Get(x509.ParseECPrivateKey(block.Bytes))}
	want := must.Get(account.TLSALPN01ChallengeCert(x.n.token, site))
	proof := func(der []byte) string {
		c := must.Get(x509.ParseCertificate(der))
		for _, e := range c.Extensions {
			if e.Id.String() == "1.3.6.1.5.5.7.1.31" { // acmeIdentifier
				return fmt.Sprintf("%v %v %x", c.DNSNames, e.Critical, e.Value)
			}
		}
		return "none"
	}
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != acme.ALPNProto || proof(state.PeerCertificates[0].Raw) != proof(want.Certificate[0]) {
		return "wrong answer", errors.New("wrong answer")
	}
	return tls.VersionName(state.Version) + " " + state.CurveID.String(), nil
}

// relay does for a connection what Tailscale's Funnel relay does: it reaches the node over the tailnet, asks for
// /v0/ingress and passes the bytes on. dialIngressConn in tsnet/tsnet_test.go does the same.
func (x *node) relay(proxy string) string {
	var status struct{ Self struct{ PeerAPIURL []string } }
	must.Do(json.Unmarshal([]byte(x.must("status", "--json")), &status))
	i := slices.IndexFunc(status.Self.PeerAPIURL, func(u string) bool { return strings.HasPrefix(u, "http://100.") })
	peerAPI := strings.TrimPrefix(status.Self.PeerAPIURL[i], "http://")
	ln := must.Get(net.Listen("tcp", "127.0.0.1:0"))
	x.n.t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				up := must.Get(net.Dial("tcp", proxy))
				defer up.Close()
				r := bufio.NewReader(up)
				for _, step := range []struct{ send, want string }{
					{"CONNECT " + peerAPI + " HTTP/1.1\r\nHost: " + peerAPI + "\r\n\r\n", " 200 "},
					{"POST /v0/ingress HTTP/1.1\r\nHost: " + peerAPI + "\r\nTailscale-Ingress-Src: 192.0.2.1:50000\r\nTailscale-Ingress-Target: " + site + ":443\r\nContent-Length: 0\r\n\r\n", " 101 "},
				} {
					io.WriteString(up, step.send)
					first, _ := r.ReadString('\n')
					for line := first; line != "\r\n" && line != ""; {
						line, _ = r.ReadString('\n')
					}
					if !strings.Contains(first, step.want) {
						fmt.Printf("     no way to the node: %q\n", first)
						return
					}
				}
				go io.Copy(up, client)
				io.Copy(client, r)
			}()
		}
	}()
	return ln.Addr().String()
}

// openssl is the client: a handshake with a checked certificate, then one request.
func (n *network) openssl(args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "openssl", append([]string{"s_client", "-ign_eof", "-servername", site, "-verify_hostname", site, "-verify_return_error", "-CAfile", n.roots}, args...)...)
	cmd.Stdin = strings.NewReader("GET / HTTP/1.1\r\nHost: " + site + "\r\nConnection: close\r\n\r\n")
	b, _ := cmd.CombinedOutput()
	out := string(b)
	find := func(re string) string {
		if m := regexp.MustCompile(re).FindStringSubmatch(out); m != nil {
			return m[1]
		}
		return ""
	}
	if a := find(`SSL alert number (\d+)`); a != "" {
		return "refused, alert " + a
	}
	version, group := find(`New, (TLSv1\.\d), Cipher is`), ""
	if version == "TLSv1.3" {
		group = " " + find(`Negotiated TLS1\.3 group: (\S+)`)
		if group == " " {
			group = " " + find(`Peer Temp Key: (?:ECDH, )?([^,]+),`)
		}
	}
	if code := find(`HTTP/1\.1 (\d+)`); version != "" && (code == "502" || strings.Contains(out, "hello from the backend")) {
		return version + group + ", HTTP " + code
	}
	return "something else: " + strings.ReplaceAll(out[max(0, len(out)-600):], "\n", " / ")
}
