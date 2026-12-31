// Starts the released tunnel-client against small TLS servers on 127.0.0.1, with and without
// GODEBUG=tlskex=pq, and compares what both sides saw with what is expected.
//
// The Dockerfile puts the unpacked releases into /v0.0.23 and /v0.0.22. The authority and the
// server certificate are made at the start. Their keys stay in memory.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	release = "/v0.0.23/"
	before  = "/v0.0.22/"
	planned = 28
	tunnel  = "tunnel_0123456789abcdef0123456789abcdef" // not a real one
)

var (
	tmp      string
	caFile   string
	cert     tls.Certificate
	measured int
	good     int
)

func check(what, got, want string) {
	measured++
	if got == want {
		good++
		fmt.Printf("ok   %s: %s\n", what, got)
	} else {
		fmt.Printf("BAD  %s: %s\n     expected: %s\n", what, got, want)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// ---- the servers

// peer is a TLS server with a fixed list of groups. It notes what a client offers and what comes of it.
type peer struct {
	*httptest.Server
	mu                  sync.Mutex
	offer, shake, wrong string // the ClientHello, the finished handshake and the error of the last connection
	requests, polls     int
}

func (p *peer) set(f func()) { p.mu.Lock(); defer p.mu.Unlock(); f() }

// saw is the result from the view of the server. "refused" means: a client came, no handshake was finished, no request arrived.
func (p *peer) saw() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.offer == "":
		return "nobody came"
	case p.shake == "" && p.requests == 0:
		return "refused"
	case p.requests == 0:
		return p.shake + ", but no request"
	default:
		return p.shake
	}
}

func (p *peer) offered() string { p.mu.Lock(); defer p.mu.Unlock(); return p.offer }

func (p *peer) polled() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.polls == 0 {
		return "no poll"
	}
	return "polls"
}

type noter struct{ p *peer }

func (n noter) Write(b []byte) (int, error) {
	if _, e, ok := strings.Cut(strings.TrimSpace(string(b)), "TLS handshake error from "); ok {
		_, e, _ = strings.Cut(e, ": ")
		n.p.set(func() { n.p.wrong = e })
	}
	return len(b), nil
}

func newPeer(h http.Handler, max uint16, groups ...tls.CurveID) *peer {
	p := &peer{}
	p.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.set(func() {
			p.requests++
			if strings.HasSuffix(r.URL.Path, "/poll") {
				p.polls++
			}
		})
		h.ServeHTTP(w, r)
	}))
	p.Config.ErrorLog = log.New(noter{p}, "", 0)
	p.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert}, CurvePreferences: groups, MaxVersion: max, NextProtos: []string{"http/1.1"},
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			var s []string
			for _, v := range hi.SupportedVersions {
				s = append(s, tls.VersionName(v))
			}
			o := strings.Join(s, " ") + " |"
			for _, g := range hi.SupportedCurves {
				o += " " + g.String()
			}
			p.set(func() { p.offer = o })
			return nil, nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			p.set(func() { p.shake = tls.VersionName(cs.Version) + " " + cs.CurveID.String() })
			return nil
		},
	}
	p.StartTLS()
	return p
}

func (p *peer) address() string { return strings.Replace(p.URL, "127.0.0.1", "localhost", 1) }

// control answers like the control plane: the metadata of the tunnel, then long polls without a command.
var control = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/poll"):
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(r.URL.Path, "/"+tunnel):
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"id": tunnel, "name": "trial", "description": ""})
	default:
		http.NotFound(w, r)
	}
})

// connect is an HTTPS proxy that knows nothing but CONNECT.
var connect = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "only CONNECT", http.StatusMethodNotAllowed)
		return
	}
	out, err := net.Dial("tcp", strings.Replace(r.Host, "localhost", "127.0.0.1", 1))
	if err != nil {
		http.Error(w, "no way", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusOK)
	in, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		out.Close()
		return
	}
	go func() { io.Copy(out, buf); out.Close() }()
	io.Copy(in, out)
	in.Close()
})

// ---- the client

type client struct {
	health string // what /health/control-plane says
	log    string
	alert  string // the last TLS error in the log
}

type safe struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safe) Write(b []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(b) }
func (s *safe) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

var alerts = regexp.MustCompile(`remote error: tls: [a-z ]+`)

func environment(tlskex string, more ...string) []string {
	env := append([]string{"PATH=/usr/bin:/bin", "HOME=" + tmp, "CONTROL_PLANE_API_KEY=not-a-key"}, more...)
	if tlskex != "" {
		env = append(env, "GODEBUG=tlskex="+tlskex)
	}
	return env
}

// run starts tunnel-client and stops it as soon as done says so, at the latest after 40 seconds.
func run(program, tlskex string, base *peer, env []string, done func(c client) bool, args ...string) client {
	file := filepath.Join(tmp, "health.url")
	os.Remove(file)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program+"tunnel-client", append([]string{"run", "--control-plane.base-url", base.address(), "--control-plane.tunnel-id", tunnel,
		"--ca-bundle", caFile, "--health.listen-addr", "127.0.0.1:0", "--health.url-file", file}, args...)...)
	out := &safe{}
	cmd.Stdout, cmd.Stderr, cmd.Env = out, out, environment(tlskex, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // its children too
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		panic(err)
	}
	ended := make(chan struct{})
	go func() { cmd.Wait(); close(ended) }()
	var c client
	for more := true; more; {
		select {
		case <-ended:
			more = false
		case <-time.After(200 * time.Millisecond):
		}
		c.log = out.String()
		if a := alerts.FindAllString(c.log, -1); a != nil {
			c.alert = a[len(a)-1]
		}
		if h := health(file); h != "" {
			c.health = h
		}
		if done(c) {
			break
		}
	}
	cancel()
	<-ended
	if os.Getenv("SHOW_LOG") != "" {
		fmt.Println(c.log)
	}
	return c
}

func health(file string) string {
	u, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	r, err := (&http.Client{Timeout: time.Second}).Get(strings.TrimSuffix(strings.TrimSpace(string(u)), "/") + "/health/control-plane")
	if err != nil {
		return ""
	}
	defer r.Body.Close()
	var h struct {
		Status string `json:"status"`
		State  string `json:"state"`
		Reason string `json:"reason_code"`
	}
	if json.NewDecoder(r.Body).Decode(&h) != nil {
		return ""
	}
	return strings.TrimSpace(h.Status + " " + h.State + " " + h.Reason)
}

const (
	polling  = "ok polling"
	degraded = "degraded backoff network_error"
	noGroup  = "remote error: tls: handshake failure"
	noTLS13  = "remote error: tls: protocol version not supported"
)

func settled(c client) bool { return c.health == polling || c.health == degraded }

func name(tlskex string) string {
	if tlskex == "" {
		return "without the setting"
	}
	return "GODEBUG=tlskex=" + tlskex
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "child" { // this program as the stdio MCP server of tunnel-client
		os.WriteFile(os.Args[2], []byte("GODEBUG="+os.Getenv("GODEBUG")), 0600)
		io.Copy(io.Discard, os.Stdin)
		return
	}
	tmp = must(os.MkdirTemp("", "trial"))
	defer os.RemoveAll(tmp)
	certificates()

	fmt.Println("== the programs")
	for _, x := range []struct{ file, want string }{{release + "tunnel-client", "go1.27.5"}, {release + "cloudflared", "go1.27.5"}, {before + "tunnel-client", "go1.27.4"}} {
		check(x.file[1:]+" is built with", must(buildinfo.ReadFile(x.file)).GoVersion, x.want)
	}

	all := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	servers := []struct {
		what          string
		max           uint16
		groups        []tls.CurveID
		without, with string
		alert         string
	}{
		{"X25519MLKEM768", 0, []tls.CurveID{tls.X25519MLKEM768}, "TLS 1.3 X25519MLKEM768", "TLS 1.3 X25519MLKEM768", ""},
		{"X25519MLKEM768, X25519, P-256, P-384", 0, append([]tls.CurveID{tls.X25519MLKEM768}, all...), "TLS 1.3 X25519MLKEM768", "TLS 1.3 X25519MLKEM768", ""},
		{"only X25519", 0, []tls.CurveID{tls.X25519}, "TLS 1.3 X25519", "refused", noGroup},
		{"only P-384", 0, []tls.CurveID{tls.CurveP384}, "TLS 1.3 CurveP384", "refused", noGroup},
		{"only TLS 1.2", tls.VersionTLS12, all, "TLS 1.2 CurveP384", "refused", noTLS13},
	}
	offers := map[string]string{}
	for _, tlskex := range []string{"", "pq"} {
		fmt.Printf("\n== control plane, %s\n", name(tlskex))
		for _, s := range servers {
			p := newPeer(control, s.max, s.groups...)
			c := run(release, tlskex, p, nil, settled, "--embedded-mcp-stub")
			want := s.without + ", health: " + polling
			if tlskex != "" {
				if want = s.with + ", health: " + polling; s.alert != "" {
					want = s.with + " (" + s.alert + "), health: " + degraded
				}
			}
			got := p.saw()
			if c.alert != "" {
				got += " (" + c.alert + ")"
			}
			check("server has "+s.what, got+", health: "+c.health, want)
			offers[tlskex] = p.offered()
			if p.wrong != "" {
				fmt.Println("     the server says:", p.wrong)
			}
			p.CloseClientConnections()
		}
	}

	old := newPeer(control, 0, tls.X25519)
	c := run(before, "pq", old, nil, settled, "--embedded-mcp-stub")
	fmt.Println("\n== control: the release before does not know the setting and says nothing")
	check("v0.0.22, "+name("pq")+", server has only X25519", old.saw()+", health: "+c.health, "TLS 1.3 X25519, health: "+polling)

	fmt.Println("\n== what v0.0.23 offers to the control plane")
	check(name(""), offers[""], "TLS 1.3 TLS 1.2 | X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 CurveP384 CurveP521 X25519 CurveP256")
	check(name("pq"), offers["pq"], "TLS 1.3 | X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024")

	// The client begins to poll after it has asked its MCP server for OAuth metadata (docs/health.md, "startup gates").
	// If the setting keeps it from asking, it is still "starting" when run gives up after 40 seconds.
	fmt.Println("\n== an HTTPS MCP server next to it, the control plane has the hybrid")
	for _, x := range []struct {
		tlskex, what, want, health string
		group                      tls.CurveID
	}{
		{"", "MCP server has only X25519", "TLS 1.3 X25519, control plane gets: polls", polling, tls.X25519},
		{"pq", "MCP server has only X25519", "refused, control plane gets: no poll", "unknown starting", tls.X25519},
		{"pq", "MCP server has X25519MLKEM768", "TLS 1.3 X25519MLKEM768, control plane gets: polls", polling, tls.X25519MLKEM768},
	} {
		p, m := newPeer(control, 0, tls.X25519MLKEM768), newPeer(http.NotFoundHandler(), 0, x.group)
		c := run(release, x.tlskex, p, nil, func(c client) bool { return settled(c) && m.offered() != "" && p.polled() == "polls" }, "--mcp.server-url", m.address()+"/mcp")
		check(name(x.tlskex)+", "+x.what, m.saw()+", control plane gets: "+p.polled()+", health: "+c.health, x.want+", health: "+x.health)
	}

	fmt.Println("\n== an HTTPS proxy on the way to the control plane, the control plane has the hybrid")
	for _, x := range []struct {
		tlskex, what, want string
		group              tls.CurveID
	}{
		{"", "proxy has only X25519", "proxy: TLS 1.3 X25519, control plane: TLS 1.3 X25519MLKEM768", tls.X25519},
		{"pq", "proxy has only X25519", "proxy: refused, control plane: nobody came", tls.X25519},
		{"pq", "proxy has X25519MLKEM768", "proxy: TLS 1.3 X25519MLKEM768, control plane: TLS 1.3 X25519MLKEM768", tls.X25519MLKEM768},
	} {
		p, q := newPeer(control, 0, tls.X25519MLKEM768), newPeer(connect, 0, x.group)
		run(release, x.tlskex, p, nil, settled, "--embedded-mcp-stub", "--control-plane.http-proxy", q.address())
		check(name(x.tlskex)+", "+x.what, "proxy: "+q.saw()+", control plane: "+p.saw(), x.want)
	}

	fmt.Println("\n== the programs that tunnel-client starts")
	self := must(os.Executable())
	for _, tlskex := range []string{"", "pq"} {
		file := filepath.Join(tmp, "child")
		os.Remove(file)
		run(release, tlskex, newPeer(control, 0, tls.X25519MLKEM768), nil, func(client) bool { _, err := os.Stat(file); return err == nil }, "--mcp.command", self+" child "+file)
		b, _ := os.ReadFile(file)
		want := "GODEBUG="
		if tlskex != "" {
			want += "tlskex=" + tlskex
		}
		check(name(tlskex)+", a stdio MCP server finds in its environment", string(b), want)
	}
	// The bundled cloudflared gets a made-up token and our own server as Cloudflare's edge.
	// The handshake cannot succeed, it trusts Cloudflare's authorities alone. What counts is what it offers.
	token := base64.StdEncoding.EncodeToString([]byte(`{"a":"00000000000000000000000000000000","t":"00000000-0000-4000-8000-000000000000","s":"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `"}`))
	for _, tlskex := range []string{"", "pq"} {
		edge := newPeer(http.NotFoundHandler(), 0, append([]tls.CurveID{tls.X25519MLKEM768}, all...)...)
		run(release, tlskex, newPeer(control, 0, tls.X25519MLKEM768), []string{"CLOUDFLARED_TUNNEL_TOKEN=" + token, "TUNNEL_EDGE=" + edge.Listener.Addr().String(), "TUNNEL_TRANSPORT_PROTOCOL=http2"},
			func(client) bool { return edge.offered() != "" }, "--embedded-mcp-stub")
		want := "TLS 1.3 TLS 1.2 | X25519MLKEM768 CurveP256"
		if tlskex != "" {
			want = "TLS 1.3 | X25519MLKEM768"
		}
		check(name(tlskex)+", the bundled cloudflared offers to its edge", edge.offered(), want)
	}

	fmt.Println("\n== control: a wrong value has to stop the programs, so they do read the setting")
	for _, program := range []string{"tunnel-client", "cloudflared"} {
		cmd := exec.Command(release+program, "--version")
		cmd.Env = environment("foo")
		b, err := cmd.CombinedOutput()
		line, _, _ := strings.Cut(string(b), "\n")
		check(name("foo")+", "+program, fmt.Sprintf("%s, %v", line, err), "panic: crypto/tls: unknown GODEBUG setting tlskex=foo, exit status 2")
	}

	fmt.Printf("\nplanned %d, measured %d, as expected %d\n", planned, measured, good)
	if measured != planned || good != planned {
		os.Exit(1)
	}
}

func certificates() {
	keyCA := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "trial authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der := must(x509.CreateCertificate(rand.Reader, ca, ca, keyCA.Public(), keyCA))
	key := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	cert = tls.Certificate{Certificate: [][]byte{must(x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), keyCA))}, PrivateKey: key}
	caFile = filepath.Join(tmp, "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		panic(err)
	}
}
