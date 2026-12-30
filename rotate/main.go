// Moves a three-member etcd cluster from ECDSA to ML-DSA certificates while
// clients write all the time, and checks at the end that no write got lost.
//
//	rotate -mode rotate -released etcd -rebuilt etcd -apiserver kube-apiserver -certs certs -work work
//	rotate -mode behind ...   one member stays on the released build
//
// It ends with an error when a write is missing, or when a step does not show
// what is written down for it here.
//
// certs.sh made the four sets of certificates. A member and a client read them
// through a symbolic link, which is replaced in one step, as Kubernetes does
// it with a mounted secret.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.etcd.io/etcd/client/pkg/v3/transport"
	clientv3 "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"
)

var (
	mode     = flag.String("mode", "rotate", "rotate or behind")
	released = flag.String("released", "", "etcd as released")
	rebuilt  = flag.String("rebuilt", "", "the same etcd, built with Go 1.27.5")
	apiBin   = flag.String("apiserver", "", "kube-apiserver, writes to the cluster too")
	certs    = flag.String("certs", "", "folder made by certs.sh")
	work     = flag.String("work", "", "empty folder")
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

type member struct {
	name, bin    string
	client, peer int
	env          []string
	cmd          *exec.Cmd
}

func (m *member) url() string { return fmt.Sprintf("https://127.0.0.1:%d", m.client) }
func (m *member) log() string { return filepath.Join(*work, m.name+".log") }

var members = []*member{{name: "m1", client: 12379, peer: 12380}, {name: "m2", client: 22379, peer: 22380}, {name: "m3", client: 32379, peer: 32380}}

func urls() (all []string) {
	for _, m := range members {
		all = append(all, m.url())
	}
	return all
}

// use switches a member or the client to another set of certificates.
func use(who, set string) {
	link := filepath.Join(*work, "live", who)
	must(os.MkdirAll(filepath.Dir(link), 0o755))
	must(os.Symlink(filepath.Join(*certs, who, set), link+".next"))
	must(os.Rename(link+".next", link))
}

func (m *member) start() {
	live, cluster := filepath.Join(*work, "live", m.name), []string{}
	for _, o := range members {
		cluster = append(cluster, fmt.Sprintf("%s=https://127.0.0.1:%d", o.name, o.peer))
	}
	peer := fmt.Sprintf("https://127.0.0.1:%d", m.peer)
	out, err := os.OpenFile(m.log(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	must(err)
	m.cmd = exec.Command(m.bin, "--name", m.name, "--data-dir", filepath.Join(*work, m.name+".data"),
		"--listen-client-urls", m.url(), "--advertise-client-urls", m.url(),
		"--listen-peer-urls", peer, "--initial-advertise-peer-urls", peer,
		"--initial-cluster", strings.Join(cluster, ","), "--initial-cluster-token", "try",
		"--client-cert-auth", "--trusted-ca-file", live+"/ca.pem", "--cert-file", live+"/server.crt", "--key-file", live+"/server.key",
		"--peer-client-cert-auth", "--peer-trusted-ca-file", live+"/ca.pem", "--peer-cert-file", live+"/peer.crt", "--peer-key-file", live+"/peer.key")
	m.cmd.Env = append(os.Environ(), m.env...)
	m.cmd.Stdout, m.cmd.Stderr = out, out
	must(m.cmd.Start())
	out.Close()
}

func (m *member) stop() {
	must(m.cmd.Process.Signal(syscall.SIGTERM))
	done := make(chan struct{})
	go func() { m.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		m.cmd.Process.Kill()
		<-done
	}
}

// connect reads the client's certificate the way etcdctl and the Kubernetes API server do.
func connect(endpoints ...string) (*clientv3.Client, error) {
	live := filepath.Join(*work, "live", "client")
	info := transport.TLSInfo{CertFile: live + "/server.crt", KeyFile: live + "/server.key", TrustedCAFile: live + "/ca.pem", Logger: zap.NewNop()}
	conf, err := info.ClientConfig()
	if err != nil {
		return nil, err
	}
	return clientv3.New(clientv3.Config{Endpoints: endpoints, TLS: conf, DialTimeout: 5 * time.Second, Logger: zap.NewNop()})
}

func with(m *member, wait time.Duration, do func(context.Context, *clientv3.Client) error) error {
	c, err := connect(m.url())
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return do(ctx, c)
}

// ready waits until a read that needs the whole cluster works through this member.
func (m *member) ready(limit time.Duration) error {
	var err error
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if err = with(m, 2*time.Second, func(ctx context.Context, c *clientv3.Client) error { _, e := c.Get(ctx, "ready"); return e }); err == nil {
			return nil
		}
	}
	return err
}

func status(m *member) (id, leader uint64) {
	with(m, 3*time.Second, func(ctx context.Context, c *clientv3.Client) error {
		s, err := c.Status(ctx, m.url())
		if err == nil {
			id, leader = s.Header.MemberId, s.Leader
		}
		return err
	})
	return id, leader
}

// rolling restarts one member after the other, the leader last and only after it gave the lead away.
func rolling(change func(*member)) {
	order := append([]*member{}, members...)
	sort.SliceStable(order, func(i, j int) bool {
		a, al := status(order[i])
		b, bl := status(order[j])
		return a != al && b == bl
	})
	for i, m := range order {
		if id, leader := status(m); id == leader && i > 0 {
			to, _ := status(order[0])
			must(with(m, 10*time.Second, func(ctx context.Context, c *clientv3.Client) error { _, e := c.MoveLeader(ctx, to); return e }))
			time.Sleep(300 * time.Millisecond)
		}
		m.stop()
		change(m)
		m.start()
		must(m.ready(60 * time.Second))
		time.Sleep(time.Second)
	}
}

// shown opens a new connection and says which kind of certificate the other side has.
func shown(port int, conf func(*tls.Config)) string {
	live := filepath.Join(*work, "live", "client")
	pair, err := tls.LoadX509KeyPair(live+"/server.crt", live+"/server.key")
	must(err)
	pool := x509.NewCertPool()
	both, err := os.ReadFile(filepath.Join(*certs, "both-cas.pem"))
	must(err)
	pool.AppendCertsFromPEM(both)
	c := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2"}}
	if conf != nil {
		conf(c)
	}
	n, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), c)
	if err != nil {
		return "refused: " + err.Error()
	}
	defer n.Close()
	n.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err = n.Read(make([]byte, 1)); err != nil && strings.Contains(err.Error(), "tls") {
		return "refused: " + err.Error()
	}
	s := n.ConnectionState()
	return fmt.Sprintf("%s, %s, %s", s.PeerCertificates[0].PublicKeyAlgorithm, tls.VersionName(s.Version), s.CurveID)
}

type counter struct {
	sync.Mutex
	ok, again, failed int
	longest           time.Duration
	errors            map[string]int
}

func (c *counter) add(t time.Duration, tries int, err error) {
	c.Lock()
	defer c.Unlock()
	c.longest = max(c.longest, t)
	if err != nil {
		c.failed++
		return
	}
	c.ok++
	if tries > 1 {
		c.again++
	}
}

func (c *counter) note(err error) {
	c.Lock()
	defer c.Unlock()
	c.errors[err.Error()]++
}

func (c *counter) take() (string, map[string]int) {
	c.Lock()
	defer c.Unlock()
	s, e := fmt.Sprintf("%d, %d needed a second try, %d lost, longest %d ms", c.ok, c.again, c.failed, c.longest.Milliseconds()), c.errors
	c.ok, c.again, c.failed, c.longest, c.errors = 0, 0, 0, 0, map[string]int{}
	return s, e
}

// load is what the clients of the cluster do the whole time.
type load struct {
	steady, fresh, api counter
	mu                 sync.Mutex
	acked              map[string]int // the key, and how many tries it took
	objects            map[string]bool
	seen               map[string]int
	halt               chan struct{}
	done               sync.WaitGroup
	end                context.CancelFunc
}

// put writes one key. After an error it tries again, up to four times, as clients do.
func (l *load) put(get func() (*clientv3.Client, func(), error), key string, n *counter) {
	t := time.Now()
	var err error
	for try := 1; try <= 4; try++ {
		var c *clientv3.Client
		var end func()
		if c, end, err = get(); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, err = c.Put(ctx, key, key)
			cancel()
			end()
		}
		if err == nil {
			n.add(time.Since(t), try, nil)
			l.mu.Lock()
			l.acked[key] = try
			l.mu.Unlock()
			return
		}
		n.note(err)
	}
	n.add(time.Since(t), 4, err)
}

func startLoad() *load {
	l := &load{acked: map[string]int{}, objects: map[string]bool{}, seen: map[string]int{}, halt: make(chan struct{})}
	l.steady.errors, l.fresh.errors, l.api.errors = map[string]int{}, map[string]int{}, map[string]int{}
	loop := func(every time.Duration, do func(int)) {
		l.done.Add(1)
		go func() {
			defer l.done.Done()
			for i := 0; ; i++ {
				select {
				case <-l.halt:
					return
				case <-time.After(every):
					do(i)
				}
			}
		}()
	}
	// One client that stays connected, one that connects anew for each write, one that watches.
	steady, err := connect(urls()...)
	must(err)
	loop(10*time.Millisecond, func(i int) {
		l.put(func() (*clientv3.Client, func(), error) { return steady, func() {}, nil }, fmt.Sprintf("load/steady/%06d", i), &l.steady)
	})
	loop(25*time.Millisecond, func(i int) {
		l.put(func() (*clientv3.Client, func(), error) {
			u := urls()
			c, err := connect(append(u[i%3:], u[:i%3]...)...)
			return c, func() { c.Close() }, err
		}, fmt.Sprintf("load/fresh/%06d", i), &l.fresh)
	})
	loop(50*time.Millisecond, func(i int) {
		name := fmt.Sprintf("load-%06d", i)
		t := time.Now()
		var err error
		for try := 1; try <= 4; try++ {
			if err = api.create(name); err == nil {
				l.api.add(time.Since(t), try, nil)
				l.mu.Lock()
				l.objects[name] = true
				l.mu.Unlock()
				return
			}
			l.api.note(err)
		}
		l.api.add(time.Since(t), 4, err)
	})
	watcher, err := connect(urls()...)
	must(err)
	ctx, cancel := context.WithCancel(context.Background())
	l.end = cancel
	events := watcher.Watch(clientv3.WithRequireLeader(ctx), "load/", clientv3.WithPrefix(), clientv3.WithRev(1))
	go func() {
		for r := range events {
			l.mu.Lock()
			for _, e := range r.Events {
				l.seen[string(e.Kv.Key)]++
			}
			if r.Err() != nil {
				l.seen["the watch ended: "+r.Err().Error()]++
			}
			l.mu.Unlock()
		}
	}()
	return l
}

func (l *load) finish() bool {
	close(l.halt)
	l.done.Wait()
	time.Sleep(2 * time.Second)
	l.end()
	l.mu.Lock()
	defer l.mu.Unlock()
	good, hashes := true, map[uint32]bool{}
	fmt.Printf("\n%d writes to etcd and %d through kube-apiserver were acknowledged.\n\n", len(l.acked), len(l.objects))
	there, err := api.names()
	must(err)
	gone := 0
	for k := range l.objects {
		if !there[k] {
			gone++
		}
	}
	good = good && gone == 0 && len(l.objects) > 0
	fmt.Printf("- kube-apiserver: %d of its own missing, process started once: %v\n", gone, api.cmd.ProcessState == nil)
	for _, m := range members {
		must(with(m, 20*time.Second, func(ctx context.Context, c *clientv3.Client) error {
			r, err := c.Get(ctx, "load/", clientv3.WithPrefix(), clientv3.WithSerializable())
			if err != nil {
				return err
			}
			there := map[string]bool{}
			for _, kv := range r.Kvs {
				there[string(kv.Key)] = string(kv.Key) == string(kv.Value)
			}
			missing := 0
			for k := range l.acked {
				if !there[k] {
					missing++
				}
			}
			h, err := c.HashKV(ctx, m.url(), 0)
			if err != nil {
				return err
			}
			hashes[h.Hash] = true
			good = good && missing == 0
			fmt.Printf("- %s: %d of them missing\n", m.name, missing)
			return nil
		}))
	}
	unseen, twice := 0, 0
	for k := range l.acked {
		if l.seen[k] == 0 {
			unseen++
		}
	}
	for k, n := range l.seen {
		if n > 1 && l.acked[k] < 2 { // a write that was tried twice may arrive twice
			twice++
		}
	}
	fmt.Printf("- the watcher missed %d of them and saw %d twice\n- the content of the three members is the same: %v\n", unseen, twice, len(hashes) == 1)
	return good && unseen == 0 && twice == 0 && len(hashes) == 1
}

var (
	tlsLine = regexp.MustCompile(`tls: |x509: `)
	noise   = regexp.MustCompile(`"(ts|caller|remote-addr|local-addr|remote-peer-id|local-member-id|remote-peer-active)":"[^"]*",?|127\.0\.0\.1:[0-9]+->127\.0\.0\.1:[0-9]+: |127\.0\.0\.1:[0-9]{5}->`)
)

// logged gives the lines about TLS that a member wrote since the last call, the most frequent first.
var read = map[string]int{}

func logged(m *member, most int) (total int, lines []string) {
	b, _ := os.ReadFile(m.log())
	count := map[string]int{}
	for _, x := range strings.Split(string(b[read[m.name]:]), "\n") {
		if tlsLine.MatchString(x) {
			total++
			count[noise.ReplaceAllString(x, "")]++
		}
	}
	read[m.name] = len(b)
	for x := range count {
		lines = append(lines, x)
	}
	sort.Slice(lines, func(i, j int) bool { return count[lines[i]] > count[lines[j]] })
	for i := range lines {
		lines[i] = fmt.Sprintf("%dx %.420s", count[lines[i]], lines[i])
	}
	return total, lines[:min(most, len(lines))]
}

var wrong []string

func plan(where, want, got string) {
	if !strings.HasPrefix(got, want) {
		wrong = append(wrong, fmt.Sprintf("%s: planned %q, got %q", where, want, got))
	}
}

func report(l *load, name, want string, since time.Time) {
	fmt.Printf("| %s | %d s ", name, int(time.Since(since).Seconds()))
	extra := []string{}
	for _, c := range []*counter{&l.steady, &l.fresh, &l.api} {
		s, e := c.take()
		fmt.Printf("| %s ", s)
		for k, n := range e {
			extra = append(extra, fmt.Sprintf("a write got an error, %dx: %.300s", n, k))
		}
	}
	kinds := func(port func(*member) int) string {
		set := map[string]bool{}
		for _, m := range members {
			set[shown(port(m), nil)] = true
		}
		all := []string{}
		for k := range set {
			all = append(all, k)
		}
		sort.Strings(all)
		return strings.Join(all, " and ")
	}
	client, peer := kinds(func(m *member) int { return m.client }), kinds(func(m *member) int { return m.peer })
	for _, got := range []string{client, peer} {
		plan(name, want+", TLS 1.3, X25519MLKEM768", got)
		if strings.Contains(got, " and ") {
			wrong = append(wrong, name+": the members differ")
		}
	}
	lines := 0
	for _, m := range members {
		n, some := logged(m, 3)
		lines += n
		for _, x := range some {
			extra = append(extra, m.name+" logged "+x)
		}
	}
	fmt.Printf("| %s | %s | %d |\n", client, peer, lines)
	if len(extra) > 0 {
		notes = append(notes, "Step \""+name+"\":\n  - "+strings.Join(extra, "\n  - "))
	}
}

var notes []string

// apiserver is a Kubernetes API server without a cluster around it. It is a client of etcd.
type apiserver struct {
	cmd   *exec.Cmd
	token string
	http  *http.Client
}

var api apiserver

const apiURL = "https://127.0.0.1:16443/api/v1/namespaces/default/configmaps"

func (a *apiserver) start() {
	dir, live := filepath.Join(*work, "apiserver"), filepath.Join(*work, "live", "apiserver")
	must(os.MkdirAll(dir, 0o700))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	must(os.WriteFile(dir+"/accounts.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	der, err = x509.MarshalPKIXPublicKey(&key.PublicKey)
	must(err)
	must(os.WriteFile(dir+"/accounts.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))
	a.token = rand.Text()
	must(os.WriteFile(dir+"/tokens.csv", []byte(a.token+",trial,trial,system:masters\n"), 0o600))
	out, err := os.Create(filepath.Join(*work, "apiserver.log"))
	must(err)
	a.cmd = exec.Command(*apiBin, "--etcd-servers", strings.Join(urls(), ","),
		"--etcd-cafile", live+"/ca.pem", "--etcd-certfile", live+"/server.crt", "--etcd-keyfile", live+"/server.key",
		"--bind-address", "127.0.0.1", "--advertise-address", "192.0.2.1", "--endpoint-reconciler-type", "none", "--secure-port", "16443", "--cert-dir", dir,
		"--service-account-issuer", "https://localhost", "--service-account-key-file", dir+"/accounts.pub",
		"--service-account-signing-key-file", dir+"/accounts.key", "--service-cluster-ip-range", "10.0.0.0/24",
		"--token-auth-file", dir+"/tokens.csv", "--authorization-mode", "RBAC", "--disable-admission-plugins", "ServiceAccount")
	a.cmd.Stdout, a.cmd.Stderr = out, out
	must(a.cmd.Start())
	a.http = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // its own certificate is not what is tried here
	for end := time.Now().Add(90 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if err = a.create("first"); err == nil {
			return
		}
		if time.Now().After(end) {
			panic(err)
		}
	}
}

func (a *apiserver) call(method, url, body string) ([]byte, error) {
	r, err := http.NewRequest(method, url, strings.NewReader(body))
	must(err)
	r.Header.Set("Authorization", "Bearer "+a.token)
	r.Header.Set("Content-Type", "application/json")
	s, err := a.http.Do(r)
	if err != nil {
		return nil, err
	}
	defer s.Body.Close()
	b, err := io.ReadAll(s.Body)
	if err == nil && s.StatusCode >= 300 && s.StatusCode != http.StatusConflict { // after an error the first try may have arrived
		err = fmt.Errorf("%s: %.200s", s.Status, b)
	}
	return b, err
}

func (a *apiserver) create(name string) error {
	_, err := a.call("POST", apiURL, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"`+name+`"}}`)
	return err
}

func (a *apiserver) names() (map[string]bool, error) {
	b, err := a.call("GET", apiURL, "")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct{ Metadata struct{ Name string } }
	}
	if err = json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	all := map[string]bool{}
	for _, x := range list.Items {
		all[x.Metadata.Name] = true
	}
	return all, nil
}

const head = "| Step | Took | Writes of a client that stays connected | Writes of a client that connects anew each time | Writes through kube-apiserver | A new connection to the client port gets | A new connection to the peer port gets | TLS lines in the logs of etcd |\n|---|---|---|---|---|---|---|---|"

func rotate() bool {
	for _, m := range members {
		m.bin = *released
		use(m.name, "1-old")
	}
	for _, m := range members {
		m.start()
	}
	// The clients trust both CAs before anything else happens.
	use("client", "2-both-cas")
	use("apiserver", "2-both-cas")
	for _, m := range members {
		must(m.ready(60 * time.Second))
	}
	api.start()
	l := startLoad()
	fmt.Println(head)
	step := func(name, want string, do func()) {
		t := time.Now()
		do()
		time.Sleep(3 * time.Second)
		report(l, name, want, t)
	}
	step("0. Released build, ECDSA", "ECDSA", func() { time.Sleep(3 * time.Second) })
	step("1. Members restart with the build of Go 1.27.5, and trust both CAs", "ECDSA", func() {
		rolling(func(m *member) { m.bin = *rebuilt; use(m.name, "2-both-cas") })
	})
	step("2. ML-DSA certificates put in place, no restart", "ML-DSA", func() {
		for _, m := range members {
			use(m.name, "3-new")
			time.Sleep(time.Second)
		}
		use("client", "3-new")
		use("apiserver", "3-new")
		time.Sleep(3 * time.Second)
	})
	step("3. Members restart and trust only the new CA", "ML-DSA", func() { rolling(func(m *member) { use(m.name, "4-new-only") }) })
	old := func(c *tls.Config) {
		pair, err := tls.LoadX509KeyPair(filepath.Join(*certs, "client", "1-old", "server.crt"), filepath.Join(*certs, "client", "1-old", "server.key"))
		must(err)
		c.Certificates = []tls.Certificate{pair}
	}
	classical := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }
	gone, before := shown(members[0].client, old), shown(members[0].client, classical)
	for _, m := range members {
		logged(m, 0) // these two connections are ours, their lines do not count for step 4
	}
	step("4. Members restart with GODEBUG=tlskex=pq,tlsauth=pq", "ML-DSA", func() { rolling(func(m *member) { m.env = []string{"GODEBUG=tlskex=pq,tlsauth=pq"} }) })
	after := shown(members[0].client, classical)
	good := l.finish()
	fmt.Printf("- a client with its old ECDSA certificate, after step 3: %s\n- a client without the hybrid key exchange, after step 3: %s\n- the same client after step 4: %s\n", gone, before, after)
	plan("old client certificate after step 3", "refused: ", gone)
	plan("classical key exchange after step 3", "ML-DSA, TLS 1.3, X25519", before)
	plan("classical key exchange after step 4", "refused: ", after)
	api.cmd.Process.Kill()
	return good
}

func behind() bool {
	for _, m := range members {
		m.bin = *rebuilt
		use(m.name, "2-both-cas")
	}
	late := members[2]
	late.bin = *released
	use("client", "2-both-cas")
	for _, m := range members {
		m.start()
	}
	for _, m := range members {
		must(m.ready(60 * time.Second))
	}
	say := func(what, want string) {
		got := ""
		fmt.Printf("| %s ", what)
		for _, m := range members {
			if err := m.ready(6 * time.Second); err != nil {
				got += "n"
				fmt.Printf("| no (%.120s) ", err)
			} else {
				got += "y"
				fmt.Print("| yes ")
			}
		}
		plan(what, want, got)
		n, some := logged(late, 2)
		fmt.Printf("| %d |\n", n)
		for _, x := range some {
			notes = append(notes, "m3 logged, after \""+what+"\": "+x)
		}
	}
	fmt.Println("| | m1 answers | m2 answers | m3 answers, on the released build | TLS lines in the log of m3 |\n|---|---|---|---|---|")
	logged(late, 0)
	time.Sleep(2 * time.Second)
	say("ECDSA certificates, both CAs trusted", "yyy")
	use("m1", "3-new")
	use("m2", "3-new")
	time.Sleep(12 * time.Second)
	say("m1 and m2 have ML-DSA certificates, nobody restarted", "yyy")
	late.stop()
	late.start()
	time.Sleep(12 * time.Second)
	say("m3 restarted", "yyn")
	late.stop()
	late.bin = *rebuilt
	late.start()
	time.Sleep(4 * time.Second)
	say("m3 restarted with the build of Go 1.27.5", "yyy")
	return true
}

func main() {
	flag.Parse()
	var err error
	*certs, err = filepath.Abs(*certs)
	must(err)
	*work, err = filepath.Abs(*work)
	must(err)
	good := map[string]func() bool{"rotate": rotate, "behind": behind}[*mode]()
	for _, w := range wrong {
		fmt.Println("\nNOT AS PLANNED. " + w)
	}
	for _, m := range members {
		m.stop()
	}
	if len(notes) > 0 {
		fmt.Println("\nFrom the logs:")
		for _, n := range notes {
			fmt.Println("- " + n)
		}
	}
	if !good {
		fmt.Println("\nSomething got lost.")
	}
	if !good || len(wrong) > 0 {
		os.Exit(1)
	}
	fmt.Println("\nAll as planned.")
}
