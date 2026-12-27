// SPDX-License-Identifier: MIT

// varek-extproc is the service Google's Agent Gateway asks about each tool
// call (docs/security/v1.60-agent-gateway.md, step 2). It speaks Envoy's
// ext_proc over gRPC, in FULL_DUPLEX_STREAMED mode, and decides nothing:
//
//  1. it compares the secret in the extension's metadata, before it reads
//     anything else (D6);
//  2. it holds the request until all of it has come, up to 1 MiB (D7);
//  3. it hands it to `warden POLICY --decide-hooks SOCKET` (warden_hooks.h,
//     WH_F_AGW), and waits 1,000 ms at most;
//  4. if the Warden lets the request go on, it returns the same bytes to the
//     gateway; if not, it answers the agent with the Warden's refusal;
//  5. it passes the response back as it comes, unread (D10).
//
// The gateway takes a stream closed cleanly as a permission. So until the
// Warden has let a request go on, every way out of a stream is an error.
//
// varek-extproc -check HOST:PORT asks a running one three questions, as the
// gateway would; `varek hooks check --platform agent-gateway` runs it.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

// secretForm: no brace, since Google replaces {names} in an extension's metadata
var secretForm = regexp.MustCompile(`^[A-Za-z0-9_-]{32,256}$`)

// readSecret reads the secret the extension's metadata holds: a regular file,
// this user's, that no one else can read. For -check, root may read the
// service's own: it is another user's file.
func readSecret(path string, check bool) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s: not a regular file", path)
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok && int(s.Uid) != os.Geteuid() && !(check && os.Geteuid() == 0) {
		return "", fmt.Errorf("%s: owned by uid %d, not by this user (%d)", path, s.Uid, os.Geteuid())
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s: mode %04o, so others can read it (chmod 600)", path, st.Mode().Perm())
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if !secretForm.MatchString(s) {
		return "", fmt.Errorf("%s: not 32 to 256 letters, digits, '-' and '_' (openssl rand -hex 32 writes one)", path)
	}
	return s, nil
}

// config is what SIGHUP reads again: the secrets and the certificate.
type config struct {
	secrets []string
	cert    *tls.Certificate
}

type options struct {
	secret, previous, cert, key, name, publish string
}

func (o *options) load() (*config, error) {
	c := &config{}
	s, err := readSecret(o.secret, false)
	if err != nil {
		return nil, fmt.Errorf("-secret %w", err)
	}
	c.secrets = []string{s}
	if o.previous != "" {
		switch s, err := readSecret(o.previous, false); {
		case err == nil:
			c.secrets = append(c.secrets, s)
		case !os.IsNotExist(err):
			return nil, fmt.Errorf("-previous-secret %w", err)
		}
	}
	if o.cert != "" {
		k, err := tls.LoadX509KeyPair(o.cert, o.key)
		if err != nil {
			return nil, fmt.Errorf("-cert, -key: %w", err)
		}
		c.cert = &k
	} else if c.cert, err = selfSigned(o.name); err != nil {
		return nil, err
	}
	if o.publish != "" {
		if err := writeCert(o.publish, c.cert); err != nil {
			return nil, fmt.Errorf("-write-cert: %w", err)
		}
	}
	return c, nil
}

// writeCert writes the certificate the service shows, for -check to know the
// service by. It holds no key, and the file is replaced whole.
func writeCert(path string, c *tls.Certificate) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".cert-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	for _, der := range c.Certificate {
		if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return err
		}
	}
	if err := f.Chmod(0o644); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// selfSigned makes a certificate that lives as long as this process. Google's
// gateway doesn't check the certificate, so one from a CA adds nothing there.
func selfSigned(name string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// logger writes one JSON line an event. No secret, token, header or body goes in it.
type logger struct {
	mu  sync.Mutex
	out io.Writer
}

func (l *logger) note(event string, m map[string]any) {
	if m == nil {
		m = map[string]any{}
	}
	m["event"], m["time"] = event, time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.out.Write(append(b, '\n'))
}

func usage(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "varek-extproc: "+format+"\n", a...)
	os.Exit(2)
}

func main() {
	var o options
	flag.StringVar(&o.secret, "secret", "", "`file` with the secret the extension's metadata holds (mode 600)")
	flag.StringVar(&o.previous, "previous-secret", "", "during a rotation, `file` with the old secret, also accepted while it is there")
	flag.StringVar(&o.cert, "cert", "", "`file` with the TLS certificate (default: one made at each start); with -check, the one the service must show")
	flag.StringVar(&o.key, "key", "", "`file` with its key")
	flag.StringVar(&o.publish, "write-cert", "", "`file` to write the certificate to at each start and reload, for -check")
	flag.StringVar(&o.name, "name", "varek-extproc", "the name in the certificate made at each start")
	listen := flag.String("listen", ":443", "`address` to listen on; Agent Gateway connects to port 443")
	sock := flag.String("warden-socket", "", "the Warden's --decide-hooks `socket`")
	ms := flag.Int("deadline-ms", 1000, "how long the Warden may take, 100 to 1900; then the call fails")
	logTo := flag.String("log", "", "`file` to add the log to, a JSON line a request (default: stderr)")
	check := flag.String("check", "", "ask the service at `HOST:PORT` as the gateway would, and say what is wrong")
	gateway := flag.String("gateway", "", "with -check: the gateway's `name`, as in the policy")
	flag.Parse()
	if flag.NArg() > 0 {
		usage("%q: not an option", flag.Arg(0))
	}
	if o.secret == "" {
		usage("give -secret FILE")
	}
	if *check != "" {
		s, err := readSecret(o.secret, true)
		if err != nil {
			usage("-secret %v", err)
		}
		if *gateway == "" {
			usage("-check needs -gateway NAME")
		}
		known, err := serviceCert(o.cert)
		if err != nil {
			usage("-check needs -cert FILE, the certificate the service wrote (-write-cert): %v", err)
		}
		os.Exit(checkService(*check, s, *gateway, known))
	}
	if *sock == "" {
		usage("give -warden-socket PATH")
	}
	if (o.cert == "") != (o.key == "") {
		usage("give -cert and -key together")
	}
	if *ms < 100 || *ms > 1900 {
		usage("-deadline-ms takes 100 to 1900 (the extension's timeout is 2 s)")
	}
	log := &logger{out: os.Stderr}
	if *logTo != "" {
		f, err := os.OpenFile(*logTo, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			usage("-log %v", err)
		}
		log.out = f
	}
	c, err := o.load()
	if err != nil {
		usage("%v", err)
	}
	var live atomic.Pointer[config]
	live.Store(c)
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		usage("%v", err)
	}
	s := &service{conf: &live, sock: *sock, deadline: time.Duration(*ms) * time.Millisecond, log: log,
		held: make(chan struct{}, maxHeld)}
	g := newServer(s, &live)
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for s := range sig {
			if s == syscall.SIGHUP {
				if c, err := o.load(); err != nil {
					log.note("reload_refused", map[string]any{"why": err.Error()})
				} else {
					live.Store(c)
					log.note("reloaded", map[string]any{"secrets": len(c.secrets)})
				}
				continue
			}
			// what is being decided may finish; a stream still open after that ends in an error
			t := time.AfterFunc(5*time.Second, g.Stop)
			g.GracefulStop()
			t.Stop()
			return
		}
	}()
	log.note("listening", map[string]any{"listen": l.Addr().String(), "warden": *sock, "deadline_ms": *ms,
		"secrets": len(c.secrets), "own_certificate": o.cert == "", "pid": os.Getpid()})
	if err := g.Serve(l); err != nil {
		usage("%v", err)
	}
	<-stopped
	log.note("stopped", map[string]any{"open": s.open.Load()})
}

func newServer(s *service, live *atomic.Pointer[config]) *grpc.Server {
	t := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return live.Load().cert, nil }}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(t)), grpc.ConnectionTimeout(10*time.Second),
		grpc.MaxConcurrentStreams(1000), grpc.MaxHeaderListSize(64<<10), grpc.MaxRecvMsgSize(4<<20),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: time.Minute, Timeout: 20 * time.Second}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}))
	extproc.RegisterExternalProcessorServer(g, s)
	return g
}
