// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	secret = "0123456789abcdef0123456789abcdef"
	gwName = "projects/p-12345/locations/us-central1/agentGateways/g"
	goOn   = "0 {}"
	no403  = `403 {"error":"no"}`
)

// asked is one message to the stand-in for the Warden, taken apart.
type asked struct {
	flags, bodyLen                             uint32
	until                                      uint64
	method, gateway, tok, authority, path, hdr string
	body                                       []byte
}

type rig struct {
	t      *testing.T
	client extproc.ExternalProcessorClient
	asked  chan asked
	conf   *atomic.Pointer[config]
	log    *bytes.Buffer
	svc    *service
}

// newRig starts the service on localhost, over TLS, in front of a Warden that
// answers with reply ("": it closes; "hang": it never answers; bytes after
// "raw:" are sent as they are).
func newRig(t *testing.T, reply string) *rig {
	t.Helper()
	d, err := os.MkdirTemp("", "x") // short: a socket's path has at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	r := &rig{t: t, asked: make(chan asked, 64), conf: &atomic.Pointer[config]{}, log: &bytes.Buffer{}}
	w, err := net.Listen("unix", filepath.Join(d, "w"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	go func() {
		for {
			c, err := w.Accept()
			if err != nil {
				return
			}
			go r.warden(c, reply)
		}
	}()
	cert, err := selfSigned("t")
	if err != nil {
		t.Fatal(err)
	}
	r.conf.Store(&config{secrets: []string{secret}, cert: cert})
	r.svc = &service{conf: r.conf, sock: filepath.Join(d, "w"), deadline: 300 * time.Millisecond,
		log: &logger{out: r.log}, held: make(chan struct{}, 2)}
	g := newServer(r.svc, r.conf)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go g.Serve(l)
	t.Cleanup(g.Stop)
	known, err := certOf(d, cert)
	if err != nil {
		t.Fatal(err)
	}
	c, err := grpc.NewClient("passthrough:///"+l.Addr().String(), grpc.WithNoProxy(),
		grpc.WithTransportCredentials(credentials.NewTLS(known)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	r.client = extproc.NewExternalProcessorClient(c)
	return r
}

// certOf has the certificate written and read back, as the service and -check do
func certOf(dir string, c *tls.Certificate) (*tls.Config, error) {
	p := filepath.Join(dir, "cert.pem")
	if err := writeCert(p, c); err != nil {
		return nil, err
	}
	return serviceCert(p)
}

func (r *rig) warden(c net.Conn, reply string) {
	defer c.Close()
	h := make([]byte, 24)
	if _, err := io.ReadFull(c, h); err != nil {
		return
	}
	le := binary.LittleEndian
	if le.Uint32(h) != whMagic || le.Uint32(h[4:]) != whAGW {
		r.t.Errorf("not the front's message: %x", h)
	}
	b := make([]byte, le.Uint64(h[8:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return
	}
	a := asked{flags: le.Uint32(b), until: le.Uint64(h[16:])}
	str := func(x []byte) string { return string(bytes.TrimRight(x, "\x00")) }
	a.method, a.gateway = str(b[24:40]), str(b[40:368])
	rest := b[368:]
	for i, to := range []*string{&a.tok, &a.authority, &a.path, &a.hdr} {
		n := le.Uint32(b[4+4*i:])
		*to, rest = string(rest[:n]), rest[n:]
	}
	a.body = rest
	r.asked <- a
	switch {
	case reply == "hang":
		io.ReadAll(c)
	case reply == "":
	case strings.HasPrefix(reply, "raw:"):
		c.Write([]byte(reply[4:]))
	default:
		c.Write(append(le.AppendUint32(nil, uint32(len(reply))), reply...))
	}
}

// first is a request's first message, as Agent Gateway sends it.
func first(change func(*extproc.ProcessingRequest), end bool, headers ...string) *extproc.ProcessingRequest {
	if headers == nil {
		headers = []string{":method", "POST", ":authority", "crm.example.com", ":path", "/mcp", ":scheme", "https",
			"content-type", "application/json", signed, "a.b.c"}
	}
	var hs []*corev3.HeaderValue
	for i := 0; i < len(headers); i += 2 {
		hs = append(hs, &corev3.HeaderValue{Key: headers[i], RawValue: []byte(headers[i+1])})
	}
	md, _ := structpb.NewStruct(map[string]any{"varek_secret": secret, "varek_gateway": gwName})
	m := &extproc.ProcessingRequest{
		Request: &extproc.ProcessingRequest_RequestHeaders{RequestHeaders: &extproc.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: hs}, EndOfStream: end}},
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{namespace + "projects/p/x": md}},
		ProtocolConfig: &extproc.ProtocolConfiguration{RequestBodyMode: filterv3.ProcessingMode_FULL_DUPLEX_STREAMED,
			ResponseBodyMode: filterv3.ProcessingMode_FULL_DUPLEX_STREAMED},
	}
	if change != nil {
		change(m)
	}
	return m
}

func body(b string, end bool) *extproc.ProcessingRequest {
	return &extproc.ProcessingRequest{Request: &extproc.ProcessingRequest_RequestBody{
		RequestBody: &extproc.HttpBody{Body: []byte(b), EndOfStream: end}}}
}

func trailer() *extproc.ProcessingRequest {
	return &extproc.ProcessingRequest{Request: &extproc.ProcessingRequest_RequestTrailers{RequestTrailers: &extproc.HttpTrailers{}}}
}

func (r *rig) open(ms ...*extproc.ProcessingRequest) extproc.ExternalProcessor_ProcessClient {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	r.t.Cleanup(cancel)
	s, err := r.client.Process(ctx)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, m := range ms {
		if err := s.Send(m); err != nil && !errors.Is(err, io.EOF) {
			r.t.Fatal(err)
		}
	}
	return s
}

// noPermission holds the stream to an end that Envoy takes as a failure: an
// error, with nothing sent before it.
func noPermission(t *testing.T, s extproc.ExternalProcessor_ProcessClient, code codes.Code) {
	t.Helper()
	m, err := s.Recv()
	switch {
	case err == nil:
		t.Fatalf("answered: %v", m)
	case errors.Is(err, io.EOF):
		t.Fatal("a clean close before the decision: the gateway would let the request go on")
	case status.Code(err) != code:
		t.Fatalf("got %v, want %v", err, code)
	case strings.Contains(err.Error(), "secret"):
		t.Fatalf("the caller is told why: %v", err)
	}
}

func TestNoPermissionIsNeverACleanClose(t *testing.T) {
	meta := func(ns, s string) func(*extproc.ProcessingRequest) {
		return func(m *extproc.ProcessingRequest) {
			x, _ := structpb.NewStruct(map[string]any{"varek_secret": s, "varek_gateway": gwName})
			m.MetadataContext.FilterMetadata = map[string]*structpb.Struct{ns: x}
		}
	}
	mode := func(q, s filterv3.ProcessingMode_BodySendMode) func(*extproc.ProcessingRequest) {
		return func(m *extproc.ProcessingRequest) {
			m.ProtocolConfig = &extproc.ProtocolConfiguration{RequestBodyMode: q, ResponseBodyMode: s}
		}
	}
	const full = filterv3.ProcessingMode_FULL_DUPLEX_STREAMED
	for _, c := range []struct {
		name string
		m    []*extproc.ProcessingRequest
		code codes.Code
	}{
		{"another secret", []*extproc.ProcessingRequest{first(meta(namespace+"e", secret[:31]+"0"), true)}, codes.PermissionDenied},
		{"an empty secret", []*extproc.ProcessingRequest{first(meta(namespace+"e", ""), true)}, codes.PermissionDenied},
		{"a longer secret", []*extproc.ProcessingRequest{first(meta(namespace+"e", secret+"0"), true)}, codes.PermissionDenied},
		{"the secret in another filter's metadata", []*extproc.ProcessingRequest{first(meta("envoy.filters.http.mcp", secret), true)}, codes.PermissionDenied},
		{"no metadata", []*extproc.ProcessingRequest{first(func(m *extproc.ProcessingRequest) { m.MetadataContext = nil }, true)}, codes.PermissionDenied},
		{"a body first", []*extproc.ProcessingRequest{body("x", true)}, codes.PermissionDenied},
		{"a gateway that doesn't wait", []*extproc.ProcessingRequest{first(func(m *extproc.ProcessingRequest) { m.ObservabilityMode = true }, true)}, codes.Unavailable},
		{"no mode", []*extproc.ProcessingRequest{first(func(m *extproc.ProcessingRequest) { m.ProtocolConfig = nil }, true)}, codes.Unavailable},
		{"bodies not sent", []*extproc.ProcessingRequest{first(mode(filterv3.ProcessingMode_NONE, full), false)}, codes.Unavailable},
		{"bodies buffered", []*extproc.ProcessingRequest{first(mode(filterv3.ProcessingMode_BUFFERED, full), false)}, codes.Unavailable},
		{"responses streamed another way", []*extproc.ProcessingRequest{first(mode(full, filterv3.ProcessingMode_STREAMED), false)}, codes.Unavailable},
		{"no :authority", []*extproc.ProcessingRequest{first(nil, true, ":method", "POST", ":path", "/")}, codes.Unavailable},
		{"no :path", []*extproc.ProcessingRequest{first(nil, true, ":method", "POST", ":authority", "a")}, codes.Unavailable},
		{"no :method", []*extproc.ProcessingRequest{first(nil, true, ":path", "/", ":authority", "a")}, codes.Unavailable},
		{":authority twice", []*extproc.ProcessingRequest{first(nil, true, ":method", "POST", ":path", "/", ":authority", "a", ":authority", "b")}, codes.Unavailable},
		{"a line in a header", []*extproc.ProcessingRequest{first(nil, true, ":method", "POST", ":path", "/", ":authority", "a", "mcp-name", "a\r\nmcp-method: b")}, codes.Unavailable},
		{"a long host", []*extproc.ProcessingRequest{first(nil, true, ":method", "POST", ":path", "/", ":authority", strings.Repeat("a", authMax+1))}, codes.Unavailable},
		{"a long token", []*extproc.ProcessingRequest{first(nil, true, ":method", "POST", ":path", "/", ":authority", "a", signed, strings.Repeat("a", tokenMax+1))}, codes.Unavailable},
		{"headers twice", []*extproc.ProcessingRequest{first(nil, false), first(nil, true)}, codes.Unavailable},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, goOn)
			noPermission(t, r.open(c.m...), c.code)
			if len(r.asked) > 0 {
				t.Error("the Warden was asked")
			}
		})
	}
}

func TestWhatIsNoAnswer(t *testing.T) {
	long := string(binary.LittleEndian.AppendUint32(nil, ansMax+1))
	for _, a := range []string{"", "hang", "raw:", "raw:\x04\x00", "raw:\x10\x00\x00\x000 {}", "raw:" + long,
		"0", "0 ", "0  {}", "0 {\"a\":1}", "0 []", "00 {}", "+0 {}", "-1 {}", " 0 {}", "{}", "200", "200 {", "403 null",
		"100 {}", "302 {}", "500 {}", "999 {}", "0 {} "} {
		t.Run(a[:min(len(a), 20)], func(t *testing.T) {
			t.Parallel()
			r := newRig(t, a)
			start := time.Now()
			noPermission(t, r.open(first(nil, false), body(`{}`, true)), codes.Unavailable)
			if time.Since(start) > 2*time.Second {
				t.Error("too late")
			}
		})
	}
	t.Run("no Warden", func(t *testing.T) {
		r := newRig(t, goOn)
		r.svc.sock += "none"
		noPermission(t, r.open(first(nil, true)), codes.Unavailable)
	})
}

func TestWhatTheWardenIsAsked(t *testing.T) {
	r := newRig(t, no403)
	s := r.open(first(nil, false, ":method", "POST", ":authority", "CRM.example.com:443", ":path", "/mcp?x=1", ":scheme", "https",
		"x-forwarded-proto", "https", "Content-Type", "application/json", "content-type", "text/plain", "mcp-name", "a",
		"authorization", "Bearer hidden", "cookie", "hidden", "x-other", "hidden", signed, "a.b.c", "traceparent", "00-1"),
		body("ab", false), body("", false), body("cd", true))
	m, err := s.Recv()
	if err != nil {
		t.Fatal(err)
	}
	i := m.GetImmediateResponse()
	if i.GetStatus().GetCode() != 403 || string(i.GetBody()) != `{"error":"no"}` {
		t.Errorf("the refusal: %v", i)
	}
	a := <-r.asked
	want := asked{method: "POST", gateway: gwName, tok: "a.b.c", authority: "CRM.example.com:443", path: "/mcp?x=1",
		hdr: "content-type: application/json\r\ncontent-type: text/plain\r\nmcp-name: a\r\ntraceparent: 00-1\r\n"}
	if a.flags != 0 || a.method != want.method || a.gateway != want.gateway || a.tok != want.tok || a.authority != want.authority ||
		a.path != want.path || a.hdr != want.hdr || string(a.body) != "abcd" {
		t.Errorf("asked %+v", a)
	}
	if left := int64(a.until) - time.Now().UnixMilli(); left > 280 {
		t.Errorf("the Warden is told %d ms, not less than this side waits", left)
	}
	if err := s.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Recv(); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("a refused stream ends in %v, not an error", err)
	}
	time.Sleep(50 * time.Millisecond)
	if l := r.log.String(); strings.Contains(l, "hidden") || strings.Contains(l, secret) || strings.Contains(l, "a.b.c") || strings.Contains(l, "crm") {
		t.Errorf("the log repeats what it was sent: %s", l)
	}
}

func TestFlags(t *testing.T) {
	base := []string{":method", "POST", ":authority", "a", ":path", "/"}
	big := strings.Repeat("x", bodyMax/2+1)
	for _, c := range []struct {
		name string
		want uint32
		m    []*extproc.ProcessingRequest
	}{
		{"https", 0, []*extproc.ProcessingRequest{first(nil, true, append(base, ":scheme", "https")...)}},
		{"http", agwPlain, []*extproc.ProcessingRequest{first(nil, true, append(base, ":scheme", "http")...)}},
		{"no scheme", agwPlain, []*extproc.ProcessingRequest{first(nil, true, base...)}},
		{"https by its own word only", agwPlain, []*extproc.ProcessingRequest{first(nil, true, append(base, ":scheme", "https", "x-forwarded-proto", "http")...)}},
		{"trailers", agwTrail, []*extproc.ProcessingRequest{first(nil, false), body("x", false), trailer()}},
		{"the largest body", 0, []*extproc.ProcessingRequest{first(nil, false), body(big[1:], false), body(big[1:], true)}},
		{"a body over the limit", agwOver, []*extproc.ProcessingRequest{first(nil, false), body(big, false), body(big, false)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, no403)
			if m, err := r.open(c.m...).Recv(); err != nil || m.GetImmediateResponse() == nil {
				t.Fatal(m, err)
			}
			if a := <-r.asked; a.flags != c.want || (c.want&agwOver != 0 && len(a.body) > 0) {
				t.Errorf("flags %d, a body of %d", a.flags, len(a.body))
			}
		})
	}
}

// exchange collects what the gateway gets back.
type got struct {
	reqHeaders, respHeaders, reqTrailers, respTrailers int
	req, resp                                          []byte
	reqEnd, respEnd                                    bool
	longest                                            int
}

func (g *got) take(t *testing.T, m *extproc.ProcessingResponse) {
	t.Helper()
	b := func(r *extproc.BodyResponse, to *[]byte, end *bool) {
		x := r.GetResponse().GetBodyMutation().GetStreamedResponse()
		if x == nil || *end {
			t.Fatalf("not a piece of a body, or one after its end: %v", r)
		}
		*to, *end = append(*to, x.GetBody()...), x.GetEndOfStream()
		g.longest = max(g.longest, len(x.GetBody()))
	}
	switch r := m.GetResponse().(type) {
	case *extproc.ProcessingResponse_RequestHeaders:
		g.reqHeaders++
	case *extproc.ProcessingResponse_ResponseHeaders:
		g.respHeaders++
	case *extproc.ProcessingResponse_RequestTrailers:
		g.reqTrailers++
	case *extproc.ProcessingResponse_ResponseTrailers:
		g.respTrailers++
	case *extproc.ProcessingResponse_RequestBody:
		b(r.RequestBody, &g.req, &g.reqEnd)
	case *extproc.ProcessingResponse_ResponseBody:
		b(r.ResponseBody, &g.resp, &g.respEnd)
	default:
		t.Fatalf("%T", r)
	}
}

func TestAnAllowedRequestGoesOnWhole(t *testing.T) {
	r := newRig(t, goOn)
	b := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320 KB: more than one message may hold
	s := r.open(first(nil, false), body(string(b[:100000]), false), body(string(b[100000:]), false), body("", true))
	var g got
	recv := func(done func() bool) {
		t.Helper()
		for !done() {
			m, err := s.Recv()
			if err != nil {
				t.Fatal(err)
			}
			g.take(t, m)
		}
	}
	recv(func() bool { return g.reqEnd })
	if g.reqHeaders != 1 || !bytes.Equal(g.req, b) || g.longest > 128_000 {
		t.Fatalf("%d headers, %d bytes, the longest message %d", g.reqHeaders, len(g.req), g.longest)
	}
	send := func(m *extproc.ProcessingRequest) {
		t.Helper()
		if err := s.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	send(&extproc.ProcessingRequest{Request: &extproc.ProcessingRequest_ResponseHeaders{ResponseHeaders: &extproc.HttpHeaders{}}})
	resp := func(b []byte, end bool) *extproc.ProcessingRequest {
		return &extproc.ProcessingRequest{Request: &extproc.ProcessingRequest_ResponseBody{ResponseBody: &extproc.HttpBody{Body: b, EndOfStream: end}}}
	}
	send(resp([]byte("one"), false)) // a stream's first event comes back before the second is sent
	recv(func() bool { return len(g.resp) == 3 })
	send(resp(b, false))
	send(&extproc.ProcessingRequest{Request: &extproc.ProcessingRequest_ResponseTrailers{ResponseTrailers: &extproc.HttpTrailers{}}})
	recv(func() bool { return g.respTrailers == 1 })
	if g.respHeaders != 1 || !bytes.Equal(g.resp, append([]byte("one"), b...)) || g.longest > 128_000 {
		t.Errorf("the response: %d headers, %d bytes", g.respHeaders, len(g.resp))
	}
	s.CloseSend()
	if m, err := s.Recv(); !errors.Is(err, io.EOF) {
		t.Errorf("the end of an allowed exchange: %v %v", m, err)
	}
}

func TestADryRunLetsAnyRequestGoOnWhole(t *testing.T) {
	r := newRig(t, goOn)
	big := strings.Repeat("y", bodyMax)
	s := r.open(first(nil, false), body(big, false), body("z", false), body(big, false), trailer())
	var g got
	for g.reqTrailers == 0 {
		m, err := s.Recv()
		if err != nil {
			t.Fatal(err)
		}
		g.take(t, m)
	}
	if string(g.req) != big+"z"+big || g.reqEnd {
		t.Errorf("%d bytes, ended %v", len(g.req), g.reqEnd)
	}
	s = r.open(first(nil, true))
	m, err := s.Recv()
	if err != nil || m.GetRequestHeaders() == nil {
		t.Fatal(m, err)
	}
	s.CloseSend()
	if m, err := s.Recv(); !errors.Is(err, io.EOF) {
		t.Errorf("a request with no body gets %v %v after its headers", m, err)
	}
}

func TestHeldRequestsAreBounded(t *testing.T) {
	r := newRig(t, goOn)
	a, b := r.open(first(nil, false)), r.open(first(nil, false)) // the rig holds two
	time.Sleep(200 * time.Millisecond)
	noPermission(t, r.open(first(nil, true)), codes.Unavailable)
	for _, s := range []extproc.ExternalProcessor_ProcessClient{a, b} {
		s.Send(body("x", true))
		if m, err := s.Recv(); err != nil || m.GetRequestHeaders() == nil {
			t.Fatal(m, err)
		}
	}
	if m, err := r.open(first(nil, true)).Recv(); err != nil || m.GetRequestHeaders() == nil {
		t.Fatal("room isn't given back:", m, err) // a and b are still open: only held ones count
	}
	c := r.open(first(nil, false), body("x", false))
	c.CloseSend() // the gateway gives up before the request is whole
	noPermission(t, c, codes.Unavailable)
}

// Every way a stream ends has to end Process too: one left behind would keep
// its memory, and keep the service from stopping.
func TestNoCallIsLeftBehind(t *testing.T) {
	r := newRig(t, goOn)
	r.svc.held = make(chan struct{}, 256)
	for i := range 200 {
		ctx, cancel := context.WithCancel(context.Background())
		s, err := r.client.Process(ctx)
		if err != nil {
			t.Fatal(err)
		}
		s.Send(first(nil, i%2 == 0))
		if i%2 == 0 { // allowed, and cut off before its response
			if _, err := s.Recv(); err != nil {
				t.Fatal(err)
			}
			<-r.asked
		}
		cancel()
	}
	r.quiet()
}

// quiet waits for the calls to end, so that the log is whole.
func (r *rig) quiet() {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.svc.open.Load() > 0 {
		if time.Now().After(deadline) {
			r.t.Fatalf("%d calls are still there", r.svc.open.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestARotatedSecret(t *testing.T) {
	r := newRig(t, no403)
	c := *r.conf.Load()
	c.secrets = []string{strings.Repeat("n", 32), secret}
	r.conf.Store(&c)
	for range 2 {
		s := r.open(first(nil, true))
		if m, err := s.Recv(); err != nil || m.GetImmediateResponse() == nil {
			t.Fatal("the previous secret:", m, err)
		}
		s.CloseSend() // as the gateway does; without it the service waits for linger, as long as quiet does
	}
	c2 := c
	c2.secrets = c.secrets[:1]
	r.conf.Store(&c2)
	noPermission(t, r.open(first(nil, true)), codes.PermissionDenied)
	r.quiet()
	if n := strings.Count(r.log.String(), `"event":"old_secret"`); n != 1 {
		t.Fatalf("the old secret's use was logged %d times in a minute", n)
	}
}

func TestOnlyTheServicesCertificate(t *testing.T) {
	mine, err := selfSigned("t")
	if err != nil {
		t.Fatal(err)
	}
	other, err := selfSigned("t")
	if err != nil {
		t.Fatal(err)
	}
	known, err := certOf(t.TempDir(), mine)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*tls.Certificate{mine, other} {
		a, b := net.Pipe()
		go tls.Server(a, &tls.Config{Certificates: []tls.Certificate{*c}}).Handshake()
		b.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tls.Client(b, known).Handshake(); (err == nil) != (c == mine) {
			t.Errorf("the service's own: %v, the handshake: %v", c == mine, err)
		}
		a.Close()
		b.Close()
	}
	for _, text := range []string{"", "x", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"} {
		p := filepath.Join(t.TempDir(), "c")
		os.WriteFile(p, []byte(text), 0o600)
		if _, err := serviceCert(p); err == nil {
			t.Errorf("%q: taken for a certificate", text)
		}
	}
}

func TestReadSecret(t *testing.T) {
	d := t.TempDir()
	put := func(n, text string, mode os.FileMode) string {
		p := filepath.Join(d, n)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
		return p
	}
	if s, err := readSecret(put("good", secret+"\n", 0o600), false); err != nil || s != secret {
		t.Error(s, err)
	}
	os.Symlink(filepath.Join(d, "good"), filepath.Join(d, "link"))
	for _, p := range []string{put("short", secret[1:], 0o600), put("brace", "{"+secret+"}", 0o600), put("open", secret, 0o640),
		put("two", secret+"\n"+secret, 0o600), filepath.Join(d, "link"), d, filepath.Join(d, "none")} {
		if s, err := readSecret(p, true); err == nil {
			t.Errorf("%s: read as %q", filepath.Base(p), s)
		} else if strings.Contains(err.Error(), secret[1:]) {
			t.Errorf("the error repeats the secret: %v", err)
		}
	}
}

func FuzzParseAnswer(f *testing.F) {
	for _, s := range []string{goOn, no403, `200 {"a":[1]}`, "0", "0 {}{}"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := parseAnswer(b)
		if err != nil {
			return
		}
		if a.status == 0 && string(b) != goOn {
			t.Fatalf("%q lets a request go on", b)
		}
		if a.status != 0 && !json.Valid(a.body) {
			t.Fatalf("%q", b)
		}
	})
}
