// The v1.60 probe (docs/security/v1.60-agent-gateway.md, D1): an Envoy
// ext_proc service for a real Agent Gateway. It decides nothing. It writes
// down the shape of every message it gets, one JSON line each, and passes the
// request and the response on.
//
// A request may ask for another behaviour with the header x-varek-probe, to
// see what the caller gets when the service refuses, fails or goes silent.
//
// No token, cookie or body is written down: a token is described (its kind
// and, for a JWT, who issued it and to whom), a body is its length and
// SHA-256. Long numbers, long random strings and the names given with -mask
// are masked, so a project's ID or number doesn't reach the log.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	chunk   = 62 << 10 // a message to the gateway: Google allows 128 kB
	maxHold = 8 << 20  // the most of one request that is held
	header  = "x-varek-probe"
)

/* ---- what is written down ---- */

var (
	digits  = regexp.MustCompile(`[0-9]{6,}`)
	long    = regexp.MustCompile(`[A-Za-z0-9_+=-]{40,}`)
	jwt     = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
	secrets = regexp.MustCompile(`(?i)authorization|cookie|token|jwt|assertion|secret|dpop|api-?key`)
	traces  = map[string]bool{"traceparent": true, "x-cloud-trace-context": true, "x-request-id": true, "x-varek-nonce": true}
	masks   []string
	keys    = map[string]*ecdsa.PublicKey{} // -keys, by key ID
	agentID string                          // -agent
)

func loadKeys(b []byte) error {
	var d struct {
		Keys []struct{ Kid, Kty, Crv, X, Y string }
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return err
	}
	for _, k := range d.Keys {
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if k.Kty != "EC" || k.Crv != "P-256" || err1 != nil || err2 != nil {
			continue
		}
		p := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if _, err := p.ECDH(); err == nil { // a point on the curve
			keys[k.Kid] = p
		}
	}
	return nil
}

// signature says whether one of the published keys signed this ES256 token.
func signature(kid string, p []string) string {
	k := keys[kid]
	if k == nil {
		return "its key isn't in the published file"
	}
	b, err := base64.RawURLEncoding.DecodeString(p[2])
	sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if err != nil || len(b) != 64 || !ecdsa.Verify(k, sum[:], new(big.Int).SetBytes(b[:32]), new(big.Int).SetBytes(b[32:])) {
		return "wrong"
	}
	return "right"
}

func mask(s string) string {
	for _, m := range masks {
		s = strings.ReplaceAll(s, m, "<masked>")
	}
	s = jwt.ReplaceAllString(s, "<jwt>")
	s = long.ReplaceAllStringFunc(s, func(v string) string { return fmt.Sprintf("<%d chars>", len(v)) })
	return digits.ReplaceAllStringFunc(s, func(v string) string { return fmt.Sprintf("<%d digits>", len(v)) })
}

// tokenShape describes a credential without repeating any of it.
func tokenShape(v string) any {
	d := map[string]any{"chars": len(v)}
	if i := strings.IndexByte(v, ' '); i > 0 && i < 12 {
		d["scheme"], v = v[:i], v[i+1:]
	}
	p := strings.Split(v, ".")
	if len(p) != 3 {
		return d
	}
	var h, c map[string]any
	for i, to := range []*map[string]any{&h, &c} {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p[i], "="))
		if err != nil || json.Unmarshal(b, to) != nil {
			return d
		}
	}
	d["jwt_alg"], d["jwt_typ"] = h["alg"], h["typ"]
	var names []string
	for k := range c {
		names = append(names, k)
	}
	sort.Strings(names)
	d["jwt_claims"] = names
	if len(keys) > 0 && h["alg"] == "ES256" {
		kid, _ := h["kid"].(string)
		d["jwt_kid"], d["jwt_signature"] = mask(kid), signature(kid, p)
	}
	if x, ok := c["iam_principal"].(string); ok && agentID != "" {
		d["jwt_names_the_agent"] = strings.HasSuffix(x, agentID)
	}
	if x, ok := c["additional_claims"].(map[string]any); ok {
		more := []string{}
		for k := range x {
			more = append(more, mask(k))
		}
		sort.Strings(more)
		d["jwt_additional_claims"] = more
	}
	for _, k := range []string{"iss", "aud", "sub", "azp", "iam_principal"} {
		if x, ok := c[k]; ok {
			b, _ := json.Marshal(x)
			d["jwt_"+k] = mask(string(b))
		}
	}
	e, ok1 := c["exp"].(float64)
	i, ok2 := c["iat"].(float64)
	if ok1 && ok2 {
		d["jwt_lifetime_s"] = e - i
	}
	return d
}

func value(k, v string) any {
	k = strings.ToLower(k)
	switch {
	case secrets.MatchString(k):
		return tokenShape(v)
	case traces[k]:
		return v
	}
	return mask(v)
}

func tree(k string, v *structpb.Value) any {
	switch x := v.GetKind().(type) {
	case *structpb.Value_StructValue:
		return fields(x.StructValue)
	case *structpb.Value_ListValue:
		out := []any{}
		for _, e := range x.ListValue.GetValues() {
			out = append(out, tree(k, e))
		}
		return out
	case *structpb.Value_StringValue:
		// the probe's own stand-in for D6's secret, which isn't one
		if k == "varek_probe_token" {
			return x.StringValue
		}
		return value(k, x.StringValue)
	}
	return v.AsInterface()
}

func fields(s *structpb.Struct) map[string]any {
	out := map[string]any{}
	for k, v := range s.GetFields() {
		out[mask(k)] = tree(k, v)
	}
	return out
}

func headers(h *extproc.HttpHeaders) (list []map[string]any, mode string) {
	for _, e := range h.GetHeaders().GetHeaders() {
		v := e.GetValue()
		if len(e.GetRawValue()) > 0 {
			v = string(e.GetRawValue())
		}
		if strings.EqualFold(e.GetKey(), header) {
			mode = v
		}
		list = append(list, map[string]any{"name": e.GetKey(), "value": value(e.GetKey(), v)})
	}
	return
}

var (
	outMu sync.Mutex
	out   *os.File
	ids   atomic.Int64
)

func note(m map[string]any) {
	m["time"] = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	b, err := json.Marshal(m)
	if err != nil {
		b = []byte(fmt.Sprintf(`{"event":"unwritable","error":%q}`, err))
	}
	outMu.Lock()
	defer outMu.Unlock()
	if _, err := out.Write(append(b, '\n')); err != nil {
		log.Fatal(err)
	}
}

/* ---- the service ---- */

type service struct {
	extproc.UnimplementedExternalProcessorServer
}

func headersReply(request bool) *extproc.ProcessingResponse {
	r := &extproc.HeadersResponse{Response: &extproc.CommonResponse{}}
	if request {
		return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_RequestHeaders{RequestHeaders: r}}
	}
	return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_ResponseHeaders{ResponseHeaders: r}}
}

func bodyReply(request bool, b []byte, end bool) *extproc.ProcessingResponse {
	r := &extproc.BodyResponse{Response: &extproc.CommonResponse{BodyMutation: &extproc.BodyMutation{
		Mutation: &extproc.BodyMutation_StreamedResponse{
			StreamedResponse: &extproc.StreamedBodyResponse{Body: b, EndOfStream: end}}}}}
	if request {
		return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_RequestBody{RequestBody: r}}
	}
	return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_ResponseBody{ResponseBody: r}}
}

func trailersReply(request bool) *extproc.ProcessingResponse {
	if request {
		return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_RequestTrailers{RequestTrailers: &extproc.TrailersResponse{}}}
	}
	return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_ResponseTrailers{ResponseTrailers: &extproc.TrailersResponse{}}}
}

func immediate(code typev3.StatusCode, body string) *extproc.ProcessingResponse {
	return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extproc.ImmediateResponse{
			Status: &typev3.HttpStatus{Code: code},
			Headers: &extproc.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{{
				Header: &corev3.HeaderValue{Key: "content-type", RawValue: []byte("application/json")}}}},
			Body: []byte(body)}}}
}

// refusal is what VAREK would answer a refused tools/call (v1.57's D7).
func refusal(req []byte) string {
	var r struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(req, &r) != nil || len(r.ID) == 0 {
		r.ID = json.RawMessage("null")
	}
	return `{"jsonrpc":"2.0","id":` + string(r.ID) +
		`,"result":{"isError":true,"content":[{"type":"text","text":"VAREK probe: refused."}]}}`
}

var errDone = errors.New("done")

func (service) Process(s extproc.ExternalProcessor_ProcessServer) error {
	id, start := ids.Add(1), time.Now()
	ev := func(name string, m map[string]any) {
		if m == nil {
			m = map[string]any{}
		}
		m["event"], m["stream"], m["ms"] = name, id, time.Since(start).Milliseconds()
		note(m)
	}
	open := map[string]any{}
	if p, ok := peer.FromContext(s.Context()); ok {
		if h, _, err := net.SplitHostPort(p.Addr.String()); err == nil {
			open["peer"] = h // an address in the VPC
		}
		if t, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			open["tls"] = tls.VersionName(t.State.Version)
			open["sni"], open["alpn"] = mask(t.State.ServerName), t.State.NegotiatedProtocol
			open["client_certs"] = len(t.State.PeerCertificates)
		}
	}
	if md, ok := metadata.FromIncomingContext(s.Context()); ok {
		g := map[string]any{}
		for k, v := range md {
			g[k] = value(k, strings.Join(v, ", "))
		}
		open["grpc_metadata"] = g
	}
	ev("open", open)
	err := s.Context().Err()
	if err == nil {
		err = exchange(s, ev)
	}
	end := "clean"
	switch {
	case errors.Is(err, errDone):
		err = nil
	case errors.Is(err, io.EOF):
		err, end = nil, "the gateway closed"
	case err != nil:
		end = "error: " + status.Code(err).String()
	}
	ev("close", map[string]any{"how": end})
	return err
}

func exchange(s extproc.ExternalProcessor_ProcessServer, ev func(string, map[string]any)) error {
	var (
		mode              string
		held              []byte
		parts             int
		decided           bool
		respSum           = sha256.New()
		respLen, respPart int
	)
	// decide answers a whole request, held until now.
	decide := func(trailers, bodied bool) error {
		decided = true
		sum := sha256.Sum256(held)
		ev("request_whole", map[string]any{"mode": mode, "bytes": len(held), "parts": parts,
			"sha256": hex.EncodeToString(sum[:]), "trailers": trailers})
		switch mode {
		case "refuse":
			return s.Send(immediate(typev3.StatusCode_OK, refusal(held)))
		case "refuse-403":
			return s.Send(immediate(typev3.StatusCode_Forbidden, refusal(held)))
		case "close-clean":
			return errDone
		case "close-error":
			return status.Error(codes.Unavailable, "probe")
		case "silent":
			select {
			case <-s.Context().Done():
			case <-time.After(30 * time.Second):
			}
			return status.Error(codes.DeadlineExceeded, "probe")
		case "slow":
			time.Sleep(4 * time.Second)
		case "change":
			held = []byte(strings.ReplaceAll(string(held), "probe-original", "probe-changed!"))
		}
		if err := s.Send(headersReply(true)); err != nil {
			return err
		}
		for b := held; bodied; {
			n := min(len(b), chunk)
			last := n == len(b)
			if err := s.Send(bodyReply(true, b[:n], last && !trailers)); err != nil {
				return err
			}
			if b = b[n:]; last {
				break
			}
		}
		if trailers {
			if err := s.Send(trailersReply(true)); err != nil {
				return err
			}
		}
		if mode == "close-after-request" {
			return errDone
		}
		return nil
	}
	first := true
	for {
		m, err := s.Recv()
		if err != nil {
			return err
		}
		x := map[string]any{}
		if first {
			first = false
			if c := m.GetProtocolConfig(); c != nil {
				x["protocol_config"] = c.String()
			}
			x["observability_mode"] = m.GetObservabilityMode()
		}
		if a := m.GetAttributes(); len(a) > 0 {
			o := map[string]any{}
			for k, v := range a {
				o[k] = fields(v)
			}
			x["attributes"] = o
		}
		if c := m.GetMetadataContext(); c != nil {
			o := map[string]any{}
			for k, v := range c.GetFilterMetadata() {
				o[mask(k)] = fields(v)
			}
			x["metadata_context"] = o
			var typed []string
			for k, v := range c.GetTypedFilterMetadata() {
				typed = append(typed, mask(k)+" "+v.GetTypeUrl())
			}
			x["typed_metadata"] = typed
		}
		switch r := m.GetRequest().(type) {
		case *extproc.ProcessingRequest_RequestHeaders:
			x["headers"], mode = headers(r.RequestHeaders)
			x["end_of_stream"] = r.RequestHeaders.GetEndOfStream()
			ev("request_headers", x)
			if mode == "close-clean-early" {
				return errDone
			}
			if r.RequestHeaders.GetEndOfStream() {
				err = decide(false, false)
			}
		case *extproc.ProcessingRequest_RequestBody:
			b := r.RequestBody.GetBody()
			parts++
			x["bytes"], x["end_of_stream"] = len(b), r.RequestBody.GetEndOfStream()
			ev("request_body", x)
			if len(held)+len(b) > maxHold {
				return status.Error(codes.ResourceExhausted, "probe")
			}
			held = append(held, b...)
			if r.RequestBody.GetEndOfStream() {
				err = decide(false, true)
			}
		case *extproc.ProcessingRequest_RequestTrailers:
			ev("request_trailers", x)
			if !decided {
				err = decide(true, parts > 0)
			}
		case *extproc.ProcessingRequest_ResponseHeaders:
			x["headers"], _ = headers(r.ResponseHeaders)
			x["end_of_stream"] = r.ResponseHeaders.GetEndOfStream()
			ev("response_headers", x)
			err = s.Send(headersReply(false))
		case *extproc.ProcessingRequest_ResponseBody:
			b, end := r.ResponseBody.GetBody(), r.ResponseBody.GetEndOfStream()
			respSum.Write(b)
			respLen += len(b)
			if respPart++; respPart <= 20 || end {
				x["bytes"], x["end_of_stream"] = len(b), end
				ev("response_body", x)
			}
			for {
				n := min(len(b), chunk)
				last := n == len(b)
				if err = s.Send(bodyReply(false, b[:n], last && end)); err != nil || last {
					break
				}
				b = b[n:]
			}
			if end {
				ev("response_whole", map[string]any{"bytes": respLen, "parts": respPart,
					"sha256": hex.EncodeToString(respSum.Sum(nil))})
			}
		case *extproc.ProcessingRequest_ResponseTrailers:
			ev("response_trailers", x)
			err = s.Send(trailersReply(false))
		default:
			x["type"] = fmt.Sprintf("%T", r)
			ev("unknown", x)
			return status.Error(codes.Unimplemented, "probe")
		}
		if err != nil {
			return err
		}
	}
}

func selfSigned(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

func main() {
	listen := flag.String("listen", ":443", "address to listen on")
	name := flag.String("name", "probe.varek-probe.internal", "name in the self-signed certificate")
	path := flag.String("log", "probe.jsonl", "file to add the JSON lines to")
	m := flag.String("mask", "", "names to mask, separated by commas")
	kf := flag.String("keys", "", "file with Google's published keys (JWKS), to check signed headers with")
	flag.StringVar(&agentID, "agent", "", "the agent's identity, to compare with the one a signed header names")
	flag.Parse()
	for _, v := range strings.Split(*m, ",") {
		if v != "" {
			masks = append(masks, v)
		}
	}
	if *kf != "" {
		b, err := os.ReadFile(*kf)
		if err == nil {
			err = loadKeys(b)
		}
		if err != nil {
			log.Fatal(err)
		}
	}
	var err error
	if out, err = os.OpenFile(*path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err != nil {
		log.Fatal(err)
	}
	cert, err := selfSigned(*name)
	if err != nil {
		log.Fatal(err)
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	g := grpc.NewServer(grpc.Creds(credentials.NewServerTLSFromCert(&cert)))
	extproc.RegisterExternalProcessorServer(g, service{})
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); g.Stop() }()
	note(map[string]any{"event": "listening"})
	if err := g.Serve(l); err != nil {
		log.Fatal(err)
	}
}
