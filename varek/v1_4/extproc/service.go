// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	namespace = "com.google.authz_extension." // then the extension's name: where Google puts its metadata
	signed    = "x-goog-iap-egress-jwt-assertion"
	chunk     = 62 << 10         // a message to the gateway: Google allows 128 kB
	maxHeld   = 256              // requests held at once, each up to bodyMax and a message
	arrive    = 10 * time.Second // for a whole request to come, once its headers have
	linger    = 5 * time.Second  // after a refusal, for the gateway to end the stream
)

type service struct {
	extproc.UnimplementedExternalProcessorServer
	conf     *atomic.Pointer[config]
	sock     string
	deadline time.Duration
	log      *logger
	held     chan struct{}
	open     atomic.Int64 // calls in Process
	quiet    atomic.Int64 // when a refused caller was last logged
	callers  atomic.Int64 // and how many since
	old      atomic.Int64 // when a call with the old secret was last logged
}

type stream = extproc.ExternalProcessor_ProcessServer

// known holds a request to the extension's secret, and gives the gateway's
// name that came with it, and whether the secret was the old one of a rotation. Only Google's own namespace is read: another one
// may hold what an agent wrote.
func (c *config) known(m *extproc.ProcessingRequest) (gateway string, old, ok bool) {
	for ns, v := range m.GetMetadataContext().GetFilterMetadata() {
		if !strings.HasPrefix(ns, namespace) {
			continue
		}
		got := []byte(v.GetFields()["varek_secret"].GetStringValue())
		for i, s := range c.secrets {
			if subtle.ConstantTimeCompare(got, []byte(s)) == 1 {
				return v.GetFields()["varek_gateway"].GetStringValue(), i > 0, true
			}
		}
	}
	return "", false, false
}

// readHeaders takes the request's headers apart. The Warden gets only the
// ones it reads: a token or a cookie the extension forwards by mistake stops here.
func readHeaders(h *extproc.HttpHeaders, r *request) error {
	var head bytes.Buffer
	seen := map[string]bool{}
	var scheme, proto string
	for _, e := range h.GetHeaders().GetHeaders() {
		k, v := strings.ToLower(e.GetKey()), e.GetValue()
		if len(e.GetRawValue()) > 0 {
			v = string(e.GetRawValue())
		}
		var to *string
		switch k {
		case ":method":
			to = &r.method
		case ":authority":
			to = &r.authority
		case ":path":
			to = &r.path
		case ":scheme":
			to = &scheme
		case "x-forwarded-proto":
			to = &proto
		case signed:
			to = &r.tok
		case "content-type", "content-encoding", "traceparent":
		default:
			if !strings.HasPrefix(k, "mcp-") {
				continue
			}
		}
		if to != nil {
			if seen[k] {
				return fmt.Errorf("%s came twice", k)
			}
			seen[k], *to = true, v
			continue
		}
		if strings.ContainsAny(k+v, "\r\n\x00") || strings.ContainsAny(k, ": \t") {
			return errors.New("a header holds a byte no header does")
		}
		head.WriteString(k + ": " + v + "\r\n")
	}
	for _, k := range []string{":method", ":authority", ":path"} {
		if !seen[k] {
			return fmt.Errorf("%s didn't come: the extension's forwardHeaders has to list it", k)
		}
	}
	if scheme != "https" || (seen["x-forwarded-proto"] && proto != "https") {
		r.flags |= agwPlain
		r.scheme = fmt.Sprintf("%.16s, %.16s", scheme, proto) // for the log
	}
	r.head = head.Bytes()
	switch {
	case len(r.tok) > tokenMax:
		return errors.New("Google's signed header is too long")
	case len(r.authority) > authMax || len(r.path) > pathMax || len(r.head) > headMax:
		return errors.New("its headers are too long")
	case len(r.method) > 15 || len(r.gwName) > 327:
		return errors.New("its method or the gateway's name is too long")
	}
	return nil
}

/* ---- the messages to the gateway ---- */

func headersReply(request bool) *extproc.ProcessingResponse {
	r := &extproc.HeadersResponse{Response: &extproc.CommonResponse{}}
	if request {
		return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_RequestHeaders{RequestHeaders: r}}
	}
	return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_ResponseHeaders{ResponseHeaders: r}}
}

func trailersReply(request bool) *extproc.ProcessingResponse {
	if request {
		return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_RequestTrailers{RequestTrailers: &extproc.TrailersResponse{}}}
	}
	return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_ResponseTrailers{ResponseTrailers: &extproc.TrailersResponse{}}}
}

func sendBody(s stream, request bool, b []byte, end bool) error {
	for {
		n := min(len(b), chunk)
		last := n == len(b)
		r := &extproc.BodyResponse{Response: &extproc.CommonResponse{BodyMutation: &extproc.BodyMutation{
			Mutation: &extproc.BodyMutation_StreamedResponse{
				StreamedResponse: &extproc.StreamedBodyResponse{Body: b[:n], EndOfStream: last && end}}}}}
		m := &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_ResponseBody{ResponseBody: r}}
		if request {
			m = &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_RequestBody{RequestBody: r}}
		}
		if err := s.Send(m); err != nil || last {
			return err
		}
		b = b[n:]
	}
}

func refusal(a *answer) *extproc.ProcessingResponse {
	return &extproc.ProcessingResponse{Response: &extproc.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extproc.ImmediateResponse{
			Status: &typev3.HttpStatus{Code: typev3.StatusCode(a.status)},
			Headers: &extproc.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{{
				Header: &corev3.HeaderValue{Key: "content-type", RawValue: []byte("application/json")}}}},
			Body: a.body}}}
}

/* ---- one call ---- */

type message struct {
	m   *extproc.ProcessingRequest
	err error
}

// receive reads the stream aside, so that waiting for a message can end. The
// stream's end is always the last message, unless Process has returned (done).
func receive(s stream, done <-chan struct{}) <-chan message {
	c := make(chan message)
	go func() {
		for {
			m, err := s.Recv()
			select {
			case c <- message{m, err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return c
}

var errLate = errors.New("it did not come in time")

func next(c <-chan message, late <-chan time.Time) (*extproc.ProcessingRequest, error) {
	select {
	case m := <-c:
		if errors.Is(m.err, io.EOF) {
			return nil, errors.New("the gateway ended the stream")
		}
		return m.m, m.err
	case <-late:
		return nil, errLate
	}
}

// Process is one HTTP request at the gateway. It returns nil, a clean close,
// only after the Warden let the request go on and the gateway ended the stream.
func (v *service) Process(s stream) (err error) {
	v.open.Add(1)
	defer v.open.Add(-1)
	start := time.Now()
	entry := map[string]any{}
	allowed := false
	defer func() {
		if p := recover(); p != nil {
			v.log.note("panic", map[string]any{"why": fmt.Sprint(p), "stack": string(debug.Stack())})
			err, entry["why"] = errors.New("panic"), "a fault in varek-extproc"
		}
		if err == nil && !allowed {
			err = errors.New("no decision")
		}
		switch {
		case entry["quiet"] != nil:
		case allowed && err != nil:
			v.log.note("cut_off", map[string]any{"ms": time.Since(start).Milliseconds(), "why": err.Error()})
		case !allowed:
			entry["ms"] = time.Since(start).Milliseconds()
			if entry["answer"] == nil {
				entry["answer"] = "error"
				if entry["why"] == nil {
					entry["why"] = err.Error()
				}
			}
			v.log.note("request", entry)
		}
		if err != nil {
			// what went wrong is in the log here, not for the caller
			code := codes.Unavailable
			if entry["quiet"] != nil {
				code = codes.PermissionDenied
			}
			err = status.Error(code, "VAREK gave no permission")
		}
	}()

	done := make(chan struct{})
	defer close(done)
	in := receive(s, done)
	arrived := time.NewTimer(arrive)
	defer arrived.Stop()
	m, err := next(in, arrived.C)
	if err != nil {
		return err
	}
	r := &request{}
	var old, ok bool
	if r.gwName, old, ok = v.conf.Load().known(m); !ok {
		entry["quiet"] = true
		v.stranger()
		return errors.New("not the extension's secret")
	}
	if old {
		v.rotating()
	}
	if p := m.GetProtocolConfig(); m.GetObservabilityMode() || p == nil ||
		p.GetRequestBodyMode() != filterv3.ProcessingMode_FULL_DUPLEX_STREAMED ||
		(p.GetResponseBodyMode() != filterv3.ProcessingMode_FULL_DUPLEX_STREAMED && p.GetResponseBodyMode() != filterv3.ProcessingMode_NONE) {
		return errors.New("the gateway is not in FULL_DUPLEX_STREAMED mode, so it may not wait for a decision")
	}
	h := m.GetRequestHeaders()
	if h == nil {
		return errors.New("the request's headers didn't come first")
	}
	if err := readHeaders(h, r); err != nil {
		return err
	}
	select {
	case v.held <- struct{}{}:
	default:
		return errors.New("too many requests are held")
	}
	release := sync.OnceFunc(func() { <-v.held })
	defer release()

	bodied, trailers := false, false
	whole := h.GetEndOfStream()
	for !whole && r.flags&agwOver == 0 {
		if m, err = next(in, arrived.C); err != nil {
			return err
		}
		switch q := m.GetRequest().(type) {
		case *extproc.ProcessingRequest_RequestBody:
			bodied = true
			r.body = append(r.body, q.RequestBody.GetBody()...)
			whole = q.RequestBody.GetEndOfStream()
			if len(r.body) > bodyMax { // refused unread; under a dry run the rest is passed on as it comes
				r.flags |= agwOver
			}
		case *extproc.ProcessingRequest_RequestTrailers:
			trailers, whole = true, true
			r.flags |= agwTrail
		default:
			return fmt.Errorf("a message out of turn: %T", q)
		}
	}
	entry["bytes"] = len(r.body)
	asked := time.Now()
	a, err := ask(v.sock, r, v.deadline)
	entry["warden_ms"] = time.Since(asked).Milliseconds()
	if err != nil {
		return fmt.Errorf("the Warden gave no answer: %w", err)
	}
	if a.status != 0 {
		entry["answer"], entry["status"] = "refused", a.status
		if r.flags&agwPlain != 0 {
			entry["scheme"] = r.scheme
		}
		if err := s.Send(refusal(a)); err != nil {
			return err
		}
		// the gateway ends the stream once it has the refusal
		end := time.NewTimer(linger)
		defer end.Stop()
		for {
			if _, err := next(in, end.C); err != nil {
				return err
			}
		}
	}
	allowed = true
	release()
	entry["answer"], entry["ms"] = "allowed", time.Since(start).Milliseconds()
	v.log.note("request", entry)
	return v.pass(s, in, r, bodied, trailers, !whole)
}

// pass returns an allowed request to the gateway, then the response as it
// comes. more: a dry run let one over the limit go on before it was whole.
func (v *service) pass(s stream, in <-chan message, r *request, bodied, trailers, more bool) error {
	if err := s.Send(headersReply(true)); err != nil {
		return err
	}
	if bodied {
		if err := sendBody(s, true, r.body, !trailers && !more); err != nil {
			return err
		}
	}
	if trailers {
		if err := s.Send(trailersReply(true)); err != nil {
			return err
		}
	}
	r.body, r.head = nil, nil
	for {
		q := <-in
		if errors.Is(q.err, io.EOF) {
			return nil
		}
		if q.err != nil {
			if s.Context().Err() != nil {
				return nil // the agent or the server ended the exchange
			}
			return q.err
		}
		var err error
		switch m := q.m.GetRequest().(type) {
		case *extproc.ProcessingRequest_ResponseHeaders:
			err = s.Send(headersReply(false))
		case *extproc.ProcessingRequest_ResponseBody:
			err = sendBody(s, false, m.ResponseBody.GetBody(), m.ResponseBody.GetEndOfStream())
		case *extproc.ProcessingRequest_ResponseTrailers:
			err = s.Send(trailersReply(false))
		case *extproc.ProcessingRequest_RequestBody:
			if !more {
				return errors.New("more of a request that was whole")
			}
			more = !m.RequestBody.GetEndOfStream()
			err = sendBody(s, true, m.RequestBody.GetBody(), !more)
		case *extproc.ProcessingRequest_RequestTrailers:
			if !more {
				return errors.New("more of a request that was whole")
			}
			more = false
			err = s.Send(trailersReply(true))
		default:
			return fmt.Errorf("a message out of turn: %T", m)
		}
		if err != nil {
			return err
		}
	}
}

// rotating logs, at most once a minute, that the gateway still sends the old
// secret: until these lines stop, the old one can't be deleted.
func (v *service) rotating() {
	if now, last := time.Now().Unix(), v.old.Load(); now-last >= 60 && v.old.CompareAndSwap(last, now) {
		v.log.note("old_secret", map[string]any{"why": "the gateway still sends the previous secret"})
	}
}

// stranger logs callers without the secret, at most a line a second.
func (v *service) stranger() {
	n, now, last := v.callers.Add(1), time.Now().Unix(), v.quiet.Load()
	if now != last && v.quiet.CompareAndSwap(last, now) {
		v.callers.Add(-n)
		v.log.note("not_the_gateway", map[string]any{"calls": n, "why": "the call didn't hold the extension's secret"})
	}
}
