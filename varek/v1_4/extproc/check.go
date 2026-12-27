// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/structpb"
)

// checkHost is a server no policy names, so what is asked about it is never a
// decision on a tool.
const checkHost = "varek-hooks-check.invalid"

// question is a first message as Agent Gateway sends one, for a whole request.
func question(secret, gateway, host string) (*extproc.ProcessingRequest, error) {
	md, err := structpb.NewStruct(map[string]any{"varek_secret": secret, "varek_gateway": gateway})
	if err != nil {
		return nil, err
	}
	var hs []*corev3.HeaderValue
	for _, h := range [][2]string{{":method", "POST"}, {":authority", host}, {":path", "/mcp"}, {":scheme", "https"},
		{"x-forwarded-proto", "https"}, {"content-type", "application/json"}} {
		hs = append(hs, &corev3.HeaderValue{Key: h[0], RawValue: []byte(h[1])})
	}
	return &extproc.ProcessingRequest{
		Request: &extproc.ProcessingRequest_RequestHeaders{RequestHeaders: &extproc.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: hs}, EndOfStream: true}},
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{namespace + "varek-hooks-check": md}},
		ProtocolConfig: &extproc.ProtocolConfiguration{RequestBodyMode: filterv3.ProcessingMode_FULL_DUPLEX_STREAMED,
			ResponseBodyMode: filterv3.ProcessingMode_FULL_DUPLEX_STREAMED},
	}, nil
}

// serviceCert is the TLS configuration that takes one certificate, the first
// in the file: the service's own. Google's gateway takes any, but a check
// that did would hand the secret to whatever answers at the address.
func serviceCert(path string) (*tls.Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(b)
	if p == nil || p.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no certificate in it", path)
	}
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(c.DNSNames) == 0 {
		return nil, fmt.Errorf("%s: a certificate with no DNS name", path)
	}
	only := x509.NewCertPool()
	only.AddCert(c)
	return &tls.Config{RootCAs: only, ServerName: strings.Replace(c.DNSNames[0], "*", "varek", 1), MinVersion: tls.VersionTLS12,
		// a certificate it signed, were it a CA's, is not the service's
		VerifyConnection: func(s tls.ConnectionState) error {
			if !s.PeerCertificates[0].Equal(c) {
				return errors.New("another certificate than the service's")
			}
			return nil
		}}, nil
}

// checkService asks a running service three questions, prints what is right
// and what is wrong, and returns the exit status.
func checkService(addr, secret, gateway string, known *tls.Config) int {
	failed := 0
	say := func(ok bool, what, detail string) {
		w := "PASS"
		if !ok {
			w, failed = "FAIL", failed+1
		}
		if detail != "" {
			detail = ": " + detail
		}
		fmt.Printf("  %s  %s%s\n", w, what, detail)
	}
	conn, err := grpc.NewClient("passthrough:///"+addr, grpc.WithNoProxy(),
		grpc.WithTransportCredentials(credentials.NewTLS(known)))
	if err != nil {
		say(false, "the service answers at "+addr, err.Error())
		return 1
	}
	defer conn.Close()
	put := func(secret, gateway string) (*extproc.ProcessingResponse, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		q, err := question(secret, gateway, checkHost)
		if err != nil {
			return nil, err
		}
		s, err := extproc.NewExternalProcessorClient(conn).Process(ctx)
		if err != nil {
			return nil, err
		}
		if err := s.Send(q); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		return s.Recv()
	}
	refused := func(a *extproc.ProcessingResponse, status int, words string) (bool, string) {
		i := a.GetImmediateResponse()
		if i == nil {
			return false, "it let the request go on: the Warden is in a dry run"
		}
		got := fmt.Sprintf("%d %.300s", i.GetStatus().GetCode(), i.GetBody())
		return int(i.GetStatus().GetCode()) == status && strings.Contains(string(i.GetBody()), words), got
	}

	const wrong = "a call without the extension's secret ends in an error, never a clean close (D6, D7)"
	switch _, err = put("not-the-secret-"+strings.Repeat("0", 32), gateway); {
	case err == nil:
		say(false, wrong, "it was answered")
	case errors.Is(err, io.EOF):
		say(false, wrong, "a clean close, which the gateway takes as a permission")
	case strings.Contains(err.Error(), "VAREK gave no permission"):
		say(true, wrong, "")
	default:
		why := err.Error()
		if strings.Contains(why, "x509: ") || strings.Contains(why, "another certificate") {
			why = "what answers there shows another certificate than the service's, so it wasn't sent the secret: " + why
		}
		say(false, "the service answers at "+addr, why)
		return 1
	}
	a, err := put(secret, gateway+"-other")
	const other = "a request from another gateway than the policy's is refused"
	if err != nil {
		say(false, "with the secret, the Warden is asked", err.Error()+
			" (another secret than the service's, or the Warden isn't running: see the service's log)")
		return 1
	}
	ok, got := refused(a, 403, "another gateway")
	say(ok, other, map[bool]string{false: got}[ok])
	start := time.Now()
	a, err = put(secret, gateway)
	if err != nil {
		say(false, "with the secret, the Warden is asked", err.Error())
		return 1
	}
	ms := time.Since(start).Milliseconds()
	if a.GetImmediateResponse() == nil {
		say(true, "the policy's gateway, asking about a server the policy doesn't name, is let go on: the Warden is in a dry run", "")
	} else {
		ok, got = refused(a, 404, "names no MCP server")
		say(ok, "the policy's gateway, asking about a server the policy doesn't name, is refused by the Warden", map[bool]string{false: got}[ok])
	}
	say(ms < 1000, "answered in under 1,000 ms", fmt.Sprintf("%d ms", ms))
	if failed > 0 {
		return 1
	}
	return 0
}
