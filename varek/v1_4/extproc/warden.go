// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// warden_hooks.h: struct wh_front_req, struct wh_agw_meta and their bounds
const (
	whMagic  = 0x314B4857
	whAGW    = 16
	agwOver  = 1 // the body is over bodyMax and was not sent
	agwPlain = 2 // the agent called without TLS, or the gateway doesn't say
	agwTrail = 4 // the request has trailers
	bodyMax  = 1 << 20
	tokenMax = 16384
	authMax  = 512
	pathMax  = 8192
	headMax  = 65536
	ansMax   = 64 << 10
)

// request is one tool call, as the Warden is asked about it.
type request struct {
	flags                                uint32
	method, authority, path, tok, gwName string
	head, body                           []byte
	scheme                               string // what the gateway wrote, when it isn't https; not sent to the Warden
}

func (r *request) message(until time.Time) []byte {
	var b bytes.Buffer
	put := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	field := func(s string, n int) { // a C string: its last byte is always 0
		f := make([]byte, n)
		copy(f[:n-1], s)
		b.Write(f)
	}
	body := r.body
	if r.flags&agwOver != 0 {
		body = nil
	}
	put([]uint32{whMagic, whAGW})
	put([]uint64{uint64(368 + len(r.tok) + len(r.authority) + len(r.path) + len(r.head) + len(body)), uint64(until.UnixMilli())})
	put([]uint32{r.flags, uint32(len(r.tok)), uint32(len(r.authority)), uint32(len(r.path)), uint32(len(r.head)), 0})
	field(r.method, 16)
	field(r.gwName, 328)
	b.WriteString(r.tok)
	b.WriteString(r.authority)
	b.WriteString(r.path)
	b.Write(r.head)
	b.Write(body)
	return b.Bytes()
}

// answer is the Warden's: status 0 lets the request go on, any other is what the agent gets.
type answer struct {
	status int32
	body   []byte
}

// ask has the Warden decide r. An error is no permission.
func ask(sock string, r *request, within time.Duration) (*answer, error) {
	until := time.Now().Add(within)
	c, err := net.DialTimeout("unix", sock, within)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := c.SetDeadline(until); err != nil {
		return nil, err
	}
	// the Warden is told a little less, so that it refuses, and records it, before this side gives up
	if _, err := c.Write(r.message(until.Add(-within / 10))); err != nil {
		return nil, err
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return nil, fmt.Errorf("no answer: %w", err)
	}
	n := binary.LittleEndian.Uint32(h[:])
	if n > ansMax {
		return nil, fmt.Errorf("an answer of %d bytes", n)
	}
	d := make([]byte, n)
	if _, err := io.ReadFull(c, d); err != nil {
		return nil, fmt.Errorf("an answer cut short: %w", err)
	}
	return parseAnswer(d)
}

func parseAnswer(d []byte) (*answer, error) {
	st, js, ok := bytes.Cut(d, []byte(" "))
	v, err := strconv.ParseInt(string(st), 10, 32)
	n := int32(v)
	if !ok || err != nil || strconv.FormatInt(v, 10) != string(st) || !json.Valid(js) {
		return nil, fmt.Errorf("an answer that isn't one")
	}
	switch n {
	case 0:
		if string(js) != "{}" {
			return nil, fmt.Errorf("an answer that isn't one")
		}
	case 200, 403, 404, 405, 413, 503:
		if len(js) == 0 || js[0] != '{' {
			return nil, fmt.Errorf("an answer that isn't one")
		}
	default:
		return nil, fmt.Errorf("status %d", n)
	}
	return &answer{status: n, body: js}, nil
}
