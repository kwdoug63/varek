package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func token(t *testing.T, k *ecdsa.PrivateKey, kid string) string {
	t.Helper()
	e := base64.RawURLEncoding.EncodeToString
	s := e([]byte(`{"alg":"ES256","typ":"JWT","kid":"`+kid+`"}`)) + "." +
		e([]byte(`{"iam_principal":"principal://org-123456789012/agents/7","azp":"a","additional_claims":{"x":"private"},"exp":700,"iat":100}`))
	h := sha256.Sum256([]byte(s))
	r, v, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return s + "." + e(append(r.FillBytes(make([]byte, 32)), v.FillBytes(make([]byte, 32))...))
}

func TestTokenShape(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e := base64.RawURLEncoding.EncodeToString
	if err := loadKeys([]byte(fmt.Sprintf(`{"keys":[{"kid":"one","kty":"EC","crv":"P-256","x":%q,"y":%q}]}`,
		e(k.X.FillBytes(make([]byte, 32))), e(k.Y.FillBytes(make([]byte, 32)))))); err != nil || len(keys) != 1 {
		t.Fatal(err, len(keys))
	}
	agentID = "org-123456789012/agents/7"
	for _, c := range []struct {
		token, want string
	}{{token(t, k, "one"), "right"}, {token(t, other, "one"), "wrong"}, {token(t, k, "two"), "its key isn't in the published file"}} {
		d := tokenShape(c.token).(map[string]any)
		if d["jwt_signature"] != c.want || d["jwt_names_the_agent"] != true {
			t.Errorf("got %v, want %s", d, c.want)
		}
		b, _ := json.Marshal(d)
		for _, no := range []string{"private", "123456789012", c.token[:30]} {
			if strings.Contains(string(b), no) {
				t.Errorf("%q is in %s", no, b)
			}
		}
	}
	agentID = "agents/8"
	if d := tokenShape(token(t, k, "one")).(map[string]any); d["jwt_names_the_agent"] != false {
		t.Error("another agent's token passes for this one's")
	}
}
