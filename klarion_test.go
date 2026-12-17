package klarion

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestJA4HParityWithJSAndPython(t *testing.T) {
	fp := ComputeJA4H("GET", [][2]string{
		{"host", "api.example.com"},
		{"user-agent", "Mozilla/5.0 Safari/605.1.15"},
		{"accept-language", "en-US,en;q=0.9"},
		{"cookie", "session=1"},
	})
	if !regexp.MustCompile(`^ge11cn03enus_[0-9a-f]{12}$`).MatchString(fp) {
		t.Fatalf("unexpected JA4H fingerprint: %s", fp)
	}
}

func TestUTF8TruncationAndIPAndMethodHardening(t *testing.T) {
	emoji := strings.Repeat("🔥", 20) // 80 bytes
	cut := TruncateUTF8Bytes(emoji, 10)
	if len(cut) > 10 || len(cut)%4 != 0 {
		t.Fatalf("corrupted UTF-8 truncation: len=%d", len(cut))
	}

	h := http.Header{}
	h.Set("X-Forwarded-For", "1.1.1.1, 198.51.100.55")
	if got := ExtractClientIP(h, "203.0.113.9:4321", false); got != "203.0.113.9" {
		t.Fatalf("expected peer IP when untrusted, got %s", got)
	}
	if got := ExtractClientIP(h, "203.0.113.9:4321", true); got != "198.51.100.55" {
		t.Fatalf("expected rightmost XFF IP when trusted, got %s", got)
	}

	ov := http.Header{}
	ov.Set("X-Http-Method-Override", "GET")
	if got := ResolveEffectiveMethod("POST", ov); got != "POST" {
		t.Fatalf("must not downgrade POST to GET, got %s", got)
	}
	ov.Set("X-Http-Method-Override", "DELETE")
	if got := ResolveEffectiveMethod("GET", ov); got != "DELETE" {
		t.Fatalf("expected GET + DELETE override -> DELETE, got %s", got)
	}

	ch := http.Header{}
	ch.Set("Authorization", "Bearer kg_canary_abcdef12345678")
	if tok := ExtractCanaryToken(ch); tok != "kg_canary_abcdef12345678" {
		t.Fatalf("expected canary token, got %q", tok)
	}

	padded := strings.Repeat("a", 2048) + `{"url":"http://100.100.100.200/latest/"}`
	sample := ExtractProbeSample("", http.Header{}, padded)
	if !strings.Contains(sample, "100.100.100.200") {
		t.Fatalf("expected Alibaba IMDS marker in probe sample, got %q", sample)
	}
}

func TestEvaluateWithSignedResponseMACAndMiddleware(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-Guard-Time")
		nonce := r.Header.Get("X-Guard-Nonce")
		sig := r.Header.Get("X-Guard-Signature")
		expectedReqSig := signHMAC(secret, []byte(ts+"\n"+nonce+"\n"+string(body)))
		if sig != expectedReqSig {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var in map[string]any
		_ = json.Unmarshal(body, &in)
		var respBytes []byte
		if in["path"] == "/openapi.json" {
			respBytes = []byte(`{"action":"decoy","reason":"honeypot-openapi","route":"honeypot","payload":{"openapi":"3.1.0"}}`)
		} else {
			respBytes = []byte(`{"action":"allow","reason":"ok","route":"/api/data"}`)
		}
		respMAC := "v1=" + signHMAC(secret, []byte("klarion.guard/decision-response/v1\n200\n"+ts+"\n"+nonce+"\n"+sig+"\n"+string(respBytes)))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Guard-Response-Mac", respMAC)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBytes)
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		Site:               "https://app.example",
		Secret:             secret,
		Endpoint:           srv.URL,
		Timeout:            500 * time.Millisecond,
		RequireResponseMAC: true,
		FailClosed:         false,
	})
	if err != nil {
		t.Fatal(err)
	}

	dec, err := client.Evaluate(context.Background(), EvaluateInput{
		IP:     "198.51.100.10",
		Path:   "/api/data",
		Method: "GET",
	})
	if err != nil || dec.Action != "allow" {
		t.Fatalf("expected allow, got %+v err=%v", dec, err)
	}

	// Middleware decoy response
	originHits := 0
	mw := client.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/openapi.json", nil)
	req.RemoteAddr = "198.51.100.20:54321"
	mw.ServeHTTP(rec, req)
	if rec.Code != 200 || originHits != 0 || !strings.Contains(rec.Body.String(), "3.1.0") {
		t.Fatalf("expected decoy without hitting origin: code=%d hits=%d body=%s", rec.Code, originHits, rec.Body.String())
	}
}
