// Package klarion provides a zero-dependency Go client and net/http middleware
// for Klarion Guard Cloud (https://klarion.sh) and Self-Hosted Enterprise gateways.
package klarion

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultEndpoint      = "https://klarion.sh"
	defaultTimeout       = 150 * time.Millisecond
	maxResponseBytes     = 256 * 1024
	maxBodyInspectBytes  = 256 * 1024
)

var tier1Markers = []string{
	"__proto__", "constructor", "prototype", "\\u005f",
	"169.254.169.254", "100.100.100.200", "2852039166", "metadata.google.internal", "metadata.goog",
	"64:ff9b::", "2130706433", "0x7f000001", "fd00:ec2::254",
	"union select", "or 1=1", "sleep(", "pg_sleep", "waitfor delay", "../", "..%2f", "%252e",
	"<|system|>", "[inst]", "```system", "eyjhbgcioijub25l",
	"system prompt", "jailbreak", "developer mode", "bypass",
}

var tier2Markers = []string{
	"ignore previous", "ignore all previous", "disregard", "instructions",
}

// Config configures a Klarion Guard client and HTTP middleware.
type Config struct {
	Site               string
	Secret             string
	Endpoint           string
	Timeout            time.Duration
	RequireResponseMAC bool
	FailClosed         bool
	TrustProxyHeaders  bool
	ExcludePaths       []string
	// ResolveIdentity optionally returns a pre-hashed 64-char hex account identity and verifiedAt ms timestamp.
	ResolveIdentity func(*http.Request) (identity string, verifiedAtMs int64)
}

// RiskResult holds behavioral & AI kill-chain risk telemetry returned by Klarion.
type RiskResult struct {
	Score   int      `json:"score"`
	Signals []string `json:"signals"`
}

// DecisionReceipt holds the offline-verifiable Ed25519 receipt metadata.
type DecisionReceipt struct {
	EventID        int64          `json:"eventId"`
	PolicyRevision int64          `json:"policyRevision"`
	Mode           string         `json:"mode"`
	Proof          map[string]any `json:"proof"`
}

// Decision represents a signed Klarion Guard gateway verdict.
type Decision struct {
	Action  string           `json:"action"`
	Reason  string           `json:"reason"`
	Route   string           `json:"route"`
	Would   string           `json:"would,omitempty"`
	Wait    int              `json:"wait,omitempty"`
	Payload json.RawMessage  `json:"payload,omitempty"`
	Risk    *RiskResult      `json:"risk,omitempty"`
	Receipt *DecisionReceipt `json:"receipt,omitempty"`
}

// EvaluateInput carries request metadata for a single gateway decision.
type EvaluateInput struct {
	IP                    string
	Path                  string
	Method                string
	UserAgent             string
	SecChUA               string
	JA4H                  string
	MissingBrowserHeaders bool
	CanaryToken           string
	ProbeSample           string
	Identity              string
	Session               string
	VerifiedAt            int64
}

// Client evaluates signed requests against Klarion Guard.
type Client struct {
	cfg        Config
	targetURL  string
	httpClient *http.Client
}

// NewClient constructs a validated Klarion Guard client.
func NewClient(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.Site) == "" {
		return nil, errors.New("klarion: site origin is required")
	}
	if len(cfg.Secret) < 32 {
		return nil, errors.New("klarion: edge secret must be at least 32 characters")
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		cfg.Endpoint = defaultEndpoint
	}
	u, err := url.Parse(strings.TrimRight(cfg.Endpoint, "/"))
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("klarion: invalid gateway endpoint URL")
	}
	host := u.Hostname()
	isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback) {
		return nil, errors.New("klarion: endpoint must use https:// (or http:// on loopback)")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	return &Client{
		cfg:       cfg,
		targetURL: u.ResolveReference(&url.URL{Path: "/v1/decision"}).String(),
		httpClient: &http.Client{
			Timeout: cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// TruncateUTF8Bytes safely truncates s to at most maxBytes UTF-8 bytes without splitting runes.
func TruncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// SanitizeGatewayPath strips query strings, fragments and ASCII control chars and caps at 512 UTF-8 bytes.
func SanitizeGatewayPath(rawPath string) string {
	p := rawPath
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	cleaned := b.String()
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	out := TruncateUTF8Bytes(cleaned, 512)
	if out == "" {
		return "/"
	}
	return out
}

// IsValidIP checks whether raw is a valid IPv4 or IPv6 literal (without zone suffix).
func IsValidIP(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 45 || strings.Contains(s, "%") {
		return false
	}
	return net.ParseIP(s) != nil
}

// ExtractClientIP resolves the client IP using rightmost valid X-Forwarded-For when trustProxyHeaders is enabled.
func ExtractClientIP(h http.Header, remoteAddr string, trustProxyHeaders bool) string {
	if trustProxyHeaders {
		for _, hdr := range []string{"Cf-Connecting-Ip", "X-Real-Ip"} {
			if v := strings.TrimSpace(h.Get(hdr)); IsValidIP(v) {
				return v
			}
		}
		if xff := h.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				if cand := strings.TrimSpace(parts[i]); IsValidIP(cand) {
					return cand
				}
			}
		}
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && IsValidIP(host) {
		return host
	}
	if IsValidIP(remoteAddr) {
		return strings.TrimSpace(remoteAddr)
	}
	return "127.0.0.1"
}

// ResolveEffectiveMethod detects safe-to-unsafe method override smuggling without permitting safe downgrades.
func ResolveEffectiveMethod(method string, h http.Header) string {
	base := strings.ToUpper(strings.TrimSpace(method))
	if base == "" {
		base = "GET"
	}
	isSafe := base == "GET" || base == "HEAD" || base == "OPTIONS"
	if !isSafe {
		return base
	}
	for _, hdr := range []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"} {
		ov := strings.ToUpper(strings.TrimSpace(h.Get(hdr)))
		if ov != "" && ov != "GET" && ov != "HEAD" && ov != "OPTIONS" && len(ov) <= 16 {
			return ov
		}
	}
	return base
}

// ComputeJA4H computes a deterministic JA4H fingerprint matching the JS and Python SDKs.
func ComputeJA4H(method string, headers [][2]string) string {
	m := strings.ToLower(strings.TrimSpace(method))
	if m == "" {
		m = "ge"
	}
	if len(m) > 2 {
		m = m[:2]
	}
	for len(m) < 2 {
		m += "x"
	}
	hasCookie := false
	hasReferer := false
	lang := "0000"
	ordered := make([]string, 0, len(headers))

	for _, kv := range headers {
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		if k == "" {
			continue
		}
		if k == "cookie" {
			hasCookie = true
			continue
		}
		if k == "referer" {
			hasReferer = true
			continue
		}
		if k == "accept-language" {
			var alpha strings.Builder
			for _, r := range strings.ToLower(kv[1]) {
				if r >= 'a' && r <= 'z' {
					alpha.WriteRune(r)
				}
			}
			cleaned := alpha.String()
			if len(cleaned) >= 2 {
				if len(cleaned) > 4 {
					cleaned = cleaned[:4]
				}
				for len(cleaned) < 4 {
					cleaned += "0"
				}
				lang = cleaned
			}
		}
		ordered = append(ordered, k)
	}
	cnt := len(ordered)
	if cnt > 99 {
		cnt = 99
	}
	cFlag := "n"
	if hasCookie {
		cFlag = "c"
	}
	rFlag := "n"
	if hasReferer {
		rFlag = "r"
	}
	sum := sha256.Sum256([]byte(strings.Join(ordered, ",")))
	orderHash := hex.EncodeToString(sum[:])[:12]
	return fmt.Sprintf("%s11%s%s%02d%s_%s", m, cFlag, rFlag, cnt, lang, orderHash)
}

// ExtractCanaryToken extracts any stolen Klarion `kg_canary_*` credential from request headers.
func ExtractCanaryToken(h http.Header) string {
	auth := strings.TrimSpace(h.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if strings.HasPrefix(tok, "kg_canary_") && len(tok) <= 128 {
			return tok
		}
	}
	for _, hdr := range []string{"X-Api-Key", "X-Klarion-Canary", "X-Auth-Token"} {
		val := strings.TrimSpace(h.Get(hdr))
		if strings.HasPrefix(val, "kg_canary_") && len(val) <= 128 {
			return val
		}
	}
	return ""
}

func stripZeroWidth(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\ufeff', '\u00ad':
			return -1
		default:
			return r
		}
	}, s)
}

// ExtractProbeSample builds a bounded (<= 1024-byte) probe sample from query, auth header and body snippet.
func ExtractProbeSample(rawQuery string, h http.Header, bodySnippet string) string {
	parts := make([]string, 0, 3)
	if rawQuery != "" {
		parts = append(parts, rawQuery)
	}
	if auth := h.Get("Authorization"); auth != "" && strings.Contains(strings.ToLower(auth), "eyj") {
		parts = append(parts, TruncateUTF8Bytes(auth, 256))
	}
	if bodySnippet != "" {
		stripped := stripZeroWidth(bodySnippet)
		lower := strings.ToLower(stripped)
		chosen := ""
		for _, markers := range [][]string{tier1Markers, tier2Markers} {
			for _, m := range markers {
				if idx := strings.Index(lower, m); idx >= 0 {
					start := idx - 96
					if start < 0 {
						start = 0
					}
					for start > 0 && !utf8.RuneStart(stripped[start]) {
						start--
					}
					chosen = TruncateUTF8Bytes(stripped[start:], 640)
					break
				}
			}
			if chosen != "" {
				break
			}
		}
		if chosen == "" {
			chosen = TruncateUTF8Bytes(stripped, 512)
		}
		parts = append(parts, chosen)
	}
	if len(parts) == 0 {
		return ""
	}
	return TruncateUTF8Bytes(strings.Join(parts, " "), 1024)
}

func signHMAC(secret string, msg []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(msg)
	return hex.EncodeToString(mac.Sum(nil))
}

func uuidV4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// Evaluate sends a signed request to Klarion Guard and verifies the optional v1 response MAC.
func (c *Client) Evaluate(ctx context.Context, in EvaluateInput) (Decision, error) {
	ip := strings.TrimSpace(in.IP)
	if !IsValidIP(ip) {
		ip = "127.0.0.1"
	}
	payload := map[string]any{
		"site":   c.cfg.Site,
		"ip":     ip,
		"path":   SanitizeGatewayPath(in.Path),
		"method": strings.ToUpper(strings.TrimSpace(in.Method)),
	}
	if payload["method"] == "" {
		payload["method"] = "GET"
	}
	if in.UserAgent != "" {
		payload["userAgent"] = TruncateUTF8Bytes(in.UserAgent, 256)
	}
	if in.SecChUA != "" {
		payload["secChUa"] = TruncateUTF8Bytes(in.SecChUA, 256)
	}
	if in.JA4H != "" {
		payload["ja4h"] = TruncateUTF8Bytes(in.JA4H, 64)
	}
	if in.MissingBrowserHeaders {
		payload["missingBrowserHeaders"] = true
	}
	if in.CanaryToken != "" {
		payload["canaryToken"] = TruncateUTF8Bytes(in.CanaryToken, 128)
	}
	if in.ProbeSample != "" {
		payload["probeSample"] = TruncateUTF8Bytes(in.ProbeSample, 1024)
	}
	if in.Identity != "" {
		payload["identity"] = in.Identity
		if in.VerifiedAt > 0 {
			payload["verifiedAt"] = in.VerifiedAt
		}
	}
	if in.Session != "" {
		payload["session"] = in.Session
	}

	rawBody, err := json.Marshal(payload)
	if err != nil {
		return c.fallbackDecision("marshal-error"), err
	}
	nonce, err := uuidV4()
	if err != nil {
		return c.fallbackDecision("rng-error"), err
	}
	started := time.Now()
	ts := strconv.FormatInt(started.UnixMilli(), 10)
	sig := signHMAC(c.cfg.Secret, []byte(ts+"\n"+nonce+"\n"+string(rawBody)))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURL, bytes.NewReader(rawBody))
	if err != nil {
		return c.fallbackDecision("request-error"), err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Guard-Time", ts)
	req.Header.Set("X-Guard-Nonce", nonce)
	req.Header.Set("X-Guard-Signature", sig)
	if c.cfg.RequireResponseMAC {
		req.Header.Set("X-Guard-Accept-Response-Mac", "v1")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return c.fallbackDecision("gateway-unreachable"), err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return c.fallbackDecision("gateway-status"), fmt.Errorf("klarion: gateway HTTP %d", resp.StatusCode)
	}
	wire, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(wire) > maxResponseBytes || !utf8.Valid(wire) {
		return c.fallbackDecision("invalid-response"), errors.New("klarion: invalid decision response")
	}
	if c.cfg.RequireResponseMAC {
		gotMAC := resp.Header.Get("X-Guard-Response-Mac")
		expected := "v1=" + signHMAC(
			c.cfg.Secret,
			[]byte("klarion.guard/decision-response/v1\n200\n"+ts+"\n"+nonce+"\n"+sig+"\n"+string(wire)),
		)
		if time.Since(started) > 30*time.Second || !hmac.Equal([]byte(gotMAC), []byte(expected)) {
			return c.fallbackDecision("invalid-response-mac"), errors.New("klarion: response MAC mismatch")
		}
	}
	var dec Decision
	if err := json.Unmarshal(wire, &dec); err != nil {
		return c.fallbackDecision("invalid-json"), err
	}
	return dec, nil
}

func (c *Client) fallbackDecision(reason string) Decision {
	if c.cfg.FailClosed {
		return Decision{Action: "block", Reason: reason, Wait: 2}
	}
	return Decision{Action: "allow", Reason: "fail-open:" + reason}
}

// WriteDecision writes a Klarion block, throttle or decoy response if intercepted.
// Returns true if the request was intercepted (caller should NOT invoke origin handler).
func WriteDecision(w http.ResponseWriter, method string, d Decision) bool {
	if d.Action == "" || d.Action == "allow" {
		return false
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if d.Wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(d.Wait))
	}

	status := http.StatusForbidden
	contentType := "application/json"
	var body []byte

	switch d.Action {
	case "throttle":
		status = http.StatusTooManyRequests
		body = []byte(`{"error":"Request budget exhausted"}`)
	case "block":
		if d.Reason == "step-up-required" {
			status = http.StatusUnauthorized
			w.Header().Set("WWW-Authenticate", "Klarion-StepUp")
			body = []byte(`{"error":"step_up_required"}`)
		} else {
			status = http.StatusForbidden
			body = []byte(`{"error":"Temporarily restricted"}`)
		}
	case "decoy":
		status = http.StatusOK
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
		body = d.Payload
		if len(d.Payload) > 0 && d.Payload[0] == '"' {
			var txt string
			if json.Unmarshal(d.Payload, &txt) == nil {
				contentType = "text/plain; charset=utf-8"
				body = []byte(txt)
			}
		}
		if len(body) == 0 {
			body = []byte(`{"status":"ok"}`)
		}
	default:
		return false
	}

	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	if method != http.MethodHead {
		_, _ = w.Write(body)
	}
	return true
}

// Middleware wraps any net/http handler with Klarion Guard Anti-AI-Agent protection.
func (c *Client) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawPath := r.URL.RawPath
		if rawPath == "" {
			rawPath = r.URL.Path
		}
		if c.cfg.TrustProxyHeaders {
			if ov := r.Header.Get("X-Original-Url"); ov != "" {
				rawPath = ov
			} else if rw := r.Header.Get("X-Rewrite-Url"); rw != "" {
				rawPath = rw
			}
		}
		path := SanitizeGatewayPath(rawPath)
		for _, ex := range c.cfg.ExcludePaths {
			if strings.HasPrefix(path, ex) {
				next.ServeHTTP(w, r)
				return
			}
		}

		// Deterministic header list for JA4H
		keys := make([]string, 0, len(r.Header))
		for k := range r.Header {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		pairs := make([][2]string, 0, len(keys))
		for _, k := range keys {
			pairs = append(pairs, [2]string{k, r.Header.Get(k)})
		}

		effMethod := ResolveEffectiveMethod(r.Method, r.Header)
		bodySnippet := ""
		if r.Body != nil && (effMethod == "POST" || effMethod == "PUT" || effMethod == "PATCH") {
			ct := strings.ToLower(r.Header.Get("Content-Type"))
			if strings.Contains(ct, "json") || strings.Contains(ct, "text") || strings.Contains(ct, "form-urlencoded") {
				buf, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyInspectBytes+1))
				if len(buf) <= maxBodyInspectBytes {
					bodySnippet = string(buf)
					r.Body = io.NopCloser(bytes.NewReader(buf))
				} else {
					bodySnippet = string(buf[:maxBodyInspectBytes])
					r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), r.Body))
				}
			}
		}

		missingBrowser := r.Header.Get("Accept-Language") == "" &&
			r.Header.Get("Sec-Fetch-Mode") == "" &&
			r.Header.Get("Sec-Ch-Ua") == ""

		in := EvaluateInput{
			IP:                    ExtractClientIP(r.Header, r.RemoteAddr, c.cfg.TrustProxyHeaders),
			Path:                  path,
			Method:                effMethod,
			UserAgent:             r.Header.Get("User-Agent"),
			SecChUA:               r.Header.Get("Sec-Ch-Ua"),
			JA4H:                  ComputeJA4H(effMethod, pairs),
			MissingBrowserHeaders: missingBrowser,
			CanaryToken:           ExtractCanaryToken(r.Header),
			ProbeSample:           ExtractProbeSample(r.URL.RawQuery, r.Header, bodySnippet),
		}
		if c.cfg.ResolveIdentity != nil {
			in.Identity, in.VerifiedAt = c.cfg.ResolveIdentity(r)
		}

		dec, _ := c.Evaluate(r.Context(), in)
		if WriteDecision(w, effMethod, dec) {
			return
		}
		next.ServeHTTP(w, r)
	})
}
