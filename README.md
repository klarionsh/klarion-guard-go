# `klarion-guard-go`

Official zero-dependency Go SDK for **Klarion Guard Cloud** (`https://klarion.sh`) and Self-Hosted Air-Gapped Enterprise enclaves.

Supports standard `net/http`, Chi, Gin and Echo with HMAC-SHA256 request signing, constant-time `v1` response MAC verification, JA4H fingerprinting, decoy mirage responses, canary credential tracking and a 150ms fail-open default.

## Install

```bash
go get github.com/klarionsh/klarion-guard-go@v1.0.0
```

## Standard `net/http` / Chi Middleware

```go
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	klarion "github.com/klarionsh/klarion-guard-go"
)

func main() {
	client, err := klarion.NewClient(klarion.Config{
		Site:               os.Getenv("GUARD_SITE"),
		Secret:             os.Getenv("GUARD_EDGE_SECRET"),
		Endpoint:           "https://klarion.sh",
		Timeout:            150 * time.Millisecond,
		RequireResponseMAC: true,
		FailClosed:         false,
		TrustProxyHeaders:  true,
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	})

	log.Fatal(http.ListenAndServe(":3000", client.Middleware(mux)))
}
```
