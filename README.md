# klarion-guard-go

Go client and `net/http` middleware for [Klarion Guard](https://klarion.sh). Built on the Go standard library with no external dependencies.

Works with `net/http`, Chi, Gin and Echo.

## Install

```bash
go get github.com/klarionsh/klarion-guard-go@v1.0.1
```

## Usage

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
		Site:               os.Getenv("KLARION_SITE"),
		Secret:             os.Getenv("KLARION_SECRET"),
		Endpoint:           "https://klarion.sh",
		Timeout:            150 * time.Millisecond,
		RequireResponseMAC: true,
		FailClosed:         false,
		TrustProxyHeaders:  true,
		ExcludePaths:       []string{"/healthz"},
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	log.Fatal(http.ListenAndServe(":3000", client.Middleware(mux)))
}
```

## Defaults

Requests are signed with HMAC-SHA256 and gateway responses are verified in constant time via `X-Guard-Response-Mac` (`v1`). The middleware fails open after 150 ms unless `FailClosed` is set to `true`.

## License

MIT
