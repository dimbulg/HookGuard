# HookGuard Go SDK

Zero-dependency Go 1.24+ SDK for the HookGuard control plane and Standard Webhooks v1.0 receiver verification.

## Install

```bash
go get github.com/dimbulg/HookGuard/sdk/go
```

## Verify Outbound Webhooks in 3 Lines (`net/http` Middleware)

```go
package main

import (
	"net/http"
	"os"
	"time"

	hookguard "github.com/dimbulg/HookGuard/sdk/go"
)

func main() {
	verify := hookguard.VerifyMiddleware([]string{os.Getenv("HOOKGUARD_OUTBOUND_SECRET")}, 5*time.Minute, 2<<20)
	http.Handle("/webhooks", verify(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// r.Body is intact and cryptographically verified!
		w.WriteHeader(http.StatusOK)
	})))
	http.ListenAndServe(":4000", nil)
}
```

## Control Plane Client

```go
client := hookguard.NewClient("http://localhost:3000", os.Getenv("HOOKGUARD_API_KEY"))
ep, err := client.CreateEndpoint(ctx, hookguard.CreateEndpointRequest{
	TargetURL:             "https://api.yourapp.com/webhooks/stripe",
	IngressProvider:       "stripe",
	IngressHMACSecret:     os.Getenv("STRIPE_WEBHOOK_SECRET"),
	OutboundSigningSecret: os.Getenv("HOOKGUARD_OUTBOUND_SECRET"),
})
```
