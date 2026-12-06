# laravel-go-auth-guard

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-auth-guard.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-auth-guard)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Auth security primitives for Laravel for Go: trusted-proxy RealClientIP, open-redirect-proof SafeRedirect, ResendCooldown, TrustedOrigins, and PII redaction.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-auth-guard
```

## Key Features

- Trusted-proxy-aware `RealClientIP` extraction supporting `X-Forwarded-For` and Cloudflare headers.
- Open-redirect-proof `SafeRedirect` validation blocking protocol-relative and off-origin redirects.
- 60-second / 5-per-hour `ResendCooldown` throttle preventing email/OTP resend abuse.
- Wildcard `TrustedOrigins` matching plus `RedactingSlogHandler`, `RedactingWriter`, and `RedactedError` for secret/PII scrubbing.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-auth-guard"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			authguard.New(),
		},
	}
}

// Retrieve inside any handler:
// guard := authguard.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
