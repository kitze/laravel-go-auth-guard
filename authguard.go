// Package authguard provides authentication security primitives and a Laravel
// package for trusted-proxy-aware client IP extraction, open-redirect-proof
// redirects, sliding-window email resend cooldowns, wildcard trusted origin
// validation, and secret/PII redaction.
package authguard

import (
	"context"
	"net/netip"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/web"
)

// Config holds settings for the authguard Laravel package.
type Config struct {
	// TrustedProxiesRaw is a comma-separated proxy specification supporting
	// "none" (default, fail-closed), "loopback", "private", "*", or explicit
	// IPs/CIDRs. Set via AUTH_GUARD_TRUSTED_PROXIES.
	TrustedProxiesRaw string

	// TrustCFConnectingIP enables reading CF-Connecting-IP from trusted proxies.
	// Set via AUTH_GUARD_TRUST_CF_CONNECTING_IP (default true).
	TrustCFConnectingIP bool

	// TrustXRealIP enables reading X-Real-IP from trusted proxies.
	// Set via AUTH_GUARD_TRUST_X_REAL_IP (default true).
	TrustXRealIP bool

	// TrustXForwardedFor enables right-to-left X-Forwarded-For resolution from
	// trusted proxies. Set via AUTH_GUARD_TRUST_X_FORWARDED_FOR (default true).
	TrustXForwardedFor bool

	// DefaultRedirect is the fallback redirect path when ?next= is absent or
	// rejected. Set via AUTH_GUARD_DEFAULT_REDIRECT (default "/app").
	DefaultRedirect string

	// TrustedOriginsRaw is a comma-separated list of trusted origins (supporting
	// wildcards). Combined with BETTER_AUTH_TRUSTED_ORIGINS.
	TrustedOriginsRaw string

	// ResendCooldownSeconds is the minimum wait between email resends (default 60).
	ResendCooldownSeconds int

	// ResendMaxPerHour is the maximum sends within the rolling window (default 5).
	ResendMaxPerHour int

	// ResendWindowSeconds is the rolling window length in seconds (default 3600).
	ResendWindowSeconds int

	// AttachMiddleware attaches RealIPMiddleware to global middleware when true.
	AttachMiddleware bool
}

// Guard is the authguard Laravel package and service container.
type Guard struct {
	configure      []func(*Config)
	cfg            Config
	trustedProxies TrustedProxyConfig
	trustedOrigins *TrustedOrigins
	resendCooldown *ResendCooldown
}

// New creates a new authguard Laravel package. Optional configure callbacks run
// after environment settings are loaded in Register.
func New(configure ...func(*Config)) *Guard {
	return &Guard{configure: configure}
}

// Register installs authguard into a Laravel application.
func (g *Guard) Register(app *laravel.Registrar) error {
	env := app.Env()
	originsRaw := joinNonEmpty(",",
		env.String("AUTH_GUARD_TRUSTED_ORIGINS", ""),
		env.String("BETTER_AUTH_TRUSTED_ORIGINS", ""),
	)
	cfg := Config{
		TrustedProxiesRaw:     env.String("AUTH_GUARD_TRUSTED_PROXIES", "none"),
		TrustCFConnectingIP:   env.Bool("AUTH_GUARD_TRUST_CF_CONNECTING_IP", true),
		TrustXRealIP:          env.Bool("AUTH_GUARD_TRUST_X_REAL_IP", true),
		TrustXForwardedFor:    env.Bool("AUTH_GUARD_TRUST_X_FORWARDED_FOR", true),
		DefaultRedirect:       env.String("AUTH_GUARD_DEFAULT_REDIRECT", DefaultSafeRedirect),
		TrustedOriginsRaw:     originsRaw,
		ResendCooldownSeconds: env.Int("AUTH_GUARD_RESEND_COOLDOWN_SECS", DefaultResendCooldownSeconds),
		ResendMaxPerHour:      env.Int("AUTH_GUARD_RESEND_MAX_PER_HOUR", DefaultResendMaxPerHour),
		ResendWindowSeconds:   env.Int("AUTH_GUARD_RESEND_WINDOW_SECS", DefaultResendWindowSeconds),
		AttachMiddleware:      env.Bool("AUTH_GUARD_ATTACH_MIDDLEWARE", true),
	}

	for _, fn := range g.configure {
		fn(&cfg)
	}

	proxyCfg, err := ParseTrustedProxies(cfg.TrustedProxiesRaw)
	if err != nil {
		// Fail closed on invalid configuration while surfacing startup error.
		return err
	}
	proxyCfg.TrustCFConnectingIP = cfg.TrustCFConnectingIP
	proxyCfg.TrustXRealIP = cfg.TrustXRealIP
	proxyCfg.TrustXForwardedFor = cfg.TrustXForwardedFor

	cfg.ResendCooldownSeconds = max(1, cfg.ResendCooldownSeconds)
	cfg.ResendMaxPerHour = max(1, cfg.ResendMaxPerHour)
	cfg.ResendWindowSeconds = max(1, cfg.ResendWindowSeconds)

	g.cfg = cfg
	g.trustedProxies = proxyCfg
	g.trustedOrigins = ParseTrustedOrigins(cfg.TrustedOriginsRaw)
	g.resendCooldown = NewResendCooldown(ResendCooldownConfig{
		Cooldown:     time.Duration(cfg.ResendCooldownSeconds) * time.Second,
		MaxPerWindow: cfg.ResendMaxPerHour,
		Window:       time.Duration(cfg.ResendWindowSeconds) * time.Second,
		CachePrefix:  "auth_guard:resend:",
		SubjectLabel: "verification email",
	})

	app.Services(g)
	if cfg.AttachMiddleware {
		app.Middleware(func(m *laravel.Middleware) {
			if len(m.Proxies) == 0 {
				switch proxyCfg.Mode {
				case ProxyTrustAll:
					m.Proxies = []string{"*"}
				case ProxyTrustNetworks:
					for _, prefix := range proxyCfg.Networks {
						m.Proxies = append(m.Proxies, prefix.String())
					}
				}
			}
			m.Global.Append(RealIPMiddleware{Guard: g})
		})
	}
	return nil
}

// From returns the registered Guard from ctx.
func From(ctx context.Context) *Guard {
	return laravel.ServicesOf[*Guard](ctx)
}

// Config returns the active configuration snapshot.
func (g *Guard) Config() Config { return g.cfg }

// TrustedProxies returns the resolved trusted-proxy configuration.
func (g *Guard) TrustedProxies() TrustedProxyConfig { return g.trustedProxies }

// TrustedOrigins returns the configured origin allowlist.
func (g *Guard) TrustedOrigins() *TrustedOrigins { return g.trustedOrigins }

// ResendCooldown returns the configured resend cooldown tracker.
func (g *Guard) ResendCooldown() *ResendCooldown { return g.resendCooldown }

// DefaultRedirect returns a validated fallback redirect path.
func (g *Guard) DefaultRedirect() string {
	return SafeRedirectOrDefault(g.cfg.DefaultRedirect, DefaultSafeRedirect)
}

// ClientIP extracts the real client IP for a Laravel request using the Guard's
// trusted proxy settings.
func (g *Guard) ClientIP(r *web.Request) netip.Addr {
	return RealClientIPFromWeb(r, g.trustedProxies)
}

// SafeRedirect validates a redirect candidate against the Guard's default
// fallback path.
func (g *Guard) SafeRedirect(candidate string) string {
	return SafeRedirectOrDefault(candidate, g.DefaultRedirect())
}

type clientIPContextKey struct{}

// RealIPMiddleware resolves the real client IP and stores it in the request
// context for downstream handlers and middleware.
type RealIPMiddleware struct {
	Guard *Guard
}

// Handle resolves the real client IP and attaches it to the request context.
func (m RealIPMiddleware) Handle(r *web.Request, next web.Next) *web.Response {
	cfg := TrustedProxyConfigNone()
	if m.Guard != nil {
		cfg = m.Guard.trustedProxies
	}
	ip := RealClientIPFromWeb(r, cfg)
	ctx := context.WithValue(r.Context(), clientIPContextKey{}, ip)
	return next(r.WithContext(ctx))
}

// ClientIPFromContext returns the client IP stored by RealIPMiddleware.
func ClientIPFromContext(ctx context.Context) (netip.Addr, bool) {
	addr, ok := ctx.Value(clientIPContextKey{}).(netip.Addr)
	return addr, ok && addr.IsValid()
}

func joinNonEmpty(sep string, parts ...string) string {
	var out []string
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return strings.Join(out, sep)
}
