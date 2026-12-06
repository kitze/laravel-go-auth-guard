package authguard_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-auth-guard"
)

func TestRealClientIP(t *testing.T) {
	t.Parallel()

	t.Run("fail closed ignores spoofed headers when no proxy trusted", func(t *testing.T) {
		h := http.Header{}
		h.Set("CF-Connecting-IP", "1.2.3.4")
		h.Set("X-Real-IP", "5.6.7.8")
		h.Set("X-Forwarded-For", "9.9.9.9")

		got := authguard.RealClientIPFromHeaders(h, netip.MustParseAddr("198.51.100.10"), authguard.TrustedProxyConfigNone())
		if got != netip.MustParseAddr("198.51.100.10") {
			t.Fatalf("got %v, want direct peer 198.51.100.10", got)
		}
	})

	t.Run("trusts private proxy and walks XFF right to left", func(t *testing.T) {
		cfg, err := authguard.ParseTrustedProxies("private")
		if err != nil {
			t.Fatalf("ParseTrustedProxies: %v", err)
		}
		h := http.Header{}
		// Leftmost IP is client-spoofed; middle is real client; rightmost is internal LB.
		h.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.42, 10.0.0.5")
		got := authguard.RealClientIPFromHeaders(h, netip.MustParseAddr("10.0.0.2"), cfg)
		if got != netip.MustParseAddr("203.0.113.42") {
			t.Fatalf("got %v, want 203.0.113.42", got)
		}
	})

	t.Run("rejects duplicate CF-Connecting-IP and falls back to X-Real-IP", func(t *testing.T) {
		cfg := authguard.TrustedProxyConfigLoopback()
		h := http.Header{}
		h.Add("CF-Connecting-IP", "1.1.1.1")
		h.Add("CF-Connecting-IP", "2.2.2.2")
		h.Set("X-Real-IP", "::ffff:203.0.113.7")
		got := authguard.RealClientIPFromHeaders(h, netip.MustParseAddr("127.0.0.1"), cfg)
		if got != netip.MustParseAddr("203.0.113.7") {
			t.Fatalf("got %v, want 203.0.113.7", got)
		}
	})

	t.Run("rejects invalid proxy spec", func(t *testing.T) {
		if _, err := authguard.ParseTrustedProxies("not-an-ip"); err == nil {
			t.Fatal("expected error for invalid proxy spec")
		}
	})
}

func TestSafeRedirect(t *testing.T) {
	t.Parallel()

	valid := []struct{ in, want string }{
		{"/app", "/app"},
		{"/settings?tab=billing&foo=1", "/settings?tab=billing&foo=1"},
		{"/", "/"},
	}
	for _, tc := range valid {
		got, err := authguard.SafeRedirect(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("SafeRedirect(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	rejected := []string{
		"",
		"//evil.com",
		"///evil.com",
		"/\\evil.com",
		"\\evil.com",
		"https://evil.com/app",
		"javascript:alert(1)",
		"data:text/html,hi",
		"/app\r\nSet-Cookie: a=b",
		"/%2fevil.com",
		"/foo%5cevil.com",
		"app",
	}
	for _, bad := range rejected {
		if got, err := authguard.SafeRedirect(bad); err == nil {
			t.Fatalf("SafeRedirect(%q) unexpectedly succeeded with %q", bad, got)
		}
	}

	// Same-origin absolute URL allowed by SafeRedirectForOrigin.
	got, err := authguard.SafeRedirectForOrigin("https://app.example.com/todos?page=2", "https://app.example.com")
	if err != nil || got != "/todos?page=2" {
		t.Fatalf("SafeRedirectForOrigin same origin = (%q, %v)", got, err)
	}
	if _, err := authguard.SafeRedirectForOrigin("https://evil.example.com/todos", "https://app.example.com"); err == nil {
		t.Fatal("expected cross-origin rejection")
	}

	if got := authguard.SafeRedirectFromQuery("?next=//evil.com", "next", "/dashboard"); got != "/dashboard" {
		t.Fatalf("got %q, want /dashboard", got)
	}
}

func TestResendCooldown(t *testing.T) {
	t.Parallel()

	rc := authguard.NewResendCooldown(authguard.DefaultResendCooldownConfig())
	ctx := context.Background()
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	// First send succeeds and sets 60s cooldown.
	st, err := rc.CheckAndRecordAt(ctx, "user-1", base)
	if err != nil {
		t.Fatalf("1st send failed: %v", err)
	}
	if st.SendsInLastHour != 1 || st.CanResend {
		t.Fatalf("unexpected status after 1st send: %+v", st)
	}

	// 30s later -> throttled.
	_, err = rc.CheckAndRecordAt(ctx, "user-1", base.Add(30*time.Second))
	te, ok := authguard.IsThrottled(err)
	if !ok {
		t.Fatalf("expected ThrottledError at +30s, got %v", err)
	}
	if te.StatusCode() != http.StatusTooManyRequests {
		t.Fatalf("status code = %d, want 429", te.StatusCode())
	}
	if !strings.Contains(te.Error(), "30 seconds") {
		t.Fatalf("unexpected message: %q", te.Error())
	}

	// Perform 4 more sends spaced 2 minutes apart -> total 5 sends in the hour.
	for i := 1; i <= 4; i++ {
		if _, err := rc.CheckAndRecordAt(ctx, "user-1", base.Add(time.Duration(i*2)*time.Minute)); err != nil {
			t.Fatalf("send %d failed: %v", i+1, err)
		}
	}

	// 6th send at +10m (past 60s cooldown, but within 1h rolling window) must be blocked!
	_, err = rc.CheckAndRecordAt(ctx, "user-1", base.Add(10*time.Minute))
	te, ok = authguard.IsThrottled(err)
	if !ok {
		t.Fatalf("expected hourly cap ThrottledError at +10m, got %v", err)
	}
	if te.Status.SendsInLastHour != 5 {
		t.Fatalf("SendsInLastHour = %d, want 5", te.Status.SendsInLastHour)
	}
	if !strings.Contains(te.Error(), "50 minutes") {
		t.Fatalf("unexpected hourly wait message: %q", te.Error())
	}

	// At +60m + 1s, oldest send expired -> allowed again!
	if _, err := rc.CheckAndRecordAt(ctx, "user-1", base.Add(60*time.Minute+time.Second)); err != nil {
		t.Fatalf("send after window expiry failed: %v", err)
	}
}

func TestTrustedOrigins(t *testing.T) {
	t.Parallel()

	origins := authguard.ParseTrustedOrigins(
		"https://tinkerer.club, https://*.tinkerer.club, http://localhost:*, chrome-extension://*, tinkerer://*, https://*, https://*.com, javascript://alert(1)",
	)

	trusted := []string{
		"https://tinkerer.club",
		"https://app.tinkerer.club",
		"https://a.b.tinkerer.club",
		"http://localhost:3000",
		"http://localhost:5173",
		"chrome-extension://abcdefghijklmnop",
		"tinkerer://auth-callback",
	}
	for _, o := range trusted {
		if !origins.IsTrusted(o) {
			t.Fatalf("expected %q to be trusted", o)
		}
	}

	untrusted := []string{
		"https://evil.com",
		"https://nottinkerer.club",
		"http://tinkerer.club",
		"https://sub.evil.com",
		"javascript://alert(1)",
		"https://tinkerer.club/path",
	}
	for _, o := range untrusted {
		if origins.IsTrusted(o) {
			t.Fatalf("expected %q NOT to be trusted", o)
		}
	}
}

func TestRedaction(t *testing.T) {
	t.Parallel()

	raw := "failed connecting to postgres://admin:supersecret@db.internal:5432/app with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9 and key=zts_live_123456 for user alice@example.com"
	got := authguard.RedactErrorText(raw)
	for _, leaked := range []string{"supersecret", "eyJhbGciOiJIUzI1NiJ9", "zts_live_123456", "alice@example.com"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("redacted output leaked %q: %s", leaked, got)
		}
	}
	if !strings.Contains(got, "postgres://[redacted]@") || !strings.Contains(got, "[redacted-email]") {
		t.Fatalf("unexpected redacted output: %s", got)
	}

	var buf bytes.Buffer
	logger := slog.New(authguard.NewRedactingSlogHandler(slog.NewTextHandler(&buf, nil)))
	logger.Error("upstream failed for bob@example.com", "err", errors.New("token=sk_test_secret999"))
	if strings.Contains(buf.String(), "bob@example.com") || strings.Contains(buf.String(), "sk_test_secret999") {
		t.Fatalf("slog handler leaked sensitive info: %s", buf.String())
	}
}

func TestLaravelPackageRegistration(t *testing.T) {
	t.Parallel()

	env := config.NewEnv(map[string]string{
		"APP_ENV":                     "testing",
		"APP_KEY":                     "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":              "memory",
		"CACHE_STORE":                 "memory",
		"AUTH_GUARD_TRUSTED_PROXIES":  "private",
		"AUTH_GUARD_DEFAULT_REDIRECT": "/dashboard",
	})
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{authguard.New()},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/ip", func(r *web.Request) *web.Response {
					ip, ok := authguard.ClientIPFromContext(r)
					if !ok {
						return web.Text("missing")
					}
					return web.Text(ip.String() + "|" + authguard.From(r).DefaultRedirect())
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	req := httptest.NewRequest(http.MethodGet, "http://localhost/ip", nil)
	req.RemoteAddr = "10.0.0.2:12345"
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.55")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "203.0.113.55|/dashboard" {
		t.Fatalf("body = %q, want 203.0.113.55|/dashboard", rec.Body.String())
	}
}

type fakeResendStore struct {
	mu   sync.Mutex
	data map[string][]int64
}

func (f *fakeResendStore) LoadTimestamps(_ context.Context, key string) ([]int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src := f.data[key]
	out := make([]int64, len(src))
	copy(out, src)
	// Artificial yield to expose non-atomic load/check/save races.
	time.Sleep(2 * time.Millisecond)
	return out, nil
}

func (f *fakeResendStore) SaveTimestamps(_ context.Context, key string, ts []int64, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.data == nil {
		f.data = make(map[string][]int64)
	}
	cp := make([]int64, len(ts))
	copy(cp, ts)
	f.data[key] = cp
	return nil
}

func (f *fakeResendStore) DeleteTimestamps(_ context.Context, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.data, key)
	return nil
}

func TestResendCooldownStoreAtomicityCooldownLongerThanWindowAndOutOfOrder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Concurrent CheckAndRecord against external ResendStore must allow only 1 send.
	store := &fakeResendStore{}
	rc := authguard.NewResendCooldownWithStore(authguard.DefaultResendCooldownConfig(), store)
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := rc.CheckAndRecord(ctx, "race-user"); err == nil {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != 1 {
		t.Fatalf("external store concurrent CheckAndRecord allowed = %d, want 1", got)
	}

	// 2. Cooldown longer than rolling Window must enforce full Cooldown without shortening.
	base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	longCD := authguard.NewResendCooldown(authguard.ResendCooldownConfig{
		Cooldown:     10 * time.Minute,
		Window:       1 * time.Minute,
		MaxPerWindow: 5,
	})
	if _, err := longCD.CheckAndRecordAt(ctx, "u-cd", base); err != nil {
		t.Fatalf("initial send failed: %v", err)
	}
	if _, err := longCD.CheckAndRecordAt(ctx, "u-cd", base.Add(2*time.Minute)); err == nil {
		t.Fatal("expected cooldown block at +2m when Cooldown=10m > Window=1m")
	}
	if _, err := longCD.CheckAndRecordAt(ctx, "u-cd", base.Add(10*time.Minute)); err != nil {
		t.Fatalf("expected send allowed at +10m, got %v", err)
	}

	// 3. Out-of-order / earlier timestamp must fail closed and not erase newer sends.
	ood := authguard.NewResendCooldown(authguard.DefaultResendCooldownConfig())
	if _, err := ood.CheckAndRecordAt(ctx, "u-ood", base.Add(5*time.Second)); err != nil {
		t.Fatalf("send at +5s failed: %v", err)
	}
	if _, err := ood.CheckAndRecordAt(ctx, "u-ood", base); err == nil {
		t.Fatal("expected out-of-order earlier timestamp to be throttled, not bypass cooldown")
	}
	if _, err := ood.CheckAndRecordAt(ctx, "u-ood", base.Add(10*time.Second)); err == nil {
		t.Fatal("newer send must not have been erased by out-of-order check")
	}

	// 4. Sweeping expired in-memory entries keeps unbounded distinct keys reclaimed.
	sweeper := authguard.NewResendCooldown(authguard.ResendCooldownConfig{
		Cooldown:     time.Second,
		Window:       time.Second,
		MaxPerWindow: 5,
	})
	for i := range 600 {
		if _, err := sweeper.CheckAndRecordAt(ctx, fmt.Sprintf("k-%d", i), base.Add(time.Duration(i)*2*time.Second)); err != nil {
			t.Fatalf("sweeper send %d failed: %v", i, err)
		}
	}
}

type secretLogValuer struct {
	val string
}

func (s secretLogValuer) LogValue() slog.Value {
	return slog.StringValue(s.val)
}

func TestRedactionStructuredKeysLogValuerStringerAndQuotedValues(t *testing.T) {
	t.Parallel()

	// Quoted values containing spaces/commas/ampersands must be fully redacted.
	quoted := authguard.RedactErrorText(`login failed password="alpha beta gamma" and token='foo&bar,baz'`)
	for _, leaked := range []string{"alpha", "beta", "gamma", "foo", "bar", "baz"} {
		if strings.Contains(quoted, leaked) {
			t.Fatalf("quoted secret leaked %q in %q", leaked, quoted)
		}
	}

	var buf bytes.Buffer
	logger := slog.New(authguard.NewRedactingSlogHandler(slog.NewJSONHandler(&buf, nil)))
	parsedURL, _ := url.Parse("postgres://admin:topsecret@db.internal:5432/app")
	logger.Info("auth event",
		"password", "correct-horse-battery-staple",
		"access_token", "opaque-token-value",
		"detail", secretLogValuer{val: "Bearer eyJsecretToken123"},
		"dsn", parsedURL,
		"token_count", 5,
	)

	out := buf.String()
	for _, leaked := range []string{"correct-horse-battery-staple", "opaque-token-value", "eyJsecretToken123", "topsecret"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("slog redacting handler leaked %q in %s", leaked, out)
		}
	}
	if !strings.Contains(out, `"token_count":5`) {
		t.Fatalf("expected non-secret numeric token_count to remain intact: %s", out)
	}
}
