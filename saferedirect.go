package authguard

import (
	"net/http"
	"net/url"
	"strings"
)

// DefaultSafeRedirect is the default fallback redirect path.
const DefaultSafeRedirect = "/app"

// RedirectError represents an open-redirect validation failure (HTTP 422).
type RedirectError struct {
	Reason string
}

func (e RedirectError) Error() string   { return e.Reason }
func (e RedirectError) StatusCode() int { return http.StatusUnprocessableEntity }

var (
	ErrRedirectEmpty        = RedirectError{Reason: "redirect path must not be empty"}
	ErrRedirectControlChars = RedirectError{Reason: "redirect path must not contain control characters"}
	ErrRedirectBackslash    = RedirectError{Reason: "redirect path must not contain backslashes"}
	ErrRedirectNotRelative  = RedirectError{Reason: "redirect path must be a relative path starting with '/'"}
	ErrRedirectCrossOrigin  = RedirectError{Reason: "protocol-relative and cross-origin redirects are not allowed"}
	ErrRedirectMalformed    = RedirectError{Reason: "malformed redirect URL"}
)

const sentinelOrigin = "https://safe-redirect.invalid"

// SafeRedirect validates and normalizes candidate as a strictly same-origin
// relative redirect path (e.g. "/app", "/settings?tab=billing").
//
// Rejects protocol-relative URLs ("//evil.com"), backslashes ("/\evil.com"),
// ASCII control characters, encoded backslash/slash prefix tricks ("%5c", "/%2f"),
// external schemes ("https://...", "javascript:..."), and cross-origin URLs.
func SafeRedirect(candidate string) (string, error) {
	if candidate == "" {
		return "", ErrRedirectEmpty
	}
	if hasControlChar(candidate) {
		return "", ErrRedirectControlChars
	}
	if strings.ContainsRune(candidate, '\\') {
		return "", ErrRedirectBackslash
	}
	if !strings.HasPrefix(candidate, "/") {
		return "", ErrRedirectNotRelative
	}
	if strings.HasPrefix(candidate, "//") {
		return "", ErrRedirectCrossOrigin
	}

	pathPart := candidate
	if idx := strings.IndexAny(candidate, "?#"); idx >= 0 {
		pathPart = candidate[:idx]
	}
	lowerPath := strings.ToLower(pathPart)
	if strings.Contains(lowerPath, "%5c") || strings.HasPrefix(lowerPath, "/%2f") {
		return "", ErrRedirectCrossOrigin
	}

	base, _ := url.Parse(sentinelOrigin)
	ref, err := url.Parse(candidate)
	if err != nil {
		return "", ErrRedirectMalformed
	}
	resolved := base.ResolveReference(ref)
	if resolved.Scheme != "https" ||
		resolved.Host != "safe-redirect.invalid" ||
		resolved.User != nil {
		return "", ErrRedirectCrossOrigin
	}

	path := resolved.EscapedPath()
	if path == "" {
		path = "/"
	}
	normalized := path
	if resolved.RawQuery != "" {
		normalized += "?" + resolved.RawQuery
	}
	if !strings.HasPrefix(normalized, "/") || strings.HasPrefix(normalized, "//") {
		return "", ErrRedirectCrossOrigin
	}
	return normalized, nil
}

// SafeRedirectForOrigin validates candidate either as a safe relative path OR as
// an absolute http/https URL whose origin matches allowedOrigin, returning the
// normalized relative path + query string.
func SafeRedirectForOrigin(candidate, allowedOrigin string) (string, error) {
	if strings.HasPrefix(candidate, "/") {
		return SafeRedirect(candidate)
	}
	if candidate == "" {
		return "", ErrRedirectEmpty
	}
	if hasControlChar(candidate) {
		return "", ErrRedirectControlChars
	}
	if strings.ContainsRune(candidate, '\\') {
		return "", ErrRedirectBackslash
	}

	allowed, err := url.Parse(allowedOrigin)
	if err != nil || allowed.Host == "" {
		return "", ErrRedirectMalformed
	}
	parsed, err := url.Parse(candidate)
	if err != nil || parsed.Scheme == "" {
		return "", ErrRedirectNotRelative
	}

	scheme := strings.ToLower(parsed.Scheme)
	allowedScheme := strings.ToLower(allowed.Scheme)
	if (scheme != "http" && scheme != "https") ||
		scheme != allowedScheme ||
		!sameHostPort(scheme, parsed.Host, allowed.Host) ||
		parsed.User != nil {
		return "", ErrRedirectCrossOrigin
	}

	rel := parsed.EscapedPath()
	if rel == "" {
		rel = "/"
	}
	if parsed.RawQuery != "" {
		rel += "?" + parsed.RawQuery
	}
	return SafeRedirect(rel)
}

// SafeRedirectOrDefault validates candidate or falls back to fallback (or
// DefaultSafeRedirect if fallback itself is unsafe).
func SafeRedirectOrDefault(candidate, fallback string) string {
	if safe, err := SafeRedirect(candidate); err == nil {
		return safe
	}
	if safe, err := SafeRedirect(fallback); err == nil {
		return safe
	}
	return DefaultSafeRedirect
}

// SafeRedirectFromQuery extracts and validates param (e.g. "next") from a raw
// URL query string, returning fallback when absent or rejected.
func SafeRedirectFromQuery(rawQuery, param, fallback string) string {
	stripped := strings.TrimPrefix(rawQuery, "?")
	values, err := url.ParseQuery(stripped)
	if err != nil {
		return SafeRedirectOrDefault("", fallback)
	}
	return SafeRedirectOrDefault(values.Get(param), fallback)
}

// SafeRedirectFromRequest extracts and validates param (defaults to "next" if
// empty) from r.URL.RawQuery, falling back safely if absent or rejected.
func SafeRedirectFromRequest(r *http.Request, param, fallback string) string {
	if r == nil || r.URL == nil {
		return SafeRedirectOrDefault("", fallback)
	}
	if param == "" {
		param = "next"
	}
	return SafeRedirectFromQuery(r.URL.RawQuery, param, fallback)
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x1F || s[i] == 0x7F {
			return true
		}
	}
	return false
}

func sameHostPort(scheme, hostA, hostB string) bool {
	return normalizeHostPort(scheme, hostA) == normalizeHostPort(scheme, hostB)
}

func normalizeHostPort(scheme, hostPort string) string {
	h, p, ok := splitHostPortRaw(hostPort)
	if !ok {
		return strings.ToLower(hostPort)
	}
	h = strings.ToLower(h)
	if p == "" {
		switch scheme {
		case "http":
			p = "80"
		case "https":
			p = "443"
		}
	}
	if strings.Contains(h, ":") {
		return "[" + h + "]:" + p
	}
	return h + ":" + p
}
