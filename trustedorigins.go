package authguard

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type originPatternKind int

const (
	originKindWeb originPatternKind = iota
	originKindCustomScheme
)

type hostPattern struct {
	wildcard bool
	value    string // exact host or subdomain suffix (without leading "*.")
}

type portPattern struct {
	anyPort bool
	port    int // -1 if none
}

type originPattern struct {
	kind       originPatternKind
	scheme     string
	host       hostPattern
	port       portPattern
	customRest string
}

// TrustedOrigins validates HTTP Origin/Referer headers and custom-scheme mobile
// or browser-extension origins against a wildcard-capable allowlist.
type TrustedOrigins struct {
	patterns []originPattern
}

// NewTrustedOrigins builds a TrustedOrigins allowlist from a list of pattern strings.
// Malformed or overly permissive patterns (like "*", "https://*", "https://*.com",
// or "javascript://...") are silently rejected (fail-closed).
func NewTrustedOrigins(rawPatterns []string) *TrustedOrigins {
	to := &TrustedOrigins{}
	for _, raw := range rawPatterns {
		if p, ok := parseOriginPattern(raw); ok {
			to.patterns = append(to.patterns, p)
		}
	}
	return to
}

// ParseTrustedOrigins parses a comma-separated list of trusted origins.
func ParseTrustedOrigins(csv string) *TrustedOrigins {
	if strings.TrimSpace(csv) == "" {
		return &TrustedOrigins{}
	}
	return NewTrustedOrigins(strings.Split(csv, ","))
}

// IsEmpty reports whether no valid origin patterns are configured.
func (t *TrustedOrigins) IsEmpty() bool {
	return t == nil || len(t.patterns) == 0
}

// Len returns the number of parsed origin patterns.
func (t *TrustedOrigins) Len() int {
	if t == nil {
		return 0
	}
	return len(t.patterns)
}

// IsTrusted reports whether origin matches any configured allowlist pattern.
func (t *TrustedOrigins) IsTrusted(origin string) bool {
	if t == nil || len(t.patterns) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" || hasControlCharOrSpace(trimmed) || strings.ContainsRune(trimmed, '\\') {
		return false
	}

	schemeRaw, restRaw, ok := strings.Cut(trimmed, "://")
	if !ok {
		return false
	}
	scheme := strings.ToLower(schemeRaw)
	if !isValidScheme(scheme) {
		return false
	}

	if scheme == "http" || scheme == "https" {
		rest := strings.TrimRight(restRaw, "/")
		if strings.ContainsRune(rest, '/') || strings.ContainsRune(rest, '@') || rest == "" {
			return false
		}
		hostPart, portPart, ok := splitHostPortRaw(rest)
		if !ok || hostPart == "" {
			return false
		}
		hostLower := strings.ToLower(hostPart)
		port := defaultPortForScheme(scheme)
		if portPart != "" {
			parsedPort, err := strconv.Atoi(portPart)
			if err != nil || parsedPort < 1 || parsedPort > 65535 {
				return false
			}
			port = parsedPort
		}

		for _, pat := range t.patterns {
			if pat.kind != originKindWeb || pat.scheme != scheme {
				continue
			}
			if !matchesHost(pat.host, hostLower) {
				continue
			}
			if !matchesPort(pat.port, port) {
				continue
			}
			return true
		}
		return false
	}

	if isDangerousScheme(scheme) {
		return false
	}

	candidateRest := strings.ToLower(strings.TrimRight(restRaw, "/"))
	for _, pat := range t.patterns {
		if pat.kind != originKindCustomScheme || pat.scheme != scheme {
			continue
		}
		if matchesCustomRest(pat.customRest, candidateRest) {
			return true
		}
	}
	return false
}

// IsTrustedRequest checks the Origin header (or Referer origin fallback) on r.
func (t *TrustedOrigins) IsTrustedRequest(r *http.Request) bool {
	if t == nil || r == nil {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		return t.IsTrusted(origin)
	}
	if referer := r.Header.Get("Referer"); referer != "" {
		parsed, err := url.Parse(referer)
		if err != nil || parsed.Host == "" {
			return false
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			return false
		}
		return t.IsTrusted(scheme + "://" + parsed.Host)
	}
	return false
}

func parseOriginPattern(raw string) (originPattern, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "*" || hasControlCharOrSpace(trimmed) || strings.ContainsRune(trimmed, '\\') {
		return originPattern{}, false
	}

	schemeRaw, restRaw, ok := strings.Cut(trimmed, "://")
	if !ok {
		return originPattern{}, false
	}
	scheme := strings.ToLower(schemeRaw)
	if !isValidScheme(scheme) {
		return originPattern{}, false
	}
	restRaw = strings.TrimRight(restRaw, "/")

	if scheme == "http" || scheme == "https" {
		authority := restRaw
		if idx := strings.IndexByte(authority, '/'); idx >= 0 {
			authority = authority[:idx]
		}
		if authority == "" || strings.ContainsRune(authority, '@') {
			return originPattern{}, false
		}
		hostPart, portPart, ok := splitHostPortRaw(authority)
		if !ok {
			return originPattern{}, false
		}
		hostLower := strings.ToLower(hostPart)
		var hp hostPattern
		if strings.HasPrefix(hostLower, "*.") {
			suffix := hostLower[2:]
			// Reject https://* or https://*.com (single-label TLD wildcard).
			if suffix == "" || strings.ContainsRune(suffix, '*') || !strings.ContainsRune(suffix, '.') {
				return originPattern{}, false
			}
			hp = hostPattern{wildcard: true, value: suffix}
		} else {
			if hostLower == "" || strings.ContainsRune(hostLower, '*') {
				return originPattern{}, false
			}
			hp = hostPattern{wildcard: false, value: hostLower}
		}

		var pp portPattern
		switch portPart {
		case "":
			pp = portPattern{port: defaultPortForScheme(scheme)}
		case "*":
			pp = portPattern{anyPort: true}
		default:
			p, err := strconv.Atoi(portPart)
			if err != nil || p < 1 || p > 65535 {
				return originPattern{}, false
			}
			pp = portPattern{port: p}
		}

		return originPattern{
			kind:   originKindWeb,
			scheme: scheme,
			host:   hp,
			port:   pp,
		}, true
	}

	if isDangerousScheme(scheme) {
		return originPattern{}, false
	}

	return originPattern{
		kind:       originKindCustomScheme,
		scheme:     scheme,
		customRest: strings.ToLower(strings.TrimRight(restRaw, "/")),
	}, true
}

func splitHostPortRaw(authority string) (host, port string, ok bool) {
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return "", "", false
		}
		host = authority[1:end]
		after := authority[end+1:]
		if after == "" {
			return host, "", true
		}
		if !strings.HasPrefix(after, ":") {
			return "", "", false
		}
		return host, after[1:], true
	}
	if idx := strings.LastIndexByte(authority, ':'); idx >= 0 {
		return authority[:idx], authority[idx+1:], true
	}
	return authority, "", true
}

func defaultPortForScheme(scheme string) int {
	switch scheme {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return -1
	}
}

func isValidScheme(scheme string) bool {
	if scheme == "" {
		return false
	}
	for i := 0; i < len(scheme); i++ {
		b := scheme[i]
		isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		isDigit := b >= '0' && b <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit && b != '+' && b != '-' && b != '.' {
			return false
		}
	}
	return true
}

func isDangerousScheme(scheme string) bool {
	switch scheme {
	case "javascript", "data", "vbscript", "file":
		return true
	default:
		return false
	}
}

func hasControlCharOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x20 || b == 0x7F {
			return true
		}
	}
	return false
}

func matchesHost(p hostPattern, candidate string) bool {
	if !p.wildcard {
		return candidate == p.value
	}
	if !strings.HasSuffix(candidate, p.value) {
		return false
	}
	prefix := candidate[:len(candidate)-len(p.value)]
	return strings.HasSuffix(prefix, ".") && len(prefix) > 1
}

func matchesPort(p portPattern, candidate int) bool {
	if p.anyPort {
		return true
	}
	return p.port == candidate
}

func matchesCustomRest(pattern, candidate string) bool {
	if pattern == "" || pattern == "*" {
		return candidate != "" || pattern == ""
	}
	if strings.HasSuffix(pattern, "/*") {
		prefix := pattern[:len(pattern)-2]
		return candidate == prefix || strings.HasPrefix(candidate, prefix+"/")
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := pattern[:len(pattern)-1]
		return strings.HasPrefix(candidate, prefix)
	}
	return candidate == pattern
}
