package authguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"regexp"
	"strings"
)

var (
	tokenPrefixRE = regexp.MustCompile(
		`\b(?:zts_|tnk_|sk_|sk-proj-|sk-ant-|phx_|polar_oat_|polar_whs_|whsec_|ghp_|gho_|re_|plunk_)[a-zA-Z0-9_.-]+`,
	)
	authHeaderRE = regexp.MustCompile(
		`(?i)\b(?:Bearer|Basic)\s+[a-zA-Z0-9+/_=.-]+`,
	)
	credentialedURLRE = regexp.MustCompile(
		`(?i)(https?|postgres(?:ql)?|mysql|rediss?|amqps?)://[^\s/@]+:[^\s/@]+@`,
	)
	sensitiveDoubleQuotedFieldRE = regexp.MustCompile(
		`(?i)(\b(?:code|state|access_token|refresh_token|token|key|api_key|apiKey|client_secret|clientSecret|password|secret|email)["']?\s*[:=]\s*")(?:\\.|[^"\\])+(")`,
	)
	sensitiveSingleQuotedFieldRE = regexp.MustCompile(
		`(?i)(\b(?:code|state|access_token|refresh_token|token|key|api_key|apiKey|client_secret|clientSecret|password|secret|email)["']?\s*[:=]\s*')(?:\\.|[^'\\])+(')`,
	)
	sensitiveFieldRE = regexp.MustCompile(
		`(?i)(\b(?:code|state|access_token|refresh_token|token|key|api_key|apiKey|client_secret|clientSecret|password|secret|email)["']?\s*[:=]\s*["']?)[^&\s"',}]+`,
	)
	emailRE = regexp.MustCompile(
		`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`,
	)
)

// RedactErrorText scrubs API tokens, Bearer/Basic auth headers, credentialed
// URLs, sensitive key=value fields, and email addresses from arbitrary text.
func RedactErrorText(text string) string {
	s := tokenPrefixRE.ReplaceAllString(text, "[redacted]")
	s = authHeaderRE.ReplaceAllString(s, "[redacted]")
	s = credentialedURLRE.ReplaceAllString(s, "${1}://[redacted]@")
	s = sensitiveDoubleQuotedFieldRE.ReplaceAllString(s, "${1}[redacted]${2}")
	s = sensitiveSingleQuotedFieldRE.ReplaceAllString(s, "${1}[redacted]${2}")
	s = sensitiveFieldRE.ReplaceAllString(s, "${1}[redacted]")
	return emailRE.ReplaceAllString(s, "[redacted-email]")
}

// isNilLike reports whether v is nil or contains a typed nil.
func isNilLike(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface,
		reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	}
	return false
}

// safeFormatError prevents a panicking Error method from crashing logging.
func safeFormatError(err error) (text string) {
	defer func() {
		if recover() != nil {
			text = "[redacted]"
		}
	}()
	return err.Error()
}

// safeFormatStringer prevents a panicking String method from crashing logging.
func safeFormatStringer(s fmt.Stringer) (text string) {
	defer func() {
		if recover() != nil {
			text = "[redacted]"
		}
	}()
	return s.String()
}

// RedactError formats err and any wrapped error chain with RedactErrorText.
func RedactError(err error) string {
	if isNilLike(err) {
		return ""
	}
	return RedactErrorText(safeFormatError(err))
}

// RedactedError wraps an error with a scrubbed message.
type RedactedError struct {
	message string
}

// NewRedactedError captures and redacts err.
func NewRedactedError(err error) error {
	if isNilLike(err) {
		return nil
	}
	return RedactedError{message: RedactError(err)}
}

// NewRedactedMessage captures and redacts a raw error string.
func NewRedactedMessage(msg string) error {
	return RedactedError{message: RedactErrorText(msg)}
}

func (e RedactedError) Error() string { return e.message }

// RedactingWriter wraps an io.Writer and redacts every write before forwarding.
type RedactingWriter struct {
	dst io.Writer
}

// NewRedactingWriter returns an io.Writer that scrubs secrets and PII.
func NewRedactingWriter(dst io.Writer) *RedactingWriter {
	return &RedactingWriter{dst: dst}
}

func (w *RedactingWriter) Write(p []byte) (int, error) {
	if w == nil || w.dst == nil {
		return 0, errors.New("authguard: nil writer destination")
	}
	scrubbed := RedactErrorText(string(p))
	_, err := io.WriteString(w.dst, scrubbed)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// RedactingSlogHandler wraps a slog.Handler and redacts message and string/error
// attributes before delegating to the inner handler.
type RedactingSlogHandler struct {
	next slog.Handler
}

// NewRedactingSlogHandler wraps next so logged strings and errors are redacted.
func NewRedactingSlogHandler(next slog.Handler) slog.Handler {
	return &RedactingSlogHandler{next: next}
}

func (h *RedactingSlogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *RedactingSlogHandler) Handle(ctx context.Context, r slog.Record) error {
	cloned := slog.NewRecord(r.Time, r.Level, RedactErrorText(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		cloned.AddAttrs(redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, cloned)
}

func (h *RedactingSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clean := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		clean[i] = redactAttr(a)
	}
	return &RedactingSlogHandler{next: h.next.WithAttrs(clean)}
}

func (h *RedactingSlogHandler) WithGroup(name string) slog.Handler {
	return &RedactingSlogHandler{next: h.next.WithGroup(name)}
}

func isSensitiveAttrKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	for _, needle := range []string{
		"secret",
		"password",
		"passwd",
		"passphrase",
		"token",
		"api_key",
		"apikey",
		"authorization",
		"cookie",
		"credential",
		"private_key",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func redactAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	switch a.Value.Kind() {
	case slog.KindString:
		if isSensitiveAttrKey(a.Key) {
			return slog.String(a.Key, "[redacted]")
		}
		return slog.String(a.Key, RedactErrorText(a.Value.String()))
	case slog.KindGroup:
		group := a.Value.Group()
		out := make([]any, len(group))
		for i, ga := range group {
			out[i] = redactAttr(ga)
		}
		return slog.Group(a.Key, out...)
	case slog.KindAny:
		if isSensitiveAttrKey(a.Key) {
			return slog.String(a.Key, "[redacted]")
		}
		v := a.Value.Any()
		if isNilLike(v) {
			return slog.Any(a.Key, nil)
		}
		if err, ok := v.(error); ok {
			return slog.String(a.Key, RedactError(err))
		}
		if b, ok := v.([]byte); ok {
			return slog.String(a.Key, RedactErrorText(string(b)))
		}
		if s, ok := v.(fmt.Stringer); ok {
			return slog.String(a.Key, RedactErrorText(safeFormatStringer(s)))
		}
	}
	return a
}

// IsThrottled reports whether err is or wraps ThrottledError.
func IsThrottled(err error) (ThrottledError, bool) {
	if isNilLike(err) {
		return ThrottledError{}, false
	}
	var te ThrottledError
	if errors.As(err, &te) {
		return te, true
	}
	var ptr *ThrottledError
	if errors.As(err, &ptr) && ptr != nil {
		return *ptr, true
	}
	return ThrottledError{}, false
}
