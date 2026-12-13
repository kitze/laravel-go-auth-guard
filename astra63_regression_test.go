package authguard_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	authguard "github.com/kitze/laravel-go-auth-guard"
)

type astra63PanickingError struct{}

func (astra63PanickingError) Error() string {
	panic("private error panic payload")
}

type astra63PanickingStringer struct{}

func (astra63PanickingStringer) String() string {
	panic("private stringer panic payload")
}

func TestAstra63RedactErrorTypedNil(t *testing.T) {
	var throttled *authguard.ThrottledError
	var err error = throttled

	if err == nil {
		t.Fatal("expected a typed-nil error interface")
	}
	if got := authguard.RedactError(err); got != "" {
		t.Errorf("RedactError(typed nil) = %q, want empty string", got)
	}
	if got := authguard.NewRedactedError(err); got != nil {
		t.Error("NewRedactedError(typed nil) returned a non-nil error")
	}
	if got := authguard.RedactError(nil); got != "" {
		t.Errorf("RedactError(nil) = %q, want empty string", got)
	}
	if got := authguard.NewRedactedError(nil); got != nil {
		t.Error("NewRedactedError(nil) returned a non-nil error")
	}
}

func TestAstra63RedactErrorPanickingMethod(t *testing.T) {
	err := astra63PanickingError{}
	if got := authguard.RedactError(err); got != "[redacted]" {
		t.Errorf("RedactError(panicking error) = %q, want [redacted]", got)
	}
	got := authguard.NewRedactedError(err)
	if got == nil {
		t.Fatal("NewRedactedError(panicking error) returned nil")
	}
	if text := got.Error(); text != "[redacted]" {
		t.Errorf("redacted error = %q, want [redacted]", text)
	}
}

func TestAstra63RedactingSlogHandler(t *testing.T) {
	var nilError *authguard.ThrottledError
	var nilTime *time.Time

	tests := []struct {
		name      string
		withAttrs bool
	}{
		{name: "Handle", withAttrs: false},
		{name: "WithAttrs", withAttrs: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			handler := authguard.NewRedactingSlogHandler(slog.NewJSONHandler(&buf, nil))
			attrs := []slog.Attr{
				slog.Any("nil_error", nilError),
				slog.Any("nil_time", nilTime),
				slog.Any("panic_error", astra63PanickingError{}),
				slog.Any("panic_stringer", astra63PanickingStringer{}),
				slog.Any("normal_error", errors.New("alice@example.com")),
				slog.String("password", "do-not-log"),
				slog.String("ordinary", "unchanged"),
			}

			record := slog.NewRecord(time.Time{}, slog.LevelInfo, "regression test", 0)
			if tt.withAttrs {
				handler = handler.WithAttrs(attrs)
			} else {
				record.AddAttrs(attrs...)
			}

			if err := handler.Handle(context.Background(), record); err != nil {
				t.Fatalf("Handle() returned error: %v", err)
			}

			var output map[string]any
			if err := json.Unmarshal(buf.Bytes(), &output); err != nil {
				t.Fatalf("invalid JSON log output: %v\n%s", err, buf.String())
			}

			for _, key := range []string{"nil_error", "nil_time"} {
				got, exists := output[key]
				if !exists {
					t.Errorf("missing attribute %q", key)
					continue
				}
				if got != nil {
					t.Errorf("attribute %q = %#v, want null", key, got)
				}
			}

			wantStrings := map[string]string{
				"panic_error":    "[redacted]",
				"panic_stringer": "[redacted]",
				"normal_error":   "[redacted-email]",
				"password":       "[redacted]",
				"ordinary":       "unchanged",
			}
			for key, want := range wantStrings {
				if got := output[key]; got != want {
					t.Errorf("attribute %q = %#v, want %q", key, got, want)
				}
			}
		})
	}
}

func TestAstra63IsThrottled(t *testing.T) {
	value := authguard.ThrottledError{}
	var ptrErr error = &authguard.ThrottledError{}
	var typedNil *authguard.ThrottledError
	var typedNilErr error = typedNil

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "value", err: value, want: true},
		{name: "pointer", err: ptrErr, want: true},
		{name: "wrapped value", err: fmt.Errorf("outer: %w", value), want: true},
		{name: "wrapped pointer", err: fmt.Errorf("outer: %w", ptrErr), want: true},
		{name: "typed nil", err: typedNilErr, want: false},
		{name: "wrapped typed nil", err: fmt.Errorf("outer: %w", typedNilErr), want: false},
		{name: "unrelated error", err: errors.New("not throttled"), want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, got := authguard.IsThrottled(tt.err)
			if got != tt.want {
				t.Errorf("IsThrottled() = %v, want %v", got, tt.want)
			}
		})
	}
}

func astra63RequireBlocked(t *testing.T, status authguard.ResendStatus, now, wantDeadline time.Time) {
	t.Helper()
	if status.CanResend {
		t.Fatal("CanResend = true, want false")
	}
	if status.CanResendAt == nil || !status.CanResendAt.Equal(wantDeadline) {
		t.Fatalf("CanResendAt = %v, want %v", status.CanResendAt, wantDeadline)
	}
	waitMS := wantDeadline.UnixMilli() - now.UnixMilli()
	wantSecs := (waitMS + 999) / 1000
	if status.RetryAfterSecs == nil || *status.RetryAfterSecs != wantSecs {
		t.Fatalf("RetryAfterSecs = %v, want %d", status.RetryAfterSecs, wantSecs)
	}
}

func astra63RequireAllowed(t *testing.T, status authguard.ResendStatus) {
	t.Helper()
	if !status.CanResend {
		t.Fatalf("CanResend = false, want true; CanResendAt = %v", status.CanResendAt)
	}
	if status.CanResendAt != nil || status.RetryAfterSecs != nil {
		t.Fatalf("unexpected block metadata on allowed status: %+v", status)
	}
}

func TestAstra63EvaluateResendStatusOverCapacity(t *testing.T) {
	cfg := authguard.ResendCooldownConfig{
		Cooldown:     time.Second,
		Window:       time.Minute,
		MaxPerWindow: 2,
	}
	base := time.Unix(1_700_000_000, 0).UTC()
	timestampsMS := []int64{
		base.Add(2 * time.Second).UnixMilli(),
		base.UnixMilli(),
		base.Add(time.Second).UnixMilli(),
	}
	wantDeadline := base.Add(61 * time.Second)

	now := base.Add(2 * time.Second)
	status := authguard.EvaluateResendStatus(timestampsMS, now.UnixMilli(), cfg)
	if status.SendsInLastHour != 3 {
		t.Fatalf("SendsInLastHour = %d, want 3", status.SendsInLastHour)
	}
	astra63RequireBlocked(t, status, now, wantDeadline)

	at60 := base.Add(60 * time.Second)
	astra63RequireBlocked(t, authguard.EvaluateResendStatus(timestampsMS, at60.UnixMilli(), cfg), at60, wantDeadline)

	justBefore := wantDeadline.Add(-time.Millisecond)
	astra63RequireBlocked(t, authguard.EvaluateResendStatus(timestampsMS, justBefore.UnixMilli(), cfg), justBefore, wantDeadline)

	at61 := authguard.EvaluateResendStatus(timestampsMS, wantDeadline.UnixMilli(), cfg)
	if at61.SendsInLastHour != 1 {
		t.Fatalf("SendsInLastHour at 61s = %d, want 1", at61.SendsInLastHour)
	}
	astra63RequireAllowed(t, at61)
}

func TestAstra63FutureTimestampRollingWindowProjection(t *testing.T) {
	ctx := context.Background()
	cfg := authguard.ResendCooldownConfig{
		Cooldown:     time.Second,
		Window:       time.Minute,
		MaxPerWindow: 2,
	}
	rc := authguard.NewResendCooldown(cfg)
	const key = "astra63-future-window"

	base := time.Unix(1_700_000_000, 0).UTC()
	firstSend := base.Add(10 * time.Second)
	secondSend := base.Add(12 * time.Second)

	for _, at := range []time.Time{firstSend, secondSend} {
		if _, err := rc.CheckAndRecordAt(ctx, key, at); err != nil {
			t.Fatalf("CheckAndRecordAt(%s) returned error: %v", at, err)
		}
	}

	// Backward clock: both timestamps are in the future.
	// Cooldown-only deadline would be 13s; true rolling-window deadline is 70s.
	now := base
	wantDeadline := base.Add(70 * time.Second)

	status, err := rc.StatusAt(ctx, key, now)
	if err != nil {
		t.Fatalf("StatusAt returned error: %v", err)
	}
	astra63RequireBlocked(t, status, now, wantDeadline)

	check, err := rc.CheckAt(ctx, key, now)
	if _, throttled := authguard.IsThrottled(err); !throttled {
		t.Fatalf("expected ThrottledError from CheckAt, got %v", err)
	}
	astra63RequireBlocked(t, check, now, wantDeadline)

	atCooldown, err := rc.StatusAt(ctx, key, secondSend.Add(cfg.Cooldown))
	if err != nil {
		t.Fatalf("StatusAt(cooldown-only deadline) returned error: %v", err)
	}
	astra63RequireBlocked(t, atCooldown, secondSend.Add(cfg.Cooldown), wantDeadline)

	advertised := *status.CanResendAt
	atDeadline, err := rc.StatusAt(ctx, key, advertised)
	if err != nil {
		t.Fatalf("StatusAt(advertised deadline) returned error: %v", err)
	}
	astra63RequireAllowed(t, atDeadline)

	if _, err := rc.CheckAt(ctx, key, advertised); err != nil {
		t.Fatalf("CheckAt(advertised deadline) returned error: %v", err)
	}
}
