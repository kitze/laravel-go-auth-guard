package authguard

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultResendCooldownSeconds is the minimum wait between email resends (60s).
	DefaultResendCooldownSeconds = 60
	// DefaultResendMaxPerHour is the maximum resends in a rolling 1-hour window.
	DefaultResendMaxPerHour = 5
	// DefaultResendWindowSeconds is the rolling window duration (3600s).
	DefaultResendWindowSeconds = 3600
)

// ResendCooldownConfig configures the sliding-window resend cooldown tracker.
type ResendCooldownConfig struct {
	Cooldown     time.Duration
	MaxPerWindow int
	Window       time.Duration
	CachePrefix  string
	SubjectLabel string
}

// DefaultResendCooldownConfig returns the standard 60s / 5-per-hour config.
func DefaultResendCooldownConfig() ResendCooldownConfig {
	return ResendCooldownConfig{
		Cooldown:     DefaultResendCooldownSeconds * time.Second,
		MaxPerWindow: DefaultResendMaxPerHour,
		Window:       DefaultResendWindowSeconds * time.Second,
		CachePrefix:  "auth_guard:resend:",
		SubjectLabel: "verification email",
	}
}

func (c ResendCooldownConfig) normalized() ResendCooldownConfig {
	if c.Cooldown < time.Second {
		c.Cooldown = time.Second
	}
	if c.MaxPerWindow < 1 {
		c.MaxPerWindow = 1
	}
	if c.Window < time.Second {
		c.Window = time.Second
	}
	if c.CachePrefix == "" {
		c.CachePrefix = "auth_guard:resend:"
	}
	if c.SubjectLabel == "" {
		c.SubjectLabel = "verification email"
	}
	return c
}

// ResendStatus describes whether a subject may resend now or must wait.
//
// MaxPerHour and SendsInLastHour are retained for backwards compatibility with
// existing JSON consumers; prefer MaxPerWindow, SendsInWindow, and WindowMS
// when using non-hourly windows.
type ResendStatus struct {
	CanResend       bool       `json:"canResend"`
	CanResendAt     *time.Time `json:"canResendAt,omitempty"`
	RetryAfterSecs  *int64     `json:"retryAfterSecs,omitempty"`
	MaxPerHour      int        `json:"maxPerHour"`
	SendsInLastHour int        `json:"sendsInLastHour"`
	MaxPerWindow    int        `json:"maxPerWindow"`
	SendsInWindow   int        `json:"sendsInWindow"`
	WindowMS        int64      `json:"windowMs"`
	Message         string     `json:"message"`
}

// ThrottledError is returned when a resend request violates cooldown or quota.
type ThrottledError struct {
	Status ResendStatus
}

func (e ThrottledError) Error() string   { return e.Status.Message }
func (e ThrottledError) StatusCode() int { return http.StatusTooManyRequests }

// InvalidCooldownKeyError is returned when a rate-limit subject key is invalid.
type InvalidCooldownKeyError struct {
	Reason string
}

func (e InvalidCooldownKeyError) Error() string {
	return "authguard: invalid resend cooldown key: " + e.Reason
}
func (e InvalidCooldownKeyError) StatusCode() int { return http.StatusUnprocessableEntity }

// FormatResendMessage formats a human-readable wait message matching ZTS.
func FormatResendMessage(canResend bool, retryAfterSecs *int64, subject string) string {
	if subject == "" {
		subject = "verification email"
	}
	if canResend {
		return fmt.Sprintf("You can resend the %s now.", subject)
	}
	var waitSecs int64 = 1
	if retryAfterSecs != nil && *retryAfterSecs > 1 {
		waitSecs = *retryAfterSecs
	}
	if waitSecs < 60 {
		unit := "seconds"
		if waitSecs == 1 {
			unit = "second"
		}
		return fmt.Sprintf("Please wait %d %s before requesting another %s.", waitSecs, unit, subject)
	}
	waitMins := (waitSecs + 59) / 60
	unit := "minutes"
	if waitMins == 1 {
		unit = "minute"
	}
	return fmt.Sprintf("Please wait %d %s before requesting another %s.", waitMins, unit, subject)
}

// RecentSendTimestampsMS filters and sorts send timestamps (Unix milliseconds)
// within the active rolling window ending at nowMS.
func RecentSendTimestampsMS(timestampsMS []int64, nowMS int64, window time.Duration) []int64 {
	windowMS := window.Milliseconds()
	if windowMS < 1000 {
		windowMS = 1000
	}
	recent := make([]int64, 0, len(timestampsMS))
	for _, ts := range timestampsMS {
		if ts <= nowMS && (nowMS-ts) < windowMS {
			recent = append(recent, ts)
		}
	}
	slices.Sort(recent)
	return recent
}

// EvaluateResendStatus deterministically evaluates the cooldown and rolling
// hourly cap at nowMS (Unix milliseconds).
func EvaluateResendStatus(timestampsMS []int64, nowMS int64, cfg ResendCooldownConfig) ResendStatus {
	cfg = cfg.normalized()
	recent := RecentSendTimestampsMS(timestampsMS, nowMS, cfg.Window)
	retention := cfg.Window
	if cfg.Cooldown > retention {
		retention = cfg.Cooldown
	}
	retained := recent
	if retention > cfg.Window {
		retained = RecentSendTimestampsMS(timestampsMS, nowMS, retention)
	}
	cooldownMS := cfg.Cooldown.Milliseconds()
	windowMS := cfg.Window.Milliseconds()

	var blockedUntilMS int64
	hasBlock := false

	if len(retained) > 0 {
		blockedUntilMS = retained[len(retained)-1] + cooldownMS
		hasBlock = true
	}
	if len(recent) >= cfg.MaxPerWindow {
		// Enough sends must expire to bring the active count below the cap.
		hourlyUntil := recent[len(recent)-cfg.MaxPerWindow] + windowMS
		if !hasBlock || hourlyUntil > blockedUntilMS {
			blockedUntilMS = hourlyUntil
			hasBlock = true
		}
	}

	canResend := !hasBlock || nowMS >= blockedUntilMS
	var canResendAt *time.Time
	var retryAfterSecs *int64
	if !canResend {
		waitMS := max(int64(1), blockedUntilMS-nowMS)
		waitSecs := max(int64(1), (waitMS+999)/1000)
		t := time.UnixMilli(blockedUntilMS).UTC()
		canResendAt = &t
		retryAfterSecs = &waitSecs
	}

	return ResendStatus{
		CanResend:       canResend,
		CanResendAt:     canResendAt,
		RetryAfterSecs:  retryAfterSecs,
		MaxPerHour:      cfg.MaxPerWindow,
		SendsInLastHour: len(recent),
		MaxPerWindow:    cfg.MaxPerWindow,
		SendsInWindow:   len(recent),
		WindowMS:        windowMS,
		Message:         FormatResendMessage(canResend, retryAfterSecs, cfg.SubjectLabel),
	}
}

// ResendStore is an optional external persistence backend (e.g. Redis or DB)
// for ResendCooldown. Implementations must be safe for concurrent calls on
// distinct keys; ResendCooldown serializes concurrent operations on the same
// key within a single tracker instance.
type ResendStore interface {
	LoadTimestamps(ctx context.Context, storageKey string) ([]int64, error)
	SaveTimestamps(ctx context.Context, storageKey string, timestamps []int64, ttl time.Duration) error
	DeleteTimestamps(ctx context.Context, storageKey string) error
}

const defaultResendSweepThreshold = 256

type keyGate struct {
	ch   chan struct{}
	refs int
}

// ResendCooldown enforces a per-send cooldown and rolling window cap per key.
type ResendCooldown struct {
	cfg            ResendCooldownConfig
	store          ResendStore
	nowFn          func() time.Time
	mu             sync.Mutex
	mem            map[string][]int64
	sweepThreshold int
	lastSweepMS    int64
	hasLastSweep   bool
	gateMu         sync.Mutex
	gates          map[string]*keyGate
}

// NewResendCooldown constructs an in-memory ResendCooldown tracker.
func NewResendCooldown(cfg ResendCooldownConfig) *ResendCooldown {
	return &ResendCooldown{
		cfg:            cfg.normalized(),
		mem:            make(map[string][]int64),
		sweepThreshold: defaultResendSweepThreshold,
	}
}

// NewResendCooldownWithStore constructs a ResendCooldown backed by store.
func NewResendCooldownWithStore(cfg ResendCooldownConfig, store ResendStore) *ResendCooldown {
	return &ResendCooldown{
		cfg:            cfg.normalized(),
		store:          store,
		mem:            make(map[string][]int64),
		sweepThreshold: defaultResendSweepThreshold,
		gates:          make(map[string]*keyGate),
	}
}

func (rc *ResendCooldown) currentTime() time.Time {
	if rc.nowFn != nil {
		return rc.nowFn().UTC()
	}
	return time.Now().UTC()
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (rc *ResendCooldown) acquireKeyGate(ctx context.Context, storageKey string) (func(), error) {
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	rc.gateMu.Lock()
	if rc.gates == nil {
		rc.gates = make(map[string]*keyGate)
	}
	g := rc.gates[storageKey]
	if g == nil {
		g = &keyGate{ch: make(chan struct{}, 1)}
		g.ch <- struct{}{}
		rc.gates[storageKey] = g
	}
	g.refs++
	rc.gateMu.Unlock()

	releaseRef := func() {
		rc.gateMu.Lock()
		g.refs--
		if g.refs == 0 && rc.gates[storageKey] == g {
			delete(rc.gates, storageKey)
		}
		rc.gateMu.Unlock()
	}

	select {
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	case <-g.ch:
		if err := ctx.Err(); err != nil {
			g.ch <- struct{}{}
			releaseRef()
			return nil, err
		}
		return func() {
			g.ch <- struct{}{}
			releaseRef()
		}, nil
	}
}

// Config returns the normalized cooldown configuration.
func (rc *ResendCooldown) Config() ResendCooldownConfig { return rc.cfg }

// Status returns the current resend status for key.
func (rc *ResendCooldown) Status(ctx context.Context, key string) (ResendStatus, error) {
	return rc.status(ctx, key, time.Time{}, true)
}

// StatusAt returns the deterministic resend status for key at now.
func (rc *ResendCooldown) StatusAt(ctx context.Context, key string, now time.Time) (ResendStatus, error) {
	return rc.status(ctx, key, now, false)
}

func (rc *ResendCooldown) status(ctx context.Context, key string, now time.Time, useWallClock bool) (ResendStatus, error) {
	ctx = normalizeContext(ctx)
	storageKey, err := rc.storageKey(key)
	if err != nil {
		return ResendStatus{}, err
	}
	var nowMS int64
	if useWallClock {
		nowMS = rc.currentTime().UnixMilli()
	} else {
		nowMS = now.UnixMilli()
	}
	timestamps, err := rc.load(ctx, storageKey, nowMS)
	if err != nil {
		return ResendStatus{}, err
	}
	if useWallClock {
		nowMS = rc.currentTime().UnixMilli()
	}
	return evaluateForEnforcement(timestamps, nowMS, rc.cfg), nil
}

// Check verifies whether key may resend now, returning ThrottledError (429) if blocked.
func (rc *ResendCooldown) Check(ctx context.Context, key string) (ResendStatus, error) {
	status, err := rc.status(ctx, key, time.Time{}, true)
	if err != nil {
		return ResendStatus{}, err
	}
	if !status.CanResend {
		return status, ThrottledError{Status: status}
	}
	return status, nil
}

// CheckAt is the deterministic variant of Check.
func (rc *ResendCooldown) CheckAt(ctx context.Context, key string, now time.Time) (ResendStatus, error) {
	status, err := rc.StatusAt(ctx, key, now)
	if err != nil {
		return ResendStatus{}, err
	}
	if !status.CanResend {
		return status, ThrottledError{Status: status}
	}
	return status, nil
}

// RecordSend records a send timestamp for key and returns the updated status.
func (rc *ResendCooldown) RecordSend(ctx context.Context, key string) (ResendStatus, error) {
	return rc.recordSend(ctx, key, time.Time{}, true)
}

// RecordSendAt is the deterministic variant of RecordSend.
func (rc *ResendCooldown) RecordSendAt(ctx context.Context, key string, now time.Time) (ResendStatus, error) {
	return rc.recordSend(ctx, key, now, false)
}

func (rc *ResendCooldown) recordSend(ctx context.Context, key string, now time.Time, useWallClock bool) (ResendStatus, error) {
	ctx = normalizeContext(ctx)
	storageKey, err := rc.storageKey(key)
	if err != nil {
		return ResendStatus{}, err
	}
	if err := ctx.Err(); err != nil {
		return ResendStatus{}, err
	}

	if rc.store == nil {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return ResendStatus{}, err
		}
		if useWallClock {
			now = rc.currentTime()
		}
		nowMS := now.UnixMilli()
		rc.maybeSweepLocked(nowMS)
		next := retainTimestampsForWrite(rc.mem[storageKey], nowMS, rc.ttl())
		next = append(next, nowMS)
		slices.Sort(next)
		rc.mem[storageKey] = next
		return evaluateForEnforcement(next, nowMS, rc.cfg), nil
	}

	release, err := rc.acquireKeyGate(ctx, storageKey)
	if err != nil {
		return ResendStatus{}, err
	}
	defer release()

	existing, err := rc.store.LoadTimestamps(ctx, storageKey)
	if err != nil {
		return ResendStatus{}, err
	}
	if useWallClock {
		now = rc.currentTime()
	}
	nowMS := now.UnixMilli()
	next := retainTimestampsForWrite(existing, nowMS, rc.ttl())
	next = append(next, nowMS)
	slices.Sort(next)
	if err := rc.store.SaveTimestamps(ctx, storageKey, next, rc.ttl()); err != nil {
		return ResendStatus{}, err
	}
	return evaluateForEnforcement(next, nowMS, rc.cfg), nil
}

// CheckAndRecord atomically (within this tracker instance) checks whether key
// is allowed to resend and records the send if permitted. Returns ThrottledError
// without recording on block.
func (rc *ResendCooldown) CheckAndRecord(ctx context.Context, key string) (ResendStatus, error) {
	return rc.checkAndRecord(ctx, key, time.Time{}, true)
}

// CheckAndRecordAt is the deterministic variant of CheckAndRecord.
func (rc *ResendCooldown) CheckAndRecordAt(ctx context.Context, key string, now time.Time) (ResendStatus, error) {
	return rc.checkAndRecord(ctx, key, now, false)
}

func (rc *ResendCooldown) checkAndRecord(ctx context.Context, key string, now time.Time, useWallClock bool) (ResendStatus, error) {
	ctx = normalizeContext(ctx)
	storageKey, err := rc.storageKey(key)
	if err != nil {
		return ResendStatus{}, err
	}
	if err := ctx.Err(); err != nil {
		return ResendStatus{}, err
	}

	if rc.store == nil {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return ResendStatus{}, err
		}
		if useWallClock {
			now = rc.currentTime()
		}
		nowMS := now.UnixMilli()
		rc.maybeSweepLocked(nowMS)
		existing := rc.mem[storageKey]
		current := evaluateForEnforcement(existing, nowMS, rc.cfg)
		if !current.CanResend {
			return current, ThrottledError{Status: current}
		}
		next := retainTimestampsForWrite(existing, nowMS, rc.ttl())
		next = append(next, nowMS)
		slices.Sort(next)
		rc.mem[storageKey] = next
		return evaluateForEnforcement(next, nowMS, rc.cfg), nil
	}

	release, err := rc.acquireKeyGate(ctx, storageKey)
	if err != nil {
		return ResendStatus{}, err
	}
	defer release()

	existing, err := rc.store.LoadTimestamps(ctx, storageKey)
	if err != nil {
		return ResendStatus{}, err
	}
	if useWallClock {
		now = rc.currentTime()
	}
	nowMS := now.UnixMilli()
	current := evaluateForEnforcement(existing, nowMS, rc.cfg)
	if !current.CanResend {
		return current, ThrottledError{Status: current}
	}
	next := retainTimestampsForWrite(existing, nowMS, rc.ttl())
	next = append(next, nowMS)
	slices.Sort(next)
	if err := rc.store.SaveTimestamps(ctx, storageKey, next, rc.ttl()); err != nil {
		return ResendStatus{}, err
	}
	return evaluateForEnforcement(next, nowMS, rc.cfg), nil
}

// Reset clears recorded send history for key.
func (rc *ResendCooldown) Reset(ctx context.Context, key string) error {
	ctx = normalizeContext(ctx)
	storageKey, err := rc.storageKey(key)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if rc.store == nil {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		delete(rc.mem, storageKey)
		return nil
	}
	release, err := rc.acquireKeyGate(ctx, storageKey)
	if err != nil {
		return err
	}
	defer release()
	return rc.store.DeleteTimestamps(ctx, storageKey)
}

func (rc *ResendCooldown) storageKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || len(trimmed) > 256 {
		return "", InvalidCooldownKeyError{Reason: "key must be 1..=256 bytes"}
	}
	return rc.cfg.CachePrefix + trimmed, nil
}

func (rc *ResendCooldown) load(ctx context.Context, storageKey string, nowMS int64) ([]int64, error) {
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rc.store == nil {
		rc.mu.Lock()
		defer rc.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		src, ok := rc.mem[storageKey]
		if !ok {
			return nil, nil
		}
		if !hasActiveTimestamp(src, nowMS, rc.ttl()) {
			delete(rc.mem, storageKey)
			return nil, nil
		}
		out := make([]int64, len(src))
		copy(out, src)
		return out, nil
	}
	release, err := rc.acquireKeyGate(ctx, storageKey)
	if err != nil {
		return nil, err
	}
	defer release()
	return rc.store.LoadTimestamps(ctx, storageKey)
}

func (rc *ResendCooldown) maybeSweepLocked(nowMS int64) {
	if rc.sweepThreshold < defaultResendSweepThreshold {
		rc.sweepThreshold = defaultResendSweepThreshold
	}
	ttlMS := rc.ttl().Milliseconds()
	if ttlMS < 1000 {
		ttlMS = 1000
	}
	if !rc.hasLastSweep {
		rc.lastSweepMS = nowMS
		rc.hasLastSweep = true
	} else if nowMS < rc.lastSweepMS {
		rc.lastSweepMS = nowMS
	}
	timeDue := len(rc.mem) > 0 && (nowMS-rc.lastSweepMS) >= ttlMS
	if len(rc.mem) < rc.sweepThreshold && !timeDue {
		return
	}
	ttl := rc.ttl()
	for k, ts := range rc.mem {
		if !hasActiveTimestamp(ts, nowMS, ttl) {
			delete(rc.mem, k)
		}
	}
	rc.lastSweepMS = nowMS
	rc.sweepThreshold = max(defaultResendSweepThreshold, len(rc.mem)*2)
}

func hasActiveTimestamp(timestampsMS []int64, nowMS int64, retention time.Duration) bool {
	retMS := retention.Milliseconds()
	if retMS < 1000 {
		retMS = 1000
	}
	for _, ts := range timestampsMS {
		if ts > nowMS || (nowMS-ts) < retMS {
			return true
		}
	}
	return false
}

func retainTimestampsForWrite(timestampsMS []int64, nowMS int64, retention time.Duration) []int64 {
	retMS := retention.Milliseconds()
	if retMS < 1000 {
		retMS = 1000
	}
	out := make([]int64, 0, len(timestampsMS)+1)
	for _, ts := range timestampsMS {
		if ts > nowMS || (nowMS-ts) < retMS {
			out = append(out, ts)
		}
	}
	return out
}

// evaluateForEnforcement fails closed if stored timestamps are ahead of nowMS
// (e.g. out-of-order timestamps or backward clock adjustments) so newer sends
// cannot be discarded to bypass cooldowns.
func evaluateForEnforcement(timestampsMS []int64, nowMS int64, cfg ResendCooldownConfig) ResendStatus {
	cfg = cfg.normalized()
	status := EvaluateResendStatus(timestampsMS, nowMS, cfg)

	var maxFutureTS int64
	hasFuture := false
	for _, ts := range timestampsMS {
		if ts > nowMS && (!hasFuture || ts > maxFutureTS) {
			maxFutureTS = ts
			hasFuture = true
		}
	}
	if !hasFuture {
		return status
	}

	futureBlockedUntil := maxFutureTS + cfg.Cooldown.Milliseconds()
	// At the latest stored send, all future sends are visible to the
	// rolling-window calculation. Its deadline may exceed the cooldown.
	projected := EvaluateResendStatus(timestampsMS, maxFutureTS, cfg)
	if projected.CanResendAt != nil {
		futureBlockedUntil = max(futureBlockedUntil, projected.CanResendAt.UnixMilli())
	}
	if !status.CanResend && status.CanResendAt != nil && status.CanResendAt.UnixMilli() >= futureBlockedUntil {
		return status
	}
	waitMS := max(int64(1), futureBlockedUntil-nowMS)
	waitSecs := max(int64(1), (waitMS+999)/1000)
	t := time.UnixMilli(futureBlockedUntil).UTC()
	status.CanResend = false
	status.CanResendAt = &t
	status.RetryAfterSecs = &waitSecs
	status.Message = FormatResendMessage(false, &waitSecs, cfg.SubjectLabel)
	return status
}

func (rc *ResendCooldown) ttl() time.Duration {
	if rc.cfg.Cooldown > rc.cfg.Window {
		return rc.cfg.Cooldown
	}
	return rc.cfg.Window
}
