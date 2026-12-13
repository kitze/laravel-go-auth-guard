package authguard

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type blockingResendStore struct {
	mu          sync.Mutex
	data        map[string][]int64
	keyA        string
	loadStarted chan struct{}
	releaseLoad chan struct{}
	onLoad      func(storageKey string)
}

func (s *blockingResendStore) LoadTimestamps(ctx context.Context, storageKey string) ([]int64, error) {
	if s.onLoad != nil {
		s.onLoad(storageKey)
	}
	if storageKey == s.keyA && s.loadStarted != nil {
		select {
		case <-s.loadStarted:
		default:
			close(s.loadStarted)
		}
		select {
		case <-s.releaseLoad:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.data[storageKey]
	out := make([]int64, len(src))
	copy(out, src)
	return out, nil
}

func (s *blockingResendStore) SaveTimestamps(_ context.Context, storageKey string, timestamps []int64, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil {
		s.data = make(map[string][]int64)
	}
	cp := make([]int64, len(timestamps))
	copy(cp, timestamps)
	s.data[storageKey] = cp
	return nil
}

func (s *blockingResendStore) DeleteTimestamps(_ context.Context, storageKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, storageKey)
	return nil
}

func TestResendCooldownExternalStorePerKeyConcurrency(t *testing.T) {
	t.Parallel()

	cfg := DefaultResendCooldownConfig()
	store := &blockingResendStore{
		data:        make(map[string][]int64),
		keyA:        cfg.CachePrefix + "user-a",
		loadStarted: make(chan struct{}),
		releaseLoad: make(chan struct{}),
	}
	rc := NewResendCooldownWithStore(cfg, store)

	doneA := make(chan error, 1)
	go func() {
		_, err := rc.CheckAndRecord(context.Background(), "user-a")
		doneA <- err
	}()

	// Wait until user-a is inside LoadTimestamps holding its key gate.
	<-store.loadStarted

	// Operation on unrelated key user-b must complete while user-a is blocked.
	doneB := make(chan error, 1)
	go func() {
		_, err := rc.CheckAndRecord(context.Background(), "user-b")
		doneB <- err
	}()

	select {
	case err := <-doneB:
		if err != nil {
			t.Fatalf("user-b CheckAndRecord failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(store.releaseLoad)
		t.Fatal("user-b operation was blocked by unrelated user-a store operation")
	}

	close(store.releaseLoad)
	if err := <-doneA; err != nil {
		t.Fatalf("user-a CheckAndRecord failed: %v", err)
	}
}

func TestResendCooldownContextCancelsWaitingOnSameKeyGate(t *testing.T) {
	t.Parallel()

	cfg := DefaultResendCooldownConfig()
	store := &blockingResendStore{
		data:        make(map[string][]int64),
		keyA:        cfg.CachePrefix + "user-a",
		loadStarted: make(chan struct{}),
		releaseLoad: make(chan struct{}),
	}
	rc := NewResendCooldownWithStore(cfg, store)

	doneA := make(chan error, 1)
	go func() {
		_, err := rc.CheckAndRecord(context.Background(), "user-a")
		doneA <- err
	}()
	<-store.loadStarted

	waitCtx, cancel := context.WithCancel(context.Background())
	waitDone := make(chan error, 1)
	go func() {
		_, err := rc.Status(waitCtx, "user-a")
		waitDone <- err
	}()

	// Give the waiter a moment to block on the gate, then cancel it while user-a is still held.
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-waitDone:
		if !errors.Is(err, context.Canceled) {
			close(store.releaseLoad)
			t.Fatalf("waiting Status error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		close(store.releaseLoad)
		t.Fatal("canceled waiter did not return while key gate was held")
	}

	// Also verify Reset, RecordSend, CheckAndRecord respect pre-canceled contexts.
	if err := rc.Reset(waitCtx, "user-a"); !errors.Is(err, context.Canceled) {
		close(store.releaseLoad)
		t.Fatalf("Reset with canceled ctx = %v, want context.Canceled", err)
	}
	if _, err := rc.RecordSend(waitCtx, "user-a"); !errors.Is(err, context.Canceled) {
		close(store.releaseLoad)
		t.Fatalf("RecordSend with canceled ctx = %v, want context.Canceled", err)
	}
	if _, err := rc.CheckAndRecord(waitCtx, "user-a"); !errors.Is(err, context.Canceled) {
		close(store.releaseLoad)
		t.Fatalf("CheckAndRecord with canceled ctx = %v, want context.Canceled", err)
	}

	close(store.releaseLoad)
	if err := <-doneA; err != nil {
		t.Fatalf("initial CheckAndRecord failed: %v", err)
	}

	// Gate map must be cleaned up when no goroutines remain.
	rc.gateMu.Lock()
	remainingGates := len(rc.gates)
	rc.gateMu.Unlock()
	if remainingGates != 0 {
		t.Fatalf("remaining gates = %d, want 0", remainingGates)
	}
}

func TestResendCooldownLiveStatusRefreshesClockAfterLoad(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	current := base.Add(59 * time.Second) // 1s before 60s cooldown expires

	cfg := DefaultResendCooldownConfig()
	store := &blockingResendStore{
		data: map[string][]int64{
			cfg.CachePrefix + "user-clock": {base.UnixMilli()},
		},
		onLoad: func(_ string) {
			// Simulate load delay pushing wall clock past cooldown expiration (+62s).
			mu.Lock()
			current = base.Add(62 * time.Second)
			mu.Unlock()
		},
	}

	rc := NewResendCooldownWithStore(cfg, store)
	rc.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return current
	}

	// Live Status must reflect the completion-time clock (+62s -> CanResend == true).
	st, err := rc.Status(context.Background(), "user-clock")
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if !st.CanResend {
		t.Fatalf("live Status should allow resend after load moved clock past cooldown, got %+v", st)
	}

	// Reset clock to +59s and verify live Check also refreshes clock after load.
	mu.Lock()
	current = base.Add(59 * time.Second)
	mu.Unlock()
	st, err = rc.Check(context.Background(), "user-clock")
	if err != nil || !st.CanResend {
		t.Fatalf("live Check should allow resend after load moved clock past cooldown, got (%+v, %v)", st, err)
	}

	// Deterministic StatusAt must still evaluate at its explicit timestamp (+59s -> blocked).
	atSt, err := rc.StatusAt(context.Background(), "user-clock", base.Add(59*time.Second))
	if err != nil {
		t.Fatalf("StatusAt failed: %v", err)
	}
	if atSt.CanResend {
		t.Fatalf("StatusAt(+59s) unexpectedly allowed resend: %+v", atSt)
	}
}

func TestResendCooldownTimeBasedSweepReclaimsExpiredEntries(t *testing.T) {
	t.Parallel()

	cfg := ResendCooldownConfig{
		Cooldown:     10 * time.Second,
		Window:       60 * time.Second,
		MaxPerWindow: 5,
	}
	rc := NewResendCooldown(cfg)
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// Insert 400 simultaneously active entries so sweepThreshold rises to 512.
	for i := range 400 {
		if _, err := rc.RecordSendAt(context.Background(), fmt.Sprintf("burst-%d", i), base); err != nil {
			t.Fatalf("RecordSendAt burst-%d failed: %v", i, err)
		}
	}

	rc.mu.Lock()
	beforeLen := len(rc.mem)
	beforeThresh := rc.sweepThreshold
	rc.mu.Unlock()
	if beforeLen != 400 {
		t.Fatalf("len(mem) = %d, want 400", beforeLen)
	}
	if beforeThresh < 512 {
		t.Fatalf("expected adaptive sweepThreshold >= 512, got %d", beforeThresh)
	}

	// Advance past retention TTL and write only to a single stable key.
	// Even though len(mem) < sweepThreshold, time-based sweep must reclaim all 400 expired entries.
	if _, err := rc.RecordSendAt(context.Background(), "stable-key", base.Add(65*time.Second)); err != nil {
		t.Fatalf("RecordSendAt stable-key failed: %v", err)
	}

	rc.mu.Lock()
	afterLen := len(rc.mem)
	rc.mu.Unlock()
	if afterLen != 1 {
		t.Fatalf("len(mem) after TTL sweep = %d, want 1", afterLen)
	}
}
