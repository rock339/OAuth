package ratelimit

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newLimiter(t *testing.T, capacity int, window time.Duration) (*Limiter, *fakeClock) {
	t.Helper()
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	l := New(capacity, window)
	l.SetClock(clock.Now)
	return l, clock
}

func TestAllowConsumesCapacity(t *testing.T) {
	t.Parallel()

	l, _ := newLimiter(t, 2, time.Minute)
	for i := 0; i < 2; i++ {
		if ok, _ := l.Allow("k"); !ok {
			t.Fatalf("request %d should be allowed", i+1)
		}
	}
	ok, retry := l.Allow("k")
	if ok {
		t.Fatal("third request within the window must be denied")
	}
	if retry <= 0 || retry > time.Minute {
		t.Fatalf("retry-after out of range: %v", retry)
	}
}

func TestRefillOverTime(t *testing.T) {
	t.Parallel()

	l, clock := newLimiter(t, 2, time.Minute)
	if ok, _ := l.Allow("k"); !ok {
		t.Fatal("first request should pass")
	}
	if ok, _ := l.Allow("k"); !ok {
		t.Fatal("second request should pass")
	}
	if ok, _ := l.Allow("k"); ok {
		t.Fatal("third request should be denied")
	}

	clock.Advance(30 * time.Second) // half a window -> one token back
	if ok, _ := l.Allow("k"); !ok {
		t.Fatal("one token should have refilled after half a window")
	}
	if ok, _ := l.Allow("k"); ok {
		t.Fatal("bucket should be empty again")
	}
}

func TestKeysAreIndependent(t *testing.T) {
	t.Parallel()

	l, _ := newLimiter(t, 1, time.Minute)
	if ok, _ := l.Allow("ip:1.1.1.1"); !ok {
		t.Fatal("first key should pass")
	}
	if ok, _ := l.Allow("ip:2.2.2.2"); !ok {
		t.Fatal("a different key must have its own bucket")
	}
}

func TestResetReturnsTokens(t *testing.T) {
	t.Parallel()

	l, _ := newLimiter(t, 1, time.Minute)
	if ok, _ := l.Allow("acct:a@b.c"); !ok {
		t.Fatal("first request should pass")
	}
	if ok, _ := l.Allow("acct:a@b.c"); ok {
		t.Fatal("second request should be limited")
	}
	l.Reset("acct:a@b.c")
	if ok, _ := l.Allow("acct:a@b.c"); !ok {
		t.Fatal("reset should restore a full bucket")
	}
}

func TestPartiallyConsumedIdleBucketsArePruned(t *testing.T) {
	t.Parallel()

	l, clock := newLimiter(t, 20, time.Minute)
	for i := 0; i < 200; i++ {
		key := fmt.Sprintf("ip:198.51.100.%d", i)
		if ok, _ := l.Allow(key); !ok {
			t.Fatalf("first request for %s should pass", key)
		}
	}
	if got := l.Len(); got != 200 {
		t.Fatalf("tracked buckets = %d, want 200", got)
	}

	// Two full windows exceed the prune idle threshold. Buckets are still only
	// partially consumed, so the old pruning condition retained them forever.
	clock.Advance(3 * time.Minute)
	l.mu.Lock()
	l.ops = 1023 // force the next Allow to run periodic pruning
	l.mu.Unlock()
	l.Allow("prune-trigger")
	if got := l.Len(); got != 1 {
		t.Fatalf("tracked buckets after pruning = %d, want only the active trigger key", got)
	}
}

func TestDisabledLimiterAlwaysAllows(t *testing.T) {
	t.Parallel()

	l := New(0, time.Minute)
	for i := 0; i < 100; i++ {
		if ok, _ := l.Allow("k"); !ok {
			t.Fatal("disabled limiter must not deny")
		}
	}
	var nilLimiter *Limiter
	if ok, _ := nilLimiter.Allow("k"); !ok {
		t.Fatal("nil limiter must not deny")
	}
}
