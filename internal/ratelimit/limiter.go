// Package ratelimit implements an in-process token bucket.
//
// Scope: a single authsvc instance. Counters are intentionally not shared
// between replicas; see docs/design.md ("限流"). Redis or a gateway limiter is
// the documented upgrade path once more than one instance runs.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter is a keyed token bucket: capacity tokens per window, refilled
// continuously. A zero or negative capacity disables limiting, which is handy
// in tests and for endpoints that should not be throttled.
type Limiter struct {
	mu       sync.Mutex
	buckets  map[string]*bucket
	capacity float64
	rate     float64 // tokens per second
	now      func() time.Time
	ops      uint64
}

type bucket struct {
	tokens float64
	seen   time.Time
}

// New builds a limiter allowing capacity events per window.
func New(capacity int, window time.Duration) *Limiter {
	l := &Limiter{
		buckets:  make(map[string]*bucket),
		capacity: float64(capacity),
		now:      time.Now,
	}
	if capacity > 0 && window > 0 {
		l.rate = float64(capacity) / window.Seconds()
	}
	return l
}

// SetClock replaces the time source. Tests use it for deterministic refills.
func (l *Limiter) SetClock(now func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = now
}

// Allow consumes one token for key. When denied it returns how long the caller
// should wait before retrying (suitable for a Retry-After header).
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	if l == nil || l.capacity <= 0 || l.rate <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.capacity, seen: now}
		l.buckets[key] = b
	} else {
		elapsed := now.Sub(b.seen).Seconds()
		if elapsed > 0 {
			b.tokens = minFloat(l.capacity, b.tokens+elapsed*l.rate)
			b.seen = now
		}
	}
	l.ops++
	if l.ops%1024 == 0 {
		l.pruneLocked(now)
	}
	if b.tokens < 1 {
		wait := (1 - b.tokens) / l.rate
		return false, time.Duration(wait * float64(time.Second))
	}
	b.tokens--
	return true, 0
}

// Reset forgets the counter for key, e.g. after a successful login.
func (l *Limiter) Reset(key string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
}

// Len reports the number of tracked keys (tests, metrics).
func (l *Limiter) Len() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// pruneLocked drops buckets that have been untouched long enough to refill
// completely. Tokens are only replenished on Allow, so requiring b.tokens to
// already equal capacity would leak partially consumed buckets forever and
// let an attacker rotating source addresses grow the map without bound.
func (l *Limiter) pruneLocked(now time.Time) {
	idle := l.capacity / l.rate * 2
	for k, b := range l.buckets {
		if now.Sub(b.seen).Seconds() >= idle {
			delete(l.buckets, k)
		}
	}
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
