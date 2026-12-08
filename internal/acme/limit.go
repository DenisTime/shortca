package acme

import (
	"math"
	"sync"
	"time"
)

// bucket is a token bucket: up to perMinute tokens, refilled continuously
// at perMinute a minute. It starts full.
type bucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

// take spends a token if there is one; otherwise it says how long until
// there will be.
func (b *bucket) take(now time.Time, perMinute int) (bool, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rate := float64(perMinute)
	if b.last.IsZero() {
		b.tokens = rate
	} else if d := now.Sub(b.last); d > 0 {
		b.tokens = math.Min(rate, b.tokens+d.Minutes()*rate)
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / rate * float64(time.Minute))
}
