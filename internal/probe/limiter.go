package probe

import (
	"context"
	"sync"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/scope"
)

type limiter struct {
	mu         sync.Mutex
	interval   time.Duration
	nextGlobal time.Time
	nextHost   map[string]time.Time
	total      int
	maxTotal   int
	perHost    map[string]int
	maxPerHost int
}

func newLimiter(limits scope.Limits) *limiter {
	interval := time.Duration(float64(time.Second) / limits.RequestsPerSecond)
	if interval <= 0 {
		interval = time.Microsecond
	}
	return &limiter{
		interval:   interval,
		nextHost:   map[string]time.Time{},
		perHost:    map[string]int{},
		maxTotal:   limits.MaxTotalRequests,
		maxPerHost: limits.MaxRequestsPerHost,
	}
}

// acquire waits for both the global and per-host pacing slot and reserves one
// request from the global/per-host budgets. It returns a non-empty reason when
// a budget is exhausted.
func (l *limiter) acquire(ctx context.Context, host string) (reason string, err error) {
	l.mu.Lock()
	if l.total >= l.maxTotal {
		l.mu.Unlock()
		return "max_total_requests reached", nil
	}
	if l.perHost[host] >= l.maxPerHost {
		l.mu.Unlock()
		return "max_requests_per_host reached", nil
	}
	now := time.Now()
	start := now
	if l.nextGlobal.After(start) {
		start = l.nextGlobal
	}
	if nh := l.nextHost[host]; nh.After(start) {
		start = nh
	}
	l.nextGlobal = start.Add(l.interval)
	l.nextHost[host] = start.Add(l.interval)
	l.total++
	l.perHost[host]++
	l.mu.Unlock()

	if delay := time.Until(start); delay > 0 {
		t := time.NewTimer(delay)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-t.C:
		}
	}
	return "", nil
}
