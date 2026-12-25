package bundle

import (
	"encoding/json"
	"math"
	"os"
	"sync"
	"time"
)

// What a lease's on_lease_expired may say (spec/PROTOCOL-GATEWAY.md, Leases). Anything else counts as Deny.
const (
	LeaseKeep = "keep"
	LeaseAsk  = "ask"
	LeaseDeny = "deny"
)

// Lease counts how long it's been since the last bundle was accepted, on a clock that can't be set back: monotonic
// while the process runs, kept on disk at Path, and after a restart the wall-clock time it was down is added (never
// less than zero). It's safe for concurrent use.
type Lease struct {
	Path string
	// Wall and Mono are the clocks; nil for the real ones. Mono must never go back (time.Since a fixed start).
	Wall func() float64
	Mono func() time.Duration

	mu      sync.Mutex
	elapsed float64       // seconds since the last bundle, as of mono
	mono    time.Duration // the monotonic reading elapsed was taken at
	saved   time.Duration // when elapsed was last written
}

var monoStart = time.Now()

func (l *Lease) wall() float64 {
	if l.Wall != nil {
		return l.Wall()
	}
	return float64(time.Now().UnixNano()) / 1e9
}

func (l *Lease) monoNow() time.Duration {
	if l.Mono != nil {
		return l.Mono()
	}
	return time.Since(monoStart)
}

type leaseFile struct {
	ElapsedS float64 `json:"elapsed_s"`
	WallAt   float64 `json:"wall_at"`
}

// Open reads the count kept on disk, adding the time the process was down. With none, it counts from issuedAt (the
// bundle's), or from now if that's unknown.
func (l *Lease) Open(issuedAt float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.wall()
	var f leaseFile
	if raw, err := os.ReadFile(l.Path); err == nil && json.Unmarshal(raw, &f) == nil && f.ElapsedS >= 0 && !math.IsInf(f.ElapsedS, 0) {
		l.elapsed = f.ElapsedS + math.Max(0, now-f.WallAt) // a clock set back adds nothing
	} else if issuedAt > 0 {
		l.elapsed = math.Max(0, now-issuedAt)
	}
	l.mono = l.monoNow()
	l.save()
}

// Renew starts the count again: a bundle was just accepted.
func (l *Lease) Renew() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.elapsed, l.mono = 0, l.monoNow()
	l.save()
}

// Elapsed is the seconds since the last bundle was accepted. It writes the count to disk at most every 10 seconds.
func (l *Lease) Elapsed() float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.monoNow()
	l.elapsed += (now - l.mono).Seconds()
	l.mono = now
	if now-l.saved >= 10*time.Second {
		l.save()
	}
	return l.elapsed
}

// save writes the count; a failure only means a restart counts from the last one written (or from issued_at).
func (l *Lease) save() {
	l.saved = l.mono
	if l.Path == "" {
		return
	}
	raw, _ := json.Marshal(leaseFile{ElapsedS: l.elapsed, WallAt: l.wall()})
	writeAtomic(l.Path, raw)
}

// LeaseState is a bundle's lease as of now, for deciding and for health.
type LeaseState struct {
	LeaseS     float64 `json:"lease_s"`
	OnExpired  string  `json:"on_expired"`
	IssuedAt   float64 `json:"issued_at"`
	RemainingS float64 `json:"remaining_s"`
	Expired    bool    `json:"expired"`
}

// State is b's lease now, or nil if it has none (or l is nil: nothing expires).
func (l *Lease) State(b *Bundle) *LeaseState {
	if l == nil || b == nil || b.LeaseS <= 0 {
		return nil
	}
	on := b.OnLeaseExpired
	if on != LeaseKeep && on != LeaseAsk {
		on = LeaseDeny // unknown counts as the strictest
	}
	left := b.LeaseS - l.Elapsed()
	return &LeaseState{LeaseS: b.LeaseS, OnExpired: on, IssuedAt: b.IssuedAt, RemainingS: math.Round(math.Max(0, left)), Expired: left <= 0}
}

// Enforced says whether the lease has run out with ask or deny: safe mode.
func (s *LeaseState) Enforced() bool { return s != nil && s.Expired && s.OnExpired != LeaseKeep }
