package bundle

import (
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// A fake device: a wall clock that can be set anywhere, and a monotonic one that only moves forward.
type clocks struct{ wall, mono float64 }

func (c *clocks) lease(path string) *Lease {
	return &Lease{Path: path, Wall: func() float64 { return c.wall }, Mono: func() time.Duration { return time.Duration(c.mono * float64(time.Second)) }}
}

func (c *clocks) pass(s float64) { c.wall += s; c.mono += s }

func leased(version int, issuedAt float64, on string) string {
	return fmt.Sprintf(`{"version":%d,"gateway_id":"gw_1","issued_at":%v,"agents":{},"policy":%s,"lease_s":86400,"on_lease_expired":%q}`,
		version, issuedAt, okPolicy, on)
}

// Network cut, the lease running out, the clock set back, a restart while expired, and a reconnect.
func TestLease(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	c := &clocks{wall: 1_800_000_000, mono: 5}
	open := func() *Store {
		s := &Store{Path: filepath.Join(dir, "bundle.json"), Keys: map[string]ed25519.PublicKey{"k1": pub}, GatewayID: "gw_1", Lease: c.lease(filepath.Join(dir, "lease.json"))}
		if err := s.Load(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	if err := s.Apply(sign(t, priv, "k1", leased(1, c.wall, "deny"))); err != nil {
		t.Fatal(err)
	}
	if st := s.LeaseState(); st == nil || st.Expired || st.RemainingS != 86400 || st.OnExpired != "deny" {
		t.Fatalf("fresh: %+v", st)
	}

	// Network cut: an hour short of the lease, still enforcing; past it, safe mode
	c.pass(85000)
	if st := s.LeaseState(); st.Enforced() || st.RemainingS != 1400 {
		t.Fatalf("before the end: %+v", st)
	}
	// The clock set back two days: the lease still runs out on time, by the monotonic clock
	c.wall -= 2 * 86400
	c.pass(1500)
	if st := s.LeaseState(); !st.Enforced() {
		t.Fatalf("clock set back, past the lease: %+v", st)
	}

	// A restart while expired: still expired; the wall clock moving back while it was down adds nothing, but takes nothing either
	s.Lease.Elapsed() // written
	s.Lease.mu.Lock()
	s.Lease.save()
	s.Lease.mu.Unlock()
	c.mono = 1 // a new process
	s = open()
	if st := s.LeaseState(); !st.Enforced() {
		t.Fatalf("after a restart: %+v", st)
	}

	// Reconnect: a successful sync with no bundle changes nothing; a renewal (same version, later issued_at) ends it
	if err := s.Apply(sign(t, priv, "k1", leased(1, 1_800_000_000, "deny"))); err == nil {
		t.Fatal("the same bundle again isn't a renewal")
	}
	if !s.LeaseState().Enforced() {
		t.Fatal("still expired")
	}
	if err := s.Apply(sign(t, priv, "k1", leased(1, 1_800_000_000+200_000, "deny"))); err != nil {
		t.Fatalf("renewal: %v", err)
	}
	if st := s.LeaseState(); st.Enforced() || st.RemainingS != 86400 {
		t.Fatalf("renewed: %+v", st)
	}

	// Unknown on_lease_expired counts as deny; keep never enforces; no lease_s, no lease
	c.pass(90000)
	for on, enforced := range map[string]bool{"quarantine": true, "keep": false, "ask": true} {
		if err := s.Apply(sign(t, priv, "k1", leased(int(s.Current().Version)+1, c.wall, on))); err != nil {
			t.Fatal(err)
		}
		c.pass(90000)
		if st := s.LeaseState(); st.Enforced() != enforced || (on == "quarantine" && st.OnExpired != "deny") {
			t.Fatalf("%s: %+v", on, st)
		}
	}
	if err := s.Apply(sign(t, priv, "k1", payload(9, "gw_1", okPolicy))); err != nil || s.LeaseState() != nil {
		t.Fatalf("no lease: %v %+v", err, s.LeaseState())
	}
}

// No count on disk (an upgrade, or a deleted file): counted from the bundle's issued_at, not from zero.
func TestLeaseWithoutCount(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	c := &clocks{wall: 1_800_000_000}
	s := &Store{Path: filepath.Join(dir, "bundle.json"), Keys: map[string]ed25519.PublicKey{"k1": pub}, GatewayID: "gw_1"}
	if err := s.Apply(sign(t, priv, "k1", leased(1, c.wall-90000, "deny"))); err != nil {
		t.Fatal(err)
	}
	s = &Store{Path: s.Path, Keys: s.Keys, GatewayID: "gw_1", Lease: c.lease(filepath.Join(dir, "lease.json"))}
	s.Load()
	if !s.LeaseState().Enforced() {
		t.Fatalf("issued 25 hours ago: %+v", s.LeaseState())
	}
}
