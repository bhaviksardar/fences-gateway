package mcp

import (
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/bhaviksardar/fences-gateway/internal/engine"
	"github.com/bhaviksardar/fences-gateway/pkg/bundle"
	"github.com/bhaviksardar/fences-gateway/pkg/queue"
)

// No rules yet (no bundle: a first start, the platform unreachable): every request refused, keys and signed-in
// agents alike, on both paths: nothing is ever allowed without rules
func TestNoRulesYetRefusesEverything(t *testing.T) {
	q, _ := queue.Open(filepath.Join(t.TempDir(), "q.db"), 0)
	t.Cleanup(func() { q.Close() })
	store := &bundle.Store{Path: filepath.Join(t.TempDir(), "bundle.json"), GatewayID: "gw_1"}
	store.MarkSynced()
	billingURL, billing, _ := recorded(t, "billing", map[string]string{"refund_customer": "Refunds"})
	g := &Gateway{Engine: &engine.Engine{Store: store, Queue: q, Version: "test"}, PublicURL: "https://gw.example.test", AuthServer: "https://fences.example.test",
		Upstreams: map[string]Upstream{"billing": {URL: billingURL}}}
	ts := httptest.NewServer(g.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(g.Close)
	for _, path := range []string{"/mcp", "/mcp/billing"} {
		for _, tok := range []string{"tok-bot", "tok-oauth"} {
			if _, err := connect(t, ts.URL+path, tok); err == nil {
				t.Fatalf("%s with %s: let in without rules", path, tok)
			}
		}
	}
	if calls, _ := billing.snapshot(); len(calls) != 0 {
		t.Fatalf("the upstream was called: %v", calls)
	}
}
