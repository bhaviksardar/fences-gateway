package notice

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	gosync "sync"
	"testing"
	"time"

	"github.com/bhaviksardar/fences-gateway/pkg/bundle"
)

func signed(priv ed25519.PrivateKey, n map[string]any) []byte {
	payload, _ := json.Marshal(n)
	raw, _ := json.Marshal(bundle.Envelope{KeyID: "k1", Payload: base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))})
	return raw
}

func quarantine(id, agent, group string, expires float64) map[string]any {
	return map[string]any{"type": Type, "id": id, "agent": agent, "group": group, "issued_at": now(), "expires_at": expires}
}

// Forged, replayed, expired, for another group or not a notice at all: refused or ignored, nothing applied twice.
func TestReceive(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, forger, _ := ed25519.GenerateKey(nil)
	var applied []string
	r := &Relay{Path: filepath.Join(t.TempDir(), "n.json"), Keys: map[string]ed25519.PublicKey{"k1": pub},
		Group: func() string { return "grp" }, Apply: func(n *Notice) { applied = append(applied, n.Agent) }}
	later := now() + 3600
	for name, raw := range map[string][]byte{
		"forged":        signed(forger, quarantine("q1", "bot", "grp", later)),
		"expired":       signed(priv, quarantine("q2", "bot", "grp", now()-1)),
		"another group": signed(priv, quarantine("q3", "bot", "other", later)),
		"not a notice":  signed(priv, map[string]any{"type": "release", "id": "q4", "agent": "bot", "group": "grp", "expires_at": later}),
		"not json":      []byte("nope"),
	} {
		if _, _, err := r.Receive(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := signed(priv, quarantine("q5", "bot", "grp", later))
	if _, isNew, err := r.Receive(good); err != nil || !isNew {
		t.Fatalf("good: %v", err)
	}
	if _, isNew, err := r.Receive(good); err != nil || isNew {
		t.Fatalf("a replay is ignored: new %v, %v", isNew, err)
	}
	if fmt.Sprint(applied) != "[bot]" {
		t.Fatalf("applied %v", applied)
	}
	// No bundle yet, no group: nothing is accepted
	r2 := &Relay{Keys: r.Keys, Group: func() string { return "" }, Apply: func(*Notice) {}}
	if _, _, err := r2.Receive(good); err == nil {
		t.Error("without a group of its own, a node takes no notices")
	}
	// After a restart: kept, checked again, applied again
	applied = nil
	r3 := &Relay{Path: r.Path, Keys: r.Keys, Group: r.Group, Apply: r.Apply}
	r3.Load()
	if fmt.Sprint(applied) != "[bot]" {
		t.Fatalf("after a restart: %v", applied)
	}
}

// Three nodes of a group over mutual TLS. A notice that reached one reaches the others, passed on once each; one cut
// off (a split network) gets it when it rejoins; a node without the group's CA can't send one in.
func TestRelay(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	ca, caKey := newCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	type node struct {
		relay *Relay
		srv   *httptest.Server
		down  *gosync.Mutex
		cut   bool
		mu    gosync.Mutex
		got   []string
		hits  int
	}
	nodes := make([]*node, 3)
	for i := range nodes {
		n := &node{down: &gosync.Mutex{}}
		cert := leaf(t, ca, caKey)
		conf := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, RootCAs: pool, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
		n.relay = &Relay{Path: filepath.Join(t.TempDir(), "n.json"), Keys: map[string]ed25519.PublicKey{"k1": pub}, Group: func() string { return "grp" },
			Apply: func(x *Notice) { n.mu.Lock(); n.got = append(n.got, x.ID); n.mu.Unlock() }, Every: 50 * time.Millisecond,
			Client: &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: conf}}}
		h := n.relay.Handler()
		n.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n.mu.Lock()
			cut := n.cut
			n.hits++
			n.mu.Unlock()
			if cut { // a split network: the connection drops
				if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
					c.Close()
				}
				return
			}
			h.ServeHTTP(w, r)
		}))
		n.srv.TLS = conf
		n.srv.StartTLS()
		defer n.srv.Close()
		nodes[i] = n
	}
	for i, n := range nodes {
		for j, p := range nodes {
			if i != j {
				n.relay.Peers = append(n.relay.Peers, p.srv.URL)
			}
		}
	}
	nodes[2].mu.Lock()
	nodes[2].cut = true // node 2 is cut off from the others
	nodes[2].mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, n := range nodes {
		go n.relay.Run(ctx)
	}
	got := func(n *node) []string { n.mu.Lock(); defer n.mu.Unlock(); return append([]string(nil), n.got...) }

	if _, _, err := nodes[0].relay.Receive(signed(priv, quarantine("q1", "bot", "grp", now()+3600))); err != nil {
		t.Fatal(err)
	}
	wait(t, func() bool { return len(got(nodes[1])) == 1 }, "the reachable peer")
	time.Sleep(200 * time.Millisecond)
	if len(got(nodes[2])) != 0 || len(got(nodes[0])) != 1 || len(got(nodes[1])) != 1 {
		t.Fatalf("split: %v %v %v", got(nodes[0]), got(nodes[1]), got(nodes[2]))
	}
	nodes[2].mu.Lock()
	nodes[2].cut = false // it rejoins
	nodes[2].mu.Unlock()
	wait(t, func() bool { return len(got(nodes[2])) == 1 }, "the peer that rejoined")
	time.Sleep(300 * time.Millisecond) // passed on once: everyone has it, nobody sends it again
	nodes[2].mu.Lock()
	before := nodes[2].hits
	nodes[2].mu.Unlock()
	time.Sleep(300 * time.Millisecond)
	nodes[2].mu.Lock()
	after := nodes[2].hits
	nodes[2].mu.Unlock()
	if after != before {
		t.Errorf("still sending after every peer has it: %d → %d", before, after)
	}
	for _, n := range nodes {
		if fmt.Sprint(got(n)) != "[q1]" {
			t.Errorf("applied %v, want once", got(n))
		}
	}

	// A stranger (not signed by the group's CA) can't even connect
	strangerCA, strangerKey := newCA(t)
	stranger := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{leaf(t, strangerCA, strangerKey)}, RootCAs: pool}}}
	if resp, err := stranger.Post(nodes[1].srv.URL+"/peer/notices", "application/json", nil); err == nil {
		resp.Body.Close()
		t.Errorf("a stranger got through: %d", resp.StatusCode)
	}
}

func wait(t *testing.T, ok func() bool, what string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
	}
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "group CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	return ca, key
}

func leaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "node"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
