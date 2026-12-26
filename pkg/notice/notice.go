// Package notice relays quarantines between peers (spec/PROTOCOL-GATEWAY.md, Quarantine notices): a quarantine that
// reached one gateway of a group reaches the others while the platform is unreachable. A notice is signed with the
// bundle key, so a peer can't forge one, and it can only make a gateway stricter: there is no signed release, only a
// newer bundle.
//
// It is a public API, imported by fences-edge at a tagged version: no gateway-only imports here.
package notice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/bhaviksardar/fences-gateway/pkg/bundle"
)

// Type is a notice payload's type.
const Type = "quarantine_notice"

// Notice is a verified quarantine notice.
type Notice struct {
	Type      string  `json:"type"`
	ID        string  `json:"id"`
	Agent     string  `json:"agent"`
	Group     string  `json:"group"`
	IssuedAt  float64 `json:"issued_at"`
	ExpiresAt float64 `json:"expires_at"`
}

// Verify checks raw (an Envelope's JSON, as a bundle's) against the trusted signing keys, then that it's a notice for
// this group, not expired at now.
func Verify(raw []byte, keys map[string]ed25519.PublicKey, group string, now float64) (*Notice, error) {
	payload, err := bundle.VerifySigned(raw, keys)
	if err != nil {
		return nil, fmt.Errorf("notice: %w", err)
	}
	var n Notice
	if err := json.Unmarshal(payload, &n); err != nil {
		return nil, fmt.Errorf("notice: %w", err)
	}
	switch {
	case n.Type != Type || n.ID == "" || n.Agent == "":
		return nil, errors.New("notice: not a quarantine notice")
	case group == "" || n.Group != group:
		return nil, fmt.Errorf("notice: for group %q, not this one", n.Group)
	case n.ExpiresAt <= now:
		return nil, errors.New("notice: expired")
	}
	return &n, nil
}

// Relay keeps the notices this node has (on disk at Path), applies each new one once, and passes each to every peer
// until that peer has it or it expires: a peer cut off now gets it when the network rejoins.
type Relay struct {
	Path   string
	Keys   map[string]ed25519.PublicKey
	Group  func() string // this node's group, from its current bundle ("" with none: nothing is accepted)
	Apply  func(*Notice) // a new notice: quarantine its agent
	Peers  []string      // peers' base URLs (https://host:port); the notice goes to {url}/peer/notices
	Client *http.Client  // with this node's client certificate, trusting the peers' CA
	Log    *slog.Logger
	Every  time.Duration // how often notices are passed on (0: 2 s)

	mu   sync.Mutex
	have map[string]*held
}

type held struct {
	Raw    json.RawMessage `json:"raw"`
	SentTo []string        `json:"sent_to"`
	n      *Notice
}

func (r *Relay) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

func now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// Load reads the notices kept on disk, checked again; the expired and the unverifiable are dropped. Each still valid is
// applied.
func (r *Relay) Load() {
	r.mu.Lock()
	r.have = map[string]*held{}
	var kept map[string]*held
	raw, err := os.ReadFile(r.Path)
	if err == nil {
		json.Unmarshal(raw, &kept)
	}
	var apply []*Notice
	for id, h := range kept {
		if n, err := Verify(h.Raw, r.Keys, r.Group(), now()); err == nil && n.ID == id {
			h.n = n
			r.have[id] = h
			apply = append(apply, n)
		}
	}
	r.mu.Unlock()
	for _, n := range apply {
		r.Apply(n)
	}
}

// Receive takes a notice from the platform or a peer. It's applied and kept if it's new; a repeat is ignored (new is
// false), and one that doesn't verify, is expired or is for another group is refused.
func (r *Relay) Receive(raw []byte) (n *Notice, new bool, err error) {
	n, err = Verify(raw, r.Keys, r.Group(), now())
	if err != nil {
		return nil, false, err
	}
	r.mu.Lock()
	if r.have == nil {
		r.have = map[string]*held{}
	}
	if _, ok := r.have[n.ID]; ok {
		r.mu.Unlock()
		return n, false, nil
	}
	r.have[n.ID] = &held{Raw: append(json.RawMessage(nil), raw...), n: n}
	r.save()
	r.mu.Unlock()
	r.Apply(n)
	r.log().Warn("fences: quarantine notice applied", "agent", n.Agent, "id", n.ID)
	return n, true, nil
}

// save writes the notices kept; called with mu held. A failure only means a restart forgets them (the bundle still has
// the quarantine once it arrives).
func (r *Relay) save() {
	if r.Path == "" {
		return
	}
	raw, _ := json.Marshal(r.have)
	if err := os.WriteFile(r.Path, raw, 0o600); err != nil {
		r.log().Error("fences: quarantine notices not saved", "err", err)
	}
}

// Handler is POST /peer/notices: a peer passing a notice on. Mount it only on the mutual-TLS listener.
func (r *Relay) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 16<<10))
		if err != nil {
			http.Error(w, "too big", http.StatusRequestEntityTooLarge)
			return
		}
		if _, _, err := r.Receive(raw); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.Write([]byte(`{"ok": true}`))
	})
}

// Run passes notices on until ctx ends: each to every peer that hasn't taken it, every Every.
func (r *Relay) Run(ctx context.Context) {
	every := r.Every
	if every <= 0 {
		every = 2 * time.Second
	}
	for {
		r.passOn(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func (r *Relay) passOn(ctx context.Context) {
	type send struct {
		id, peer string
		raw      []byte
	}
	var todo []send
	r.mu.Lock()
	t := now()
	for id, h := range r.have {
		if h.n.ExpiresAt <= t {
			delete(r.have, id) // expired: nothing more to pass on, or to apply after a restart
			continue
		}
		for _, p := range r.Peers {
			if !contains(h.SentTo, p) {
				todo = append(todo, send{id, p, h.Raw})
			}
		}
	}
	r.mu.Unlock()
	sort.Slice(todo, func(i, j int) bool { return todo[i].id < todo[j].id })
	for _, s := range todo {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.peer+"/peer/notices", bytes.NewReader(s.raw))
		req.Header.Set("Content-Type", "application/json")
		resp, err := r.Client.Do(req)
		if err != nil {
			continue // cut off: again next time
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		// 200: it has it now. 422: it refused it (another group, or it can't verify it): sending again won't change that
		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusUnprocessableEntity {
			if resp.StatusCode != http.StatusOK {
				r.log().Warn("fences: a peer refused a quarantine notice", "peer", s.peer, "id", s.id)
			}
			r.mu.Lock()
			if h, ok := r.have[s.id]; ok {
				h.SentTo = append(h.SentTo, s.peer)
				r.save()
			}
			r.mu.Unlock()
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
