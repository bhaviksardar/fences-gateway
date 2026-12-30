// Command fences-gateway governs agents at the point where they reach tools: today, MCP servers. See docs/ and
// spec/PROTOCOL-GATEWAY.md.
//
//	fences-gateway -config /etc/fences-gateway/config.json
//
// On first start it enrolls with FENCES_ENROLL_TOKEN (a one-time token from the dashboard).
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	gosync "sync"
	"syscall"
	"time"

	"github.com/bhaviksardar/fences-gateway/internal/approvals"
	"github.com/bhaviksardar/fences-gateway/internal/demo"
	"github.com/bhaviksardar/fences-gateway/internal/engine"
	"github.com/bhaviksardar/fences-gateway/internal/hook"
	"github.com/bhaviksardar/fences-gateway/internal/k8s"
	"github.com/bhaviksardar/fences-gateway/internal/mcp"
	"github.com/bhaviksardar/fences-gateway/internal/proxy"
	"github.com/bhaviksardar/fences-gateway/internal/shared"
	"github.com/bhaviksardar/fences-gateway/pkg/bundle"
	"github.com/bhaviksardar/fences-gateway/pkg/notice"
	"github.com/bhaviksardar/fences-gateway/pkg/queue"
	"github.com/bhaviksardar/fences-gateway/pkg/sync"
)

var version = "dev" // set at release: -ldflags "-X main.version=0.1.0"

// Config is the gateway's config file. Header values may name environment variables (${CRM_TOKEN}), so secrets
// needn't be in the file.
type Config struct {
	Platform             string                  `json:"platform"`
	Name                 string                  `json:"name"`
	DataDir              string                  `json:"data_dir"`
	Listen               string                  `json:"listen"`
	Upstreams            map[string]mcp.Upstream `json:"upstreams"`
	APIs                 map[string]proxy.API    `json:"apis"` // HTTP APIs, served at /http/{name}/
	ReportArgumentValues bool                    `json:"report_argument_values"`
	PinnedSigningKeys    map[string]string       `json:"pinned_signing_keys"` // key_id → base64; overrides enrollment's
	MaxQueuedEvents      int                     `json:"max_queued_events"`
	MaxQueuedBytes       int64                   `json:"max_queued_bytes"` // a small device's disk: 256 MB if unset
	SharedLimits         *struct {
		URL    string `json:"url"`    // redis://[user:password@]host:port[/db] or rediss://; ${NAME} is expanded
		Prefix string `json:"prefix"` // default fences:limits:
	} `json:"shared_limits"` // replicas of a group count limits together (spec/PROTOCOL-GATEWAY.md, Replicas)
	TLS *struct {
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
	} `json:"tls"` // serve https: the Kubernetes API server calls webhooks over TLS only
	Peers *struct {
		Listen   string   `json:"listen"`    // the mutual-TLS listener peers pass notices to, e.g. :8443
		URLs     []string `json:"urls"`      // the peers' https://host:port, from a list: no discovery
		CertFile string   `json:"cert_file"` // this node's certificate, for both sides
		KeyFile  string   `json:"key_file"`
		CAFile   string   `json:"ca_file"` // the CA the group's certificates are signed by: only its holders are peers
	} `json:"peers"` // quarantine notices between the group's gateways (spec/PROTOCOL-GATEWAY.md, Quarantine notices)
	// PublicURL is this gateway's address as agents reach it, https://host (http only for localhost, to test on one
	// machine): with it, /mcp answers a 401 that sends an agent to sign in with the platform (the MCP authorization
	// spec), and the platform issues tokens for this gateway alone
	PublicURL string `json:"public_url"`
	// TrustProxy: the gateway sits behind one proxy that sets X-Forwarded-For and X-Forwarded-Proto (Railway's edge):
	// the client's address is the last X-Forwarded-For entry, and a request the proxy got over plain http is refused
	TrustProxy bool `json:"trust_proxy"`
	Limits     struct {
		PerAddressPerMinute int `json:"per_address_per_minute"` // every request, from one address: 1200 if unset
		PerAgentPerMinute   int `json:"per_agent_per_minute"`   // one agent's MCP requests: 600 if unset
	} `json:"limits"`
	// DemoBilling serves an invented billing system as the upstream "billing" (internal/demo): for a test setup only
	DemoBilling bool `json:"demo_billing"`
	Kubernetes  *struct {
		APIServer  string `json:"api_server"`  // default: the cluster the gateway runs in
		TokenFile  string `json:"token_file"`  // default: the pod's service account token
		CAFile     string `json:"ca_file"`     // default: the pod's service account CA
		AuditToken string `json:"audit_token"` // the audit webhook's Bearer token; empty: no /k8s/audit
	} `json:"kubernetes"` // serve /k8s/admit and contain quarantined agents' service accounts
}

func main() {
	path := flag.String("config", "/etc/fences-gateway/config.json", "config file (FENCES_GATEWAY_CONFIG, if set, is the config itself, as JSON)")
	health := flag.String("healthcheck", "", "check host:port/healthz and exit: for a container's health check (the image has no shell)")
	flag.Parse()
	if *health != "" {
		c := &http.Client{Timeout: 3 * time.Second}
		resp, err := c.Get("http://" + *health + "/healthz")
		if err != nil || resp.StatusCode != 200 {
			os.Exit(1)
		}
		os.Exit(0)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path, nil); err != nil {
		slog.Error("fences-gateway: " + err.Error())
		os.Exit(1)
	}
}

func loadConfig(path string) (*Config, error) {
	data, err := []byte(os.Getenv("FENCES_GATEWAY_CONFIG")), error(nil)
	if len(data) == 0 {
		data, err = os.ReadFile(path)
	} else {
		path = "FENCES_GATEWAY_CONFIG"
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields() // a misspelt setting is an error, not a silent default
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Listen == "" && os.Getenv("PORT") != "" { // a host that picks the port (Railway)
		c.Listen = ":" + os.Getenv("PORT")
	}
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		local := err == nil && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
		if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || (u.Scheme != "https" && !(u.Scheme == "http" && local)) {
			return nil, fmt.Errorf("%s: public_url must be https://host (http only for localhost)", path)
		}
		c.PublicURL = strings.TrimSuffix(c.PublicURL, "/")
	}
	if c.DemoBilling {
		if _, taken := c.Upstreams["billing"]; taken {
			return nil, fmt.Errorf("%s: demo_billing serves the upstream \"billing\": there's one already", path)
		}
	}
	if c.Limits.PerAddressPerMinute <= 0 {
		c.Limits.PerAddressPerMinute = 1200
	}
	if c.Limits.PerAgentPerMinute <= 0 {
		c.Limits.PerAgentPerMinute = 600
	}
	if err := sync.CheckURL(c.Platform); err != nil {
		return nil, fmt.Errorf("%s: platform: %w", path, err)
	}
	// ${HOSTNAME} in name: one per replica. No upstreams or apis is fine: the gateway may only answer hooks
	c.Name = envRef.ReplaceAllStringFunc(c.Name, func(ref string) string { return os.Getenv(ref[2 : len(ref)-1]) })
	if c.Name == "" || c.DataDir == "" {
		return nil, fmt.Errorf("%s: name and data_dir are required", path)
	}
	for name, u := range c.Upstreams {
		if u.URL == "" || !upstreamName.MatchString(name) || strings.Contains(name, mcp.Sep) {
			return nil, fmt.Errorf("%s: upstream %q needs a url, and a name of letters, digits, _ . - (not starting with ., without __)", path, name)
		}
		for k, v := range u.Headers {
			u.Headers[k] = envRef.ReplaceAllStringFunc(v, func(ref string) string { return os.Getenv(ref[2 : len(ref)-1]) })
		}
	}
	for name, a := range c.APIs {
		u, err := url.Parse(a.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || !upstreamName.MatchString(name) {
			return nil, fmt.Errorf("%s: api %q needs an http(s) url, and a name of letters, digits, _ . - (not starting with .)", path, name)
		}
		if _, dup := c.Upstreams[name]; dup { // agents are assigned names: one name, one thing
			return nil, fmt.Errorf("%s: %q is both an upstream and an api", path, name)
		}
		for k, v := range a.Headers {
			a.Headers[k] = envRef.ReplaceAllStringFunc(v, func(ref string) string { return os.Getenv(ref[2 : len(ref)-1]) })
		}
	}
	if c.TLS != nil && (c.TLS.CertFile == "" || c.TLS.KeyFile == "") {
		return nil, fmt.Errorf("%s: tls needs cert_file and key_file", path)
	}
	if p := c.Peers; p != nil {
		if p.Listen == "" || p.CertFile == "" || p.KeyFile == "" || p.CAFile == "" {
			return nil, fmt.Errorf("%s: peers needs listen, cert_file, key_file and ca_file", path)
		}
		for _, u := range p.URLs {
			if pu, err := url.Parse(u); err != nil || pu.Scheme != "https" || pu.Host == "" || pu.Path != "" {
				return nil, fmt.Errorf("%s: peers.urls: %q must be https://host:port", path, u)
			}
		}
	}
	if c.SharedLimits != nil {
		c.SharedLimits.URL = envRef.ReplaceAllStringFunc(c.SharedLimits.URL, func(ref string) string { return os.Getenv(ref[2 : len(ref)-1]) })
		if _, err := shared.Open(c.SharedLimits.URL, c.SharedLimits.Prefix); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if c.Kubernetes != nil {
		c.Kubernetes.AuditToken = envRef.ReplaceAllStringFunc(c.Kubernetes.AuditToken, func(ref string) string { return os.Getenv(ref[2 : len(ref)-1]) })
	}
	return &c, nil
}

// upstreamName is what the platform accepts for an assigned upstream; it's also a path segment in routes.
var upstreamName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}$`)

// envRef is ${NAME} in a header value. Only that form: a secret may contain a bare $.
var envRef = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*\}`)

// run serves until ctx ends. ready, if given, receives the address once the gateway is listening.
func run(ctx context.Context, path string, ready chan<- string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	client := &sync.Client{BaseURL: cfg.Platform, Kind: "gateway", Version: version}
	idPath := filepath.Join(cfg.DataDir, "identity.json")
	id, err := sync.LoadIdentity(idPath)
	if errors.Is(err, os.ErrNotExist) {
		token := os.Getenv("FENCES_ENROLL_TOKEN")
		if token == "" {
			return errors.New("not enrolled yet: set FENCES_ENROLL_TOKEN to a token from the dashboard")
		}
		if id, err = sync.Enroll(ctx, client, token, cfg.Name, idPath); err != nil {
			return fmt.Errorf("enrolling: %w", err)
		}
		slog.Info("fences-gateway: enrolled", "gateway_id", id.GatewayID)
	} else if err != nil {
		return err
	}
	client.ID = id

	keys := map[string]ed25519.PublicKey{}
	for k, v := range id.SigningKeys {
		keys[k] = v
	}
	if len(cfg.PinnedSigningKeys) > 0 { // a platform with swapped keys can't push a bundle
		keys = map[string]ed25519.PublicKey{}
		for k, v := range cfg.PinnedSigningKeys {
			key, err := base64.StdEncoding.DecodeString(v)
			if err != nil || len(key) != ed25519.PublicKeySize {
				return fmt.Errorf("pinned_signing_keys.%s isn't a base64 Ed25519 public key", k)
			}
			keys[k] = key
		}
	}
	store := &bundle.Store{Path: filepath.Join(cfg.DataDir, "bundle.json"), Keys: keys, GatewayID: id.GatewayID,
		Lease: &bundle.Lease{Path: filepath.Join(cfg.DataDir, "lease.json")}}
	if err := store.Load(); err != nil {
		slog.Error("fences-gateway: no usable bundle on disk; denying every request until one arrives", "err", err)
	}
	q, err := queue.Open(filepath.Join(cfg.DataDir, "events.db"), cfg.MaxQueuedEvents)
	if err != nil {
		return err
	}
	q.SetMaxBytes(cfg.MaxQueuedBytes)
	defer q.Close()

	eng := &engine.Engine{Store: store, Queue: q, Approvals: &approvals.Manager{Client: client},
		ReportValues: cfg.ReportArgumentValues, Version: version}
	if cfg.SharedLimits != nil {
		eng.Shared, _ = shared.Open(cfg.SharedLimits.URL, cfg.SharedLimits.Prefix) // checked when the config was loaded
	}
	var peerSrv *http.Server
	if p := cfg.Peers; p != nil {
		tlsConf, err := peerTLS(p.CertFile, p.KeyFile, p.CAFile)
		if err != nil {
			return err
		}
		eng.Notices = &notice.Relay{Path: filepath.Join(cfg.DataDir, "notices.json"), Keys: keys, Apply: eng.Notice, Peers: p.URLs,
			Group: func() string {
				if b := store.Current(); b != nil {
					return b.Group
				}
				return ""
			},
			Client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConf}}}
		eng.Notices.Load()
		peerMux := http.NewServeMux()
		peerMux.Handle("POST /peer/notices", eng.Notices.Handler())
		peerSrv = &http.Server{Addr: p.Listen, Handler: peerMux, TLSConfig: tlsConf, ReadHeaderTimeout: 10 * time.Second}
	}
	health := func() map[string]any {
		h := eng.Health()
		if cfg.PublicURL != "" {
			h["public_url"] = cfg.PublicURL // where agents sign in for: the platform issues their tokens to this gateway
		}
		h["upstreams"] = slices.Sorted(maps.Keys(cfg.Upstreams)) // what an agent that signs in may be given
		return h
	}
	syncer := &sync.Syncer{Client: client, Store: store, Health: health, Apply: eng.Apply, Urgent: eng.Approvals.Pending}
	if cfg.DemoBilling { // an invented billing system on loopback: nothing outside this process can reach it
		dl, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		demoSrv := &http.Server{Handler: demo.Billing(), ReadHeaderTimeout: 10 * time.Second}
		go demoSrv.Serve(dl)
		defer demoSrv.Close()
		if cfg.Upstreams == nil {
			cfg.Upstreams = map[string]mcp.Upstream{}
		}
		cfg.Upstreams["billing"] = mcp.Upstream{URL: "http://" + dl.Addr().String() + "/"}
		slog.Warn("fences-gateway: demo billing is on: invented data, for a test setup only")
	}
	mcp.RequestsPerMinute = cfg.Limits.PerAgentPerMinute
	gw := &mcp.Gateway{Engine: eng, Upstreams: cfg.Upstreams, PublicURL: cfg.PublicURL, AuthServer: strings.TrimSuffix(cfg.Platform, "/")}
	syncer.Catalogs, syncer.CatalogsSent = gw.Catalogs, gw.CatalogsSent
	defer gw.Close()

	mux := http.NewServeMux()
	mcpHandler := http.MaxBytesHandler(gw.Handler(), 4<<20)
	mux.Handle("/mcp", mcpHandler)
	mux.Handle("/mcp/", mcpHandler)
	mux.Handle("GET /.well-known/oauth-protected-resource", gw.Metadata())
	mux.Handle("GET /.well-known/oauth-protected-resource/mcp", gw.Metadata())
	mux.Handle("/http/", http.MaxBytesHandler((&proxy.Proxy{Engine: eng, APIs: cfg.APIs}).Handler(), 4<<20))
	mux.Handle("POST /hook/{name}", http.MaxBytesHandler(hook.Handler(eng), 4<<20))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if b := store.Current(); b != nil {
			fmt.Fprintf(w, "bundle %d\n", b.Version)
			return
		}
		http.Error(w, "no bundle yet", http.StatusServiceUnavailable)
	})
	reqs, endReqs := context.WithCancel(context.Background())
	defer endReqs()
	// ReadTimeout bounds reading a request (its body is at most 4 MB); no write timeout: an agent's MCP stream is long-lived
	srv := &http.Server{Addr: cfg.Listen, Handler: guard(cfg, mux), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second,
		IdleTimeout: 2 * time.Minute, BaseContext: func(net.Listener) context.Context { return reqs }}

	bg, cancel := context.WithCancel(ctx)
	defer cancel()
	if kc := cfg.Kubernetes; kc != nil {
		cluster, err := k8s.InCluster(kc.APIServer, kc.TokenFile, kc.CAFile)
		if err != nil {
			return err
		}
		contain := &k8s.Containment{Engine: eng, Cluster: cluster}
		mux.Handle("POST /k8s/admit", http.MaxBytesHandler(k8s.Admission(eng), 8<<20)) // an object and its old version
		if kc.AuditToken != "" {
			mux.Handle("POST /k8s/audit", http.MaxBytesHandler(k8s.Audit(eng, kc.AuditToken), 32<<20))
		}
		// A quarantine command gets a second ack with the containment result (spec/PROTOCOL-GATEWAY.md, Commands)
		syncer.Apply = func(cmd sync.Command) {
			eng.Apply(cmd)
			var q struct{ Agent string }
			if cmd.Type != "quarantine" || json.Unmarshal(cmd.Raw, &q) != nil || !contain.Governs(q.Agent) {
				return
			}
			go func() {
				extra := map[string]any{"containment": "ok"}
				if err := contain.Reconcile(bg, q.Agent); err != nil {
					extra = map[string]any{"containment": "failed", "detail": clip(err.Error(), 300)}
				}
				extra["finished_at"] = float64(time.Now().UnixMilli()) / 1000
				syncer.Ack(sync.Ack{ID: cmd.ID, Type: cmd.Type, Extra: extra})
			}()
		}
		go contain.Run(bg, 2*time.Second) // quarantines from a bundle, and releases
	}
	go syncer.Run(bg)
	go gw.RunCatalogs(bg) // each upstream's tools, reported to the platform: listed now and every CatalogEvery
	go sync.Ship(bg, client, q, nil)
	if peerSrv != nil {
		pln, err := net.Listen("tcp", peerSrv.Addr)
		if err != nil {
			return err
		}
		defer peerSrv.Close()
		go peerSrv.ServeTLS(pln, "", "") // the certificate and the client CA are in its TLSConfig
		go eng.Notices.Run(bg)
		slog.Info("fences-gateway: passing quarantine notices to peers", "listen", pln.Addr().String(), "peers", len(cfg.Peers.URLs))
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	if ready != nil {
		ready <- ln.Addr().String()
	}
	slog.Info("fences-gateway: serving", "listen", ln.Addr().String(), "upstreams", len(cfg.Upstreams), "apis", len(cfg.APIs), "version", version)
	errc := make(chan error, 1)
	go func() {
		if cfg.TLS != nil {
			errc <- srv.ServeTLS(ln, cfg.TLS.CertFile, cfg.TLS.KeyFile)
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	// Calls held for an approval are denied now; other requests get 2 seconds to finish before what's still open
	// (an agent's MCP stream, a slow upstream) is cancelled, so a restart takes seconds, not a person's answer
	eng.EndWaits()
	go func() {
		time.Sleep(2 * time.Second)
		endReqs()
	}()
	shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	return srv.Shutdown(shutdown)
}

// guard is what's in front of every route: the off switch (FENCES_GATEWAY_OFF=1, or a file named OFF in the data
// directory, checked on each request: every route but /healthz answers 503), plain http behind a proxy refused, and
// each address's requests a minute.
func guard(cfg *Config, next http.Handler) http.Handler {
	var mu gosync.Mutex
	seen, minute := map[string]int{}, int64(0)
	offFile := filepath.Join(cfg.DataDir, "OFF")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if os.Getenv("FENCES_GATEWAY_OFF") == "1" || fileExists(offFile) {
			http.Error(w, "this gateway is switched off", http.StatusServiceUnavailable)
			return
		}
		addr, _, _ := net.SplitHostPort(r.RemoteAddr)
		if cfg.TrustProxy {
			if p := r.Header.Get("X-Forwarded-Proto"); p != "" && p != "https" {
				http.Error(w, "use https", http.StatusBadRequest)
				return
			}
			if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 { // the last entry: the one the proxy added
				parts := strings.Split(xff[len(xff)-1], ",")
				addr = strings.TrimSpace(parts[len(parts)-1])
			}
		}
		mu.Lock()
		if m := time.Now().Unix() / 60; m != minute {
			seen, minute = map[string]int{}, m
		}
		seen[addr]++
		over := seen[addr] > cfg.Limits.PerAddressPerMinute
		mu.Unlock()
		if over {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many requests from this address", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// peerTLS is mutual TLS for the peer listener and the peer client alike: this node's certificate, and only the group's
// CA trusted, both ways.
func peerTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("peers: %w", err)
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("peers: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("peers: %s has no PEM certificate", caFile)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, RootCAs: pool, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert}, nil
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
