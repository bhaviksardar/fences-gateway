package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestGuard(t *testing.T) {
	cfg := &Config{DataDir: t.TempDir(), TrustProxy: true}
	cfg.Limits.PerAddressPerMinute = 3
	h := guard(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	get := func(path, xff, proto string) int {
		r := httptest.NewRequest("GET", path, nil)
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := get("/mcp", "1.1.1.1", "http"); c != 400 {
		t.Fatalf("plain http behind the proxy: %d", c)
	}
	// Each address's own count: the last X-Forwarded-For entry is the proxy's; one the client sent is ignored
	for i := 0; i < 3; i++ {
		if c := get("/mcp", "9.9.9.9, 2.2.2.2", "https"); c != 200 {
			t.Fatalf("request %d: %d", i, c)
		}
	}
	if c := get("/mcp", "8.8.8.8, 2.2.2.2", "https"); c != 429 {
		t.Fatalf("over the limit, whatever the client claims: %d", c)
	}
	if c := get("/mcp", "3.3.3.3", "https"); c != 200 {
		t.Fatalf("another address: %d", c)
	}
	// The off switch: a file in the data directory, read on each request; /healthz still answers
	os.WriteFile(filepath.Join(cfg.DataDir, "OFF"), nil, 0o600)
	if c := get("/mcp", "4.4.4.4", "https"); c != 503 {
		t.Fatalf("switched off: %d", c)
	}
	if c := get("/healthz", "4.4.4.4", "https"); c != 200 {
		t.Fatalf("health while off: %d", c)
	}
	os.Remove(filepath.Join(cfg.DataDir, "OFF"))
	t.Setenv("FENCES_GATEWAY_OFF", "1")
	if c := get("/mcp", "5.5.5.5", "https"); c != 503 {
		t.Fatalf("switched off by the environment: %d", c)
	}
}

func TestPublicURLIsHTTPS(t *testing.T) {
	for url, ok := range map[string]bool{"https://gw.example.com": true, "http://localhost:8080": true, "http://127.0.0.1:9": true,
		"http://gw.example.com": false, "https://gw.example.com/mcp": false, "ftp://x": false} {
		t.Setenv("FENCES_GATEWAY_CONFIG", `{"platform": "https://fences.example.com", "name": "gw", "data_dir": "`+t.TempDir()+`", "public_url": "`+url+`"}`)
		if _, err := loadConfig("unused"); (err == nil) != ok {
			t.Fatalf("%s: %v", url, err)
		}
	}
}
