package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	gosync "sync"
	"time"
	"unicode/utf8"

	"github.com/bhaviksardar/fences-gateway/pkg/sync"
)

// Tool catalogs (spec, Sync: Tool catalogs): what each upstream lists, reported to the platform when it changes, so it
// knows a tool exists before an agent calls it. It's the upstream's word: nothing here decides anything.

// catalogState is the Gateway's: each upstream's latest catalog, and the digest of the last one a sync carried.
type catalogState struct {
	catMu    gosync.Mutex
	catalogs map[string]sync.Catalog
	sent     map[string]string
}

// CatalogEvery is how often each upstream's tools are listed again, besides its tools/list_changed.
var CatalogEvery = 10 * time.Minute

const (
	maxCatalogTools = 500
	maxToolName     = 200
	maxDescription  = 1000
	maxInputs       = 100
	maxInputName    = 100
)

// RunCatalogs lists every upstream's tools now and every CatalogEvery, until ctx ends.
func (g *Gateway) RunCatalogs(ctx context.Context) {
	for {
		for name := range g.Upstreams {
			g.refreshCatalog(ctx, name)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(CatalogEvery):
		}
	}
}

// refreshCatalog lists upstream's tools (every page) and keeps them as its catalog. An upstream that doesn't answer
// keeps the catalog it had.
func (g *Gateway) refreshCatalog(ctx context.Context, upstream string) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	s, err := g.session(ctx, upstream)
	if err != nil {
		return
	}
	tools := []sync.CatalogTool{}
	for t, err := range s.Tools(ctx, nil) {
		if err != nil {
			if ctx.Err() == nil {
				g.drop(upstream, s)
			}
			slog.Warn("fences: couldn't list the upstream's tools", "upstream", upstream, "err", err)
			return
		}
		if t.Name == "" || utf8.RuneCountInString(t.Name) > maxToolName {
			continue
		}
		tools = append(tools, sync.CatalogTool{Name: t.Name, Description: cut(t.Description, maxDescription), Inputs: inputs(t.InputSchema)})
	}
	slices.SortFunc(tools, func(a, b sync.CatalogTool) int { return strings.Compare(a.Name, b.Name) })
	tools = slices.CompactFunc(tools, func(a, b sync.CatalogTool) bool { return a.Name == b.Name })
	c := sync.Catalog{Upstream: upstream, ListedAt: now(), Tools: tools}
	if len(tools) > maxCatalogTools {
		c.Tools, c.Truncated = tools[:maxCatalogTools], true
	}
	b, _ := json.Marshal(c.Tools)
	sum := sha256.Sum256(b)
	c.Digest = hex.EncodeToString(sum[:])
	g.catMu.Lock()
	defer g.catMu.Unlock()
	if g.catalogs == nil {
		g.catalogs = map[string]sync.Catalog{}
	}
	if old, ok := g.catalogs[upstream]; !ok || old.Digest != c.Digest {
		g.catalogs[upstream] = c
	}
}

// Catalogs are the catalogs the platform hasn't had yet: for Syncer.Catalogs.
func (g *Gateway) Catalogs() []sync.Catalog {
	g.catMu.Lock()
	defer g.catMu.Unlock()
	var out []sync.Catalog
	for name, c := range g.catalogs {
		if g.sent[name] != c.Digest {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b sync.Catalog) int { return strings.Compare(a.Upstream, b.Upstream) })
	return out
}

// CatalogsSent records catalogs a sync carried: for Syncer.CatalogsSent.
func (g *Gateway) CatalogsSent(cs []sync.Catalog) {
	g.catMu.Lock()
	defer g.catMu.Unlock()
	if g.sent == nil {
		g.sent = map[string]string{}
	}
	for _, c := range cs {
		g.sent[c.Upstream] = c.Digest
	}
}

// inputs are the top-level property names of a tool's input schema, sorted; nothing else of it is sent.
func inputs(schema any) []string {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	b, _ := json.Marshal(schema)
	_ = json.Unmarshal(b, &s)
	out := []string{}
	for name := range s.Properties {
		if utf8.RuneCountInString(name) <= maxInputName {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	if len(out) > maxInputs {
		out = out[:maxInputs]
	}
	return out
}

// cut keeps the first n characters of s.
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
