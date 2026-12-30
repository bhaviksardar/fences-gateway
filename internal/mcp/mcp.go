// Package mcp is the MCP gateway: a remote MCP server per upstream, at /mcp/{upstream}, and one for all of them at
// /mcp (each tool named upstream__tool), that agents connect to with a Fences-issued token or by signing in.
// tools/list hides what the agent may never call; tools/call is decided before it's forwarded, and only a tool the
// upstream listed, by exactly the name it listed, is ever forwarded: another case, spacing or prefix gets nothing.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	gosync "sync"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bhaviksardar/fences-gateway/internal/engine"
	"github.com/bhaviksardar/fences-gateway/pkg/policy"
)

// Upstream is a real MCP server, from the gateway's config. Its credentials (Headers) stay here, never in a bundle,
// and are never the agent's.
type Upstream struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
}

// Limits on upstreams (decisions.md, threat model): how long a forwarded tools/call may take, and how big one
// response from an upstream may be.
var (
	CallTimeout = 2 * time.Minute
	MaxResponse = int64(16 << 20)
)

// Agents' MCP sessions: closed after SessionIdle without a request, and at most NewSessionsPerMinute opened per agent
// (a request without Mcp-Session-Id opens one), so sessions can't fill the gateway's memory.
var (
	SessionIdle          = 10 * time.Minute
	NewSessionsPerMinute = 60
)

// Sep joins an upstream's name to its tool's at /mcp: billing__refund_customer. Upstream names never contain it.
const Sep = "__"

// toolName is what MCP clients accept in a tool's name; one the gateway can't name that way isn't listed at /mcp.
var toolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// ListTimeout is how long /mcp waits for each upstream's tools: one that's slower is left out of that list.
var ListTimeout = 10 * time.Second

// RequestsPerMinute is how many requests one agent may make a minute, across its sessions.
var RequestsPerMinute = 600

// Gateway serves the MCP surface.
type Gateway struct {
	Engine    *engine.Engine
	Upstreams map[string]Upstream
	// PublicURL is the gateway's address as agents reach it (https://…, no trailing slash), and AuthServer the
	// platform that signs agents in: with both, /mcp's 401 points there (the MCP authorization spec, RFC 9728).
	PublicURL, AuthServer string

	listedMu gosync.Mutex
	listed   map[string]map[string]bool // upstream → the names it last listed

	reqMu  gosync.Mutex
	reqs   map[string]int // agent → requests this minute
	reqMin int64

	mu       gosync.Mutex
	sessions map[string]*sdk.ClientSession // upstream name → the gateway's own session to it
	openedMu gosync.Mutex                  // not mu: that's held while connecting to an upstream
	opened   map[string]int                // agent → sessions it opened this minute
	minute   int64
	catalogState
}

// newSession counts a session an agent opens, and says whether it's within NewSessionsPerMinute.
func (g *Gateway) newSession(agent string) bool {
	g.openedMu.Lock()
	defer g.openedMu.Unlock()
	if m := time.Now().Unix() / 60; m != g.minute || g.opened == nil {
		g.minute, g.opened = m, map[string]int{}
	}
	g.opened[agent]++
	return g.opened[agent] <= NewSessionsPerMinute
}

// Handler serves /mcp/{upstream} for every configured upstream, and /mcp for all of an agent's at once.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	serve := func(name, path string) {
		srv := sdk.NewServer(&sdk.Implementation{Name: "fences-gateway/" + name, Version: g.Engine.Version},
			&sdk.ServerOptions{Capabilities: &sdk.ServerCapabilities{Tools: &sdk.ToolCapabilities{}}})
		srv.AddReceivingMiddleware(g.middleware(name))
		h := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return srv },
			&sdk.StreamableHTTPOptions{SessionTimeout: SessionIdle}) // an agent's sessions mustn't pile up in memory
		mux.Handle(path, g.authenticate(name, h))
	}
	for name := range g.Upstreams {
		serve(name, "/mcp/"+name)
	}
	serve("", "/mcp") // "": every upstream the agent may reach
	return mux
}

// Metadata is the gateway's protected resource metadata (RFC 9728), for /.well-known/oauth-protected-resource and
// /.well-known/oauth-protected-resource/mcp: the resource is /mcp, and the platform signs agents in for it.
func (g *Gateway) Metadata() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.PublicURL == "" || g.AuthServer == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"resource": g.PublicURL + "/mcp", "authorization_servers": []string{g.AuthServer},
			"scopes_supported": []string{"mcp"}, "bearer_methods_supported": []string{"header"}, "resource_name": "Fences gateway"})
	})
}

// authenticate refuses a request whose token matches no agent, or an agent not assigned this upstream, before any
// MCP session exists. The agent is found again on every request: a session id is never proof of who's calling.
func (g *Gateway) authenticate(upstream string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent, ok := g.agent(r.Header, upstream) // a quarantined agent gets through: each of its calls is denied and recorded
		if ok && !g.request(agent) {
			http.Error(w, "too many requests from this agent: slow down", http.StatusTooManyRequests)
			return
		}
		if ok && r.Header.Get("Mcp-Session-Id") == "" && !g.newSession(agent) {
			http.Error(w, "too many new MCP sessions: reuse one", http.StatusTooManyRequests)
			return
		}
		if !ok {
			g.Engine.Unauthenticated(policy.Request{"on": "mcp", "at": now(), "server": upstream, "tool": ""})
			challenge := `Bearer realm="fences"`
			if upstream == "" && g.PublicURL != "" && g.AuthServer != "" { // where to sign in (the MCP authorization spec)
				challenge = `Bearer realm="fences", resource_metadata="` + g.PublicURL + `/.well-known/oauth-protected-resource/mcp", scope="mcp"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
			http.Error(w, "unknown credential", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// request counts one of agent's requests, and says whether it's within RequestsPerMinute.
func (g *Gateway) request(agent string) bool {
	g.reqMu.Lock()
	defer g.reqMu.Unlock()
	if m := time.Now().Unix() / 60; m != g.reqMin || g.reqs == nil {
		g.reqMin, g.reqs = m, map[string]int{}
	}
	g.reqs[agent]++
	return g.reqs[agent] <= RequestsPerMinute
}

// agent is the agent whose Fences token is in h, if it may reach upstream.
func (g *Gateway) agent(h http.Header, upstream string) (string, bool) {
	return g.Engine.Agent(h.Get("Authorization"), upstream)
}

func now() float64 { return float64(time.Now().UnixMilli()) / 1000 }

// middleware answers tools/list and tools/call from the upstream, through policy. Other methods (initialize, ping)
// are answered by the SDK; resources and prompts aren't proxied.
func (g *Gateway) middleware(upstream string) sdk.Middleware {
	return func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
			if method != "tools/list" && method != "tools/call" {
				return next(ctx, method, req)
			}
			var header http.Header
			if extra := req.GetExtra(); extra != nil {
				header = extra.Header
			}
			agent, ok := g.agent(header, upstream)
			if !ok {
				return nil, fmt.Errorf("unknown credential")
			}
			if upstream == "" && method == "tools/list" {
				return g.listAll(ctx, agent)
			}
			if upstream == "" {
				return g.callAll(engine.WithTrace(ctx, header.Get("traceparent")), agent, req.GetParams().(*sdk.CallToolParamsRaw), header.Get("traceparent"))
			}
			if method == "tools/list" {
				return g.listTools(ctx, agent, upstream)
			}
			return g.callTool(engine.WithTrace(ctx, header.Get("traceparent")), agent, upstream, req.GetParams().(*sdk.CallToolParamsRaw), header.Get("traceparent"))
		}
	}
}

func (g *Gateway) listTools(ctx context.Context, agent, upstream string) (*sdk.ListToolsResult, error) {
	s, err := g.session(ctx, upstream)
	if err != nil {
		return nil, err
	}
	b := g.Engine.Store.Current()
	out := &sdk.ListToolsResult{Tools: []*sdk.Tool{}}
	names := map[string]bool{}
	for tool, err := range s.Tools(ctx, nil) {
		if err != nil {
			g.drop(upstream, s)
			slog.Warn("fences: upstream MCP server failed", "upstream", upstream, "err", err)
			return nil, fmt.Errorf("upstream %s didn't answer", upstream)
		}
		names[tool.Name] = true
		// Annotations such as readOnlyHint come from the upstream and never affect a decision
		if b != nil && !g.Engine.Quarantined(agent) &&
			b.Policy.Possible(policy.Request{"agent": agent, "on": "mcp", "at": now(), "server": upstream, "tool": tool.Name}) {
			out.Tools = append(out.Tools, tool)
		}
	}
	g.setListed(upstream, names)
	return out, nil
}

// listAll is /mcp's tools/list: each upstream the agent may reach, asked at once, its tools named upstream__tool. An
// upstream that doesn't answer in ListTimeout is left out (its tools come back when it does); the others still list.
// Names and descriptions are the upstreams' text, passed on as text: nothing here reads or acts on them.
func (g *Gateway) listAll(ctx context.Context, agent string) (*sdk.ListToolsResult, error) {
	ups := []string{}
	for _, up := range g.Engine.Upstreams(agent) {
		if _, ok := g.Upstreams[up]; ok {
			ups = append(ups, up)
		}
	}
	lists := make([]*sdk.ListToolsResult, len(ups))
	var wg gosync.WaitGroup
	for i, up := range ups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, cancel := context.WithTimeout(ctx, ListTimeout)
			defer cancel()
			if l, err := g.listTools(c, agent, up); err == nil {
				lists[i] = l
			}
		}()
	}
	wg.Wait()
	out := &sdk.ListToolsResult{Tools: []*sdk.Tool{}}
	for i, l := range lists {
		if l == nil {
			continue
		}
		for _, t := range l.Tools {
			if name := ups[i] + Sep + t.Name; toolName.MatchString(name) {
				c := *t
				c.Name = name
				out.Tools = append(out.Tools, &c)
			}
		}
	}
	slices.SortFunc(out.Tools, func(a, b *sdk.Tool) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// callAll is /mcp's tools/call: upstream__tool goes to that upstream as tool, decided exactly as at /mcp/{upstream}.
// The upstream must be one of the agent's, named exactly; what isn't answers as an error, and nothing is forwarded.
func (g *Gateway) callAll(ctx context.Context, agent string, p *sdk.CallToolParamsRaw, traceparent string) (*sdk.CallToolResult, error) {
	up, tool, ok := strings.Cut(p.Name, Sep)
	if _, known := g.Upstreams[up]; !ok || !known || !slices.Contains(g.Engine.Upstreams(agent), up) {
		return failed(fmt.Sprintf("No tool named %q: list the tools again", p.Name)), nil
	}
	q := *p
	q.Name = tool
	res, err := g.callTool(ctx, agent, up, &q, traceparent)
	if err != nil {
		return failed(fmt.Sprintf("%s isn't answering right now (%v): its other tools still work", up, err)), nil
	}
	return res, nil
}

func failed(text string) *sdk.CallToolResult {
	return &sdk.CallToolResult{IsError: true, Content: []sdk.Content{&sdk.TextContent{Text: text}}}
}

func (g *Gateway) setListed(upstream string, names map[string]bool) {
	g.listedMu.Lock()
	defer g.listedMu.Unlock()
	if g.listed == nil {
		g.listed = map[string]map[string]bool{}
	}
	g.listed[upstream] = names
}

// isListed says whether upstream lists a tool named exactly name: from its last list, or a new one when it's not there
// (a tool added since). An error: the upstream couldn't be asked.
func (g *Gateway) isListed(ctx context.Context, upstream, name string) (bool, error) {
	g.listedMu.Lock()
	ok := g.listed[upstream][name]
	g.listedMu.Unlock()
	if ok {
		return true, nil
	}
	s, err := g.session(ctx, upstream)
	if err != nil {
		return false, err
	}
	names := map[string]bool{}
	for t, err := range s.Tools(ctx, nil) {
		if err != nil {
			g.drop(upstream, s)
			slog.Warn("fences: upstream MCP server failed", "upstream", upstream, "err", err)
			return false, fmt.Errorf("upstream %s didn't answer", upstream)
		}
		names[t.Name] = true
	}
	g.setListed(upstream, names)
	return names[name], nil
}

func (g *Gateway) callTool(ctx context.Context, agent, upstream string, p *sdk.CallToolParamsRaw, traceparent string) (*sdk.CallToolResult, error) {
	args := map[string]any{}
	if len(p.Arguments) > 0 && string(p.Arguments) != "null" {
		var err error
		if args, err = engine.ParseObject(p.Arguments); err != nil {
			return nil, fmt.Errorf("tool arguments: %w", err)
		}
	}
	// Only a tool the upstream lists, by its exact name: a name it would read another way (another case, a space) never
	// reaches it, so a rule on the real name can't be got around
	if listed, err := g.isListed(ctx, upstream, p.Name); err != nil {
		return nil, err
	} else if !listed {
		return failed(fmt.Sprintf("No tool named %q on %s: list the tools again", p.Name, upstream)), nil
	}
	call := g.Engine.Decide(ctx, policy.Request{"agent": agent, "on": "mcp", "at": now(), "server": upstream, "tool": p.Name, "args": args})
	if !call.Allowed() {
		call.Done(upstream, nil, 0)
		return &sdk.CallToolResult{IsError: true, Content: []sdk.Content{&sdk.TextContent{Text: call.Message()}}}, nil
	}
	start := time.Now()
	res, err := g.forward(ctx, upstream, p, traceparent)
	status := "ok"
	if err != nil || res.IsError {
		status = "error"
	}
	call.Done(upstream, status, time.Since(start))
	return res, err
}

func (g *Gateway) forward(ctx context.Context, upstream string, p *sdk.CallToolParamsRaw, traceparent string) (*sdk.CallToolResult, error) {
	s, err := g.session(ctx, upstream)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	params := &sdk.CallToolParams{Name: p.Name, Arguments: p.Arguments}
	if engine.TraceID(traceparent) != "" { // the gateway's own session to the upstream: the agent's trace goes with the call
		params.Meta = sdk.Meta{"traceparent": traceparent}
	}
	res, err := s.CallTool(ctx, params)
	if err != nil {
		if ctx.Err() == nil {
			g.drop(upstream, s) // the session may be broken: reconnect next time
		}
		slog.Warn("fences: upstream MCP server failed", "upstream", upstream, "err", err)
		return nil, fmt.Errorf("upstream %s didn't answer", upstream) // the details name internal hosts: they go to the log
	}
	return res, nil
}

// session is the gateway's own session to upstream, connected on first use with the upstream's credentials.
func (g *Gateway) session(ctx context.Context, upstream string) (*sdk.ClientSession, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.sessions[upstream]; s != nil {
		return s, nil
	}
	u := g.Upstreams[upstream]
	client := sdk.NewClient(&sdk.Implementation{Name: "fences-gateway", Version: g.Engine.Version}, &sdk.ClientOptions{
		// its tools changed: list them again (in a goroutine: session holds g.mu while connecting)
		ToolListChangedHandler: func(context.Context, *sdk.ToolListChangedRequest) {
			go g.refreshCatalog(context.Background(), upstream)
		},
	})
	// ponytail: holds g.mu while connecting, so one slow upstream delays first connections to the others
	// Not the agent's request context: the session outlives the request that opened it
	s, err := client.Connect(context.WithoutCancel(ctx), &sdk.StreamableClientTransport{
		Endpoint:   u.URL,
		HTTPClient: &http.Client{Transport: headers{u.Headers, http.DefaultTransport}},
	}, nil)
	if err != nil {
		slog.Warn("fences: couldn't connect to the upstream MCP server", "upstream", upstream, "err", err)
		return nil, fmt.Errorf("upstream %s didn't answer", upstream)
	}
	if g.sessions == nil {
		g.sessions = map[string]*sdk.ClientSession{}
	}
	g.sessions[upstream] = s
	return s, nil
}

// Close ends the gateway's sessions to its upstreams.
func (g *Gateway) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for name, s := range g.sessions {
		s.Close()
		delete(g.sessions, name)
	}
}

func (g *Gateway) drop(upstream string, s *sdk.ClientSession) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sessions[upstream] == s {
		delete(g.sessions, upstream)
		s.Close()
	}
}

// headers adds an upstream's own credentials to every request to it.
type headers struct {
	h    map[string]string
	next http.RoundTripper
}

func (t headers) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range t.h {
		r.Header.Set(k, v)
	}
	resp, err := t.next.RoundTrip(r)
	if err == nil && r.Method == http.MethodPost { // a reply to one request; the GET stream is long-lived by design
		resp.Body = &capped{resp.Body, MaxResponse + 1}
	}
	return resp, err
}

// capped fails a response body once it's over MaxResponse.
type capped struct {
	io.ReadCloser
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errors.New("upstream response is over the size limit")
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.ReadCloser.Read(p)
	c.left -= int64(n)
	if c.left <= 0 {
		return n, errors.New("upstream response is over the size limit")
	}
	return n, err
}
