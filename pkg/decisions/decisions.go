// Package decisions is the decision event the gateway reports for every request, and what it may say about the
// request's arguments (spec/PROTOCOL-GATEWAY.md, Decision events and Approvals).
//
// It is a public API, imported by fences-edge at a tagged version: no gateway-only imports here.
package decisions

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/bhaviksardar/fences-gateway/pkg/policy"
)

// Unauthenticated is the decision for a request whose credential matched no agent. Its event has no agent.
const Unauthenticated = "unauthenticated"

// Event is one decision, as sent to the platform. Pointer fields are null when unset. It has no seq: pkg/queue assigns
// one when the event is queued.
type Event struct {
	At             float64  `json:"at"`
	Agent          *string  `json:"agent"`
	On             string   `json:"on"`
	Target         string   `json:"target"`
	Arguments      any      `json:"arguments"` // from Arguments
	Decision       string   `json:"decision"`
	Rule           *string  `json:"rule"`
	Reason         *string  `json:"reason"`
	BundleVersion  int64    `json:"bundle_version"`
	Degraded       bool     `json:"degraded"`
	TraceID        string   `json:"trace_id,omitempty"`   // the request's W3C trace id, recorded only: never decided on
	WouldHave      any      `json:"would_have,omitempty"` // learning mode: the policy.Decision it would have been
	ApprovalID     *string  `json:"approval_id"`
	LatencyMS      float64  `json:"latency_ms"`
	UpstreamStatus any      `json:"upstream_status"` // "ok" or "error" for MCP, the status code for HTTP, nil if not forwarded
	UpstreamMS     *float64 `json:"upstream_ms"`
}

const (
	maxTarget   = 1000 // characters of an event's target: an agent chooses tool names and paths
	maxEntries  = 50   // arguments listed in an event; a 51st entry says how many more there were
	maxValue    = 300  // characters of one reported argument value
	maxApproval = 2000 // characters of an approval summary, however many arguments
)

// Target names what a request reaches: "server/tool" (mcp), "METHOD /path" (http), "verb kind namespace/name" (k8s).
// At most 1,000 characters.
func Target(req policy.Request) string {
	s := func(k string) string { v, _ := req[k].(string); return v }
	t := ""
	switch s("on") {
	case "mcp":
		t = s("server") + "/" + s("tool")
	case "http":
		t = s("method") + " " + s("path")
	case "k8s":
		t = s("verb") + " " + s("kind") + " " + s("namespace") + "/" + s("name")
	}
	return cut(t, maxTarget)
}

// Arguments is what an event says about a request's arguments (an MCP call's args, an HTTP request's body fields):
// their sorted names by default, or with values. Names and values are each clipped to 300 characters, and at most
// 50 are listed: the agent chooses them all.
func Arguments(req policy.Request, values bool) any {
	args := arguments(req)
	keys := slices.Sorted(maps.Keys(args))
	more := len(keys) - maxEntries
	keys = keys[:min(len(keys), maxEntries)]
	if !values {
		names := []string{} // [] rather than null for no arguments
		for _, k := range keys {
			names = append(names, cut(k, maxValue))
		}
		if more > 0 {
			names = append(names, fmt.Sprintf("… %d more", more))
		}
		return names
	}
	out := make(map[string]string, len(keys)+1)
	for _, k := range keys {
		out[cut(k, maxValue)] = cut(text(args[k]), maxValue)
	}
	if more > 0 {
		out["…"] = fmt.Sprintf("%d more", more)
	}
	return out
}

func arguments(req policy.Request) map[string]any {
	key := map[string]string{"mcp": "args", "http": "body"}[fmt.Sprint(req["on"])]
	args, _ := req[key].(map[string]any)
	if args == nil {
		return map[string]any{}
	}
	return args
}

// Summary is the request, values included, for the person approving it: `POST /refunds {"amount":240,...}`. Control,
// invisible and quote-like characters are escaped, so they can't hide text or pass for JSON's own quotes. At most
// 2,000 characters. When it's too long, each value keeps its start and its end (`git status …; rm -rf /`), so padding
// can't push what matters out of view, and if the arguments still don't all fit, it says how many it leaves out.
func Summary(req policy.Request) string {
	args := arguments(req)
	head := cut(Target(req), maxTarget) + " "
	if s := escape(marshal(args)); len([]rune(head+s)) <= maxApproval {
		return head + s
	}
	keys := slices.Sorted(maps.Keys(args))
	note := func(n int) string { return fmt.Sprintf(" (%d more arguments not shown)", n) }
	budget := maxApproval - len([]rune(head)) - len([]rune(note(len(keys)))) - 2
	// Each argument's share of what's left, most of it for the value: "key":"value", plus a comma
	each := max(budget/len(keys)-6, 48)
	keyCap := min(each/4, 100)
	var parts []string
	used := 0
	for _, k := range keys {
		entry := escape(marshal(map[string]string{middle(k, keyCap): middle(text(args[k]), each-keyCap)}))
		entry = entry[1 : len(entry)-1] // "k":"v"
		if n := len([]rune(entry)) + 1; used+n > budget {
			break
		} else {
			used += n
		}
		parts = append(parts, entry)
	}
	s := head + "{" + strings.Join(parts, ",") + "}"
	if left := len(keys) - len(parts); left > 0 {
		s += note(left)
	}
	return s
}

// middle cuts s to n characters by taking them out of its middle: what a long value starts and ends with both show.
func middle(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	h := (n - 1) / 2
	return string(r[:h]) + "…" + string(r[len(r)-(n-1-h):])
}

// RequestHash is the SHA-256 of the request without `at`, as JSON with sorted keys and no whitespace. An approval
// applies only to a request with the same hash.
func RequestHash(req policy.Request) string {
	r := maps.Clone(req)
	delete(r, "at")
	sum := sha256.Sum256([]byte(marshal(r)))
	return hex.EncodeToString(sum[:])
}

// marshal is JSON with sorted keys, no whitespace and no HTML escaping. Values decoded from JSON always marshal.
func marshal(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Sprint(v)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func text(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return marshal(v)
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// escape writes control, format and quote-like characters as JSON escapes (”), as the SDK does.
func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Pi, unicode.Pf) || strings.ContainsRune("＂ʺ˝〃", r):
			if r > 0xFFFF {
				hi, lo := utf16.EncodeRune(r)
				fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
