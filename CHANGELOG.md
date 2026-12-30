# Changelog

Changes to `spec/` and `pkg/` are listed here, because other repos pin them: `fences-edge` imports `pkg/` and follows `spec/`, and `fences-platform` checks against `spec/`. Entries that affect `fences-edge` are marked **(edge)**.

## Unreleased

- `spec/PROTOCOL-GATEWAY.md`, `pkg/bundle`, `pkg/sync`, `internal/engine`, `internal/mcp` **(edge)**: one link and sign-in. `/mcp` lists every upstream the agent may reach as `<upstream>__<tool>` (`mcp.Sep`), each listed in parallel (`ListTimeout`); a call is decided as the real upstream and tool, and on either path only a tool the upstream listed by exactly that name is forwarded. The `oauth_token` credential (`Credential.ExpiresAt`) holds until it expires and only while `Store.Synced` is within `engine.OAuthFresh` (60 s; `Store.MarkSynced` after each sync that leaves the store current). `Engine.Agent` with upstream `""` means any of the agent's; `Engine.Upstreams`. `Gateway.PublicURL`/`AuthServer`, `Gateway.Metadata` (RFC 9728) and the 401's `resource_metadata`. `health.public_url`, `health.upstreams`; `supports` lists `oauth`. Config `public_url`, `trust_proxy`, `limits`, `demo_billing` (`internal/demo`), `FENCES_GATEWAY_CONFIG`, `PORT`, the off switch (`FENCES_GATEWAY_OFF`, `<data_dir>/OFF`), `-healthcheck`. Catalogs are listed at start and every `CatalogEvery` (`RunCatalogs` wasn't started before). An upstream's name can't contain `__`.

- `spec/PROTOCOL-GATEWAY.md`, `pkg/notice`, `pkg/bundle`, `internal/engine` **(edge)**: quarantine notices. `notice.Verify`, `notice.Relay` (keeps notices on disk, applies each once, passes each to every configured peer until it has it; `Relay.Handler` for `POST /peer/notices`). `bundle.VerifySigned` checks any envelope; `Bundle.Group`. `Engine.Notice` quarantines an agent until a bundle issued after the notice. Config `peers` (`listen`, `urls`, `cert_file`, `key_file`, `ca_file`): mutual TLS, TLS 1.3, only the group's CA. `supports` lists `notices`.

- `spec/PROTOCOL-GATEWAY.md`, `pkg/bundle`, `internal/engine` **(edge)**: leases. `Bundle.LeaseS` and `Bundle.OnLeaseExpired`; `bundle.Lease` counts time since the last bundle accepted (monotonic while running, persisted, never moved back by the wall clock) and `Store.Lease` wires it in; `Store.Apply` accepts a renewal (the same version, a later `issued_at`). The engine applies `ask` or `deny` once a lease runs out, reports `health.lease` and `safe_mode`, and `supports` lists `leases`. An edge sets `Store.Lease` to enforce its device's lease; left nil, nothing expires.

- `spec/PROTOCOL-GATEWAY.md`, `spec/PROTOCOL.md`, `pkg/queue` **(edge)**: store and forward. A full queue drops routine allows first (no approval, learning or fail-mode involved) and keeps denials, quarantines and approvals. It's capped by bytes as well as count (`Queue.SetMaxBytes`, config `max_queued_bytes`, default 256 MB). Drops are kept as gaps (`Queue.Gaps`, `Queue.GapsSent`, `Queue.HasGaps`; an older queue file gains the columns, its events counted as not routine) and sent with decision events as `gaps`, so the platform can show what was lost and when. The SDK protocol adds `decision_id`, `at` and `span_id`, and the platform marks events more than 5 minutes late and doesn't page on them.

- `spec/PROTOCOL.md`: handoffs between agents. A run names the run that handed it work in `context` (`fences.parent_run_id`, `fences.trace_id`), carried between agents by `traceparent` and `X-Fences-Parent-Run`. Said by the agent, never proof; nothing is decided from it.
- `spec/PROTOCOL-GATEWAY.md`, `pkg/decisions`, `internal/engine`, `internal/mcp`, `internal/proxy` **(edge)**: a decision event carries the `trace_id` of the request's `traceparent`. The HTTP proxy already forwards the header; an MCP call's goes with the call to the upstream. It never decides anything.

- `spec/rules/README.md`, `spec/rules/schema.json`, `pkg/policy`, `conformance/reference.py` **(edge)**: learning mode. A policy's `learning` lists agent and server pairs with an end time. Until then, an MCP call the policy would ask about, or deny by default, is allowed and reported with `would_have`. A quarantine, a deny rule and a limit still stop it, and it ends at `until` by the engine's clock, platform or not. `Decision.WouldHave`, `Policy.Learning`. `tools/list` shows what learning would let through. Decision events carry `would_have`. Health reports `supports: ["catalogs", "learning"]`, and the platform sends `learning` only to gateways that list it. Eight new conformance cases (spec/conformance/learning.json), and the reference engine and schema agree.

- `spec/PROTOCOL-GATEWAY.md` **(edge)**: sync may carry `catalogs`: what each MCP upstream lists (name, description, input names), sent only when its digest changes, with limits. It's the upstream's word: nothing is decided from it. The platform proposes access from tool names for an owner to review. `internal/mcp` lists each upstream at start, every 10 minutes (`CatalogEvery`) and on `tools/list_changed`; `pkg/sync` adds `Catalog`, `Syncer.Catalogs` and `Syncer.CatalogsSent` (optional: an edge that sets neither sends none).

Fixes from a security audit of 0.1.0. Each was reproduced first:
- `spec/rules/README.md`, `internal/proxy` **(edge)**: an `http` path with a `.` or `..` segment, a backslash or a NUL is refused. Before, `/public/%2e%2e/admin` was decided as `/public/../admin`, which matched a `/public/*` allow rule, and the API served `/admin`.
- `spec/rules/README.md`, `pkg/policy`, `internal/engine` **(edge)**:
  - Repeated keys are compared ignoring case (Unicode simple folding, `policy.Fold`).
  - A field path falls back to the one key equal to it ignoring case.
  - Before, `{"amount": 50, "AMOUNT": 100000}` was decided at 50 while a Go API refunded 100,000. A lone `"AMOUNT"` also escaped `body.amount` rules.
  - There's one new conformance case, and the reference engine agrees.
- `spec/PROTOCOL-GATEWAY.md`, `pkg/sync`, `internal/engine` **(edge)**: an approval request the platform answers with a 4xx, `429` included, is denied. `on_unavailable` is only for a platform that can't be reached. Before, an agent could flood approval requests until it was rate-limited, then go ahead unapproved. `pkg/sync` adds `ErrThrottled`.
- `pkg/policy` **(edge)**: a rule's `reason` is limited to 500 characters, not bytes, as the schema and the platform count it. Before, a policy the platform accepted could be refused by the gateway, which then kept every older bundle, revoked agents included. The platform now also refuses condition numbers a float can't hold.
- `cmd/fences-hook`: only an explicit allow lets a call run. Before, `{"allowed": false}` with no message, `{}` or `null` let it run.
- `internal/engine`: a limit count's key is a hash of the agent's `per` values. Before, 200 requests with huge values held 200 MB.
- `internal/mcp`: an agent's MCP sessions close after 10 idle minutes, and an agent opens at most 60 a minute. Before, sessions were never freed.
- `pkg/decisions` **(edge)**: when a summary is too long, each value keeps its start and its end, and the arguments left out are counted. Before, padding hid `&& curl … | sh` behind `git status …`, and 200 junk arguments pushed `to_account` out of view.
- `pkg/queue`: events are stored without HTML escaping. Before, each `<` an agent sent took six bytes.

Fixes from a review of 0.1.0:
- `spec/rules/README.md`, `pkg/policy` **(edge)**: a negative amount counts as over a `sum` limit. Before, `{"amount": -1000}` was allowed and lowered the running total, so the next $1,500 fit under a $500 cap. There are two new conformance cases, and the reference engine agrees.
- `pkg/policy` **(edge)**: `LimitKey` writes a missing `per` value so that no JSON value can match it. Before, an object `{"\u0000missing": true}` could.
- `internal/engine`:
  - A caller's deadline running out while it waits on an approval ends the wait. Before, it was taken as "the platform can't be asked", so `on_unavailable: allow` let the call through without approval.
  - A request still deciding with the previous bundle no longer wipes the limit counts the new bundle keeps. Before, a cap could let every request through while bundles switched.
  - Kubernetes approvals that are never retried are forgotten after 10 minutes.
- `internal/proxy`:
  - Headers that frameworks read as another method or path (`X-HTTP-Method-Override`, `X-Original-URL`, `X-Rewrite-URL` and similar) are removed before forwarding.
  - Upstream errors no longer name internal hosts to the agent, in MCP too. They're logged instead.
- `cmd/fences-gateway`: upstream and API names are letters, digits, `_ . -`, and don't start with `.`. Before, `..` or `{x}` got through.

## 0.1.0 (2026-10-31)

The first release: `pkg/` is the API `fences-edge` builds on, and `spec/` at this tag is what `fences-platform` checks against.

- `spec/PROTOCOL-GATEWAY.md` **(edge)**: replicas. An enrollment token can enroll several gateways, as one group whose agents are assigned together. A group shares limit counts through a store that speaks the Redis protocol. Each request is reserved before it's decided and released if it isn't allowed, so a race can only make the group stricter. If the store is unreachable, each replica counts locally and marks its decisions degraded.
- `internal/shared`: the shared count store, with a stdlib-only Redis protocol client and two Lua scripts. `cmd/fences-gateway` takes `shared_limits`, and expands `${NAME}` in `name`. The Helm chart takes `replicas` and `sharedLimits`, and refuses more than one replica without shared limits. `docs/replicas.md` covers it.
- `pkg/policy` **(edge)**: `DecideCounts` decides with limit counts the caller keeps. `Counts`, `HistoryCounts`, `Rule.CountsToward`, `Rule.LimitKey` and `Rule.Amount` are added. `Decide` is unchanged. `spec/rules/README.md` allows an engine that keeps counts to count a changed rule from the change.
- `cmd/fences-gateway`: on shutdown, calls held for an approval are denied at once ("approval wait ended"), and requests still open after 2 seconds are cancelled. A restart with a held call took 10 seconds and returned an error, and now takes about 2. `chaos_test.go` covers it, along with the platform being unreachable (the cached bundle keeps working, approvals fail closed, and a restart serves from disk), the upstream going down and coming back, and events kept across a restart (`docs/chaos.md`).
- Releases: one tag builds the image with an SBOM and provenance, signs it with Sigstore (keyless), and publishes the Helm chart to `oci://ghcr.io/bhaviksardar/charts`. The `pkg/` module is versioned by the same tag, which must match the chart and this file. `docs/security-review.md` reviews the threat model.
- `spec/PROTOCOL-GATEWAY.md` **(edge)**: the `header` credential type is reserved, since the platform doesn't issue one yet.
- `internal/engine` keeps running counts per limit instead of every allowed request. A decision with an hour-long limit at 1,000 requests a second went from a full scan of the history under the lock, which collapsed in about 30 seconds, to 0.024 ms p99. It holds 16 bytes per counted request. `docs/load-test.md` has the numbers.
- `spec/PROTOCOL-GATEWAY.md`, `pkg/sync` **(edge)**: on `401`, a client keeps the last good bundle and tries again once a minute, instead of stopping until restarted, so a corrected clock recovers. The default `sync_interval_s` is 2 seconds, not 15.
- `spec/rules/README.md` **(edge)**: how an admission request maps to a `k8s` request. Its `verb` is the operation, and the API server sends a patch as `update`. The agent is the one whose `k8s_service_account` is the authenticated username.
- `spec/PROTOCOL-GATEWAY.md` **(edge)**: Kubernetes reads come from the audit log as `allow` events with the reason "Seen in the cluster's audit log". Containment acts on bindings labeled `fences.dev/containment=write`, and moves the service account into the `fences.dev/removed-subjects` annotation and back.
- `spec/rules/README.md` **(edge)**: an `http` request has `server`, the API's name in the gateway's config. Its `path` is decoded, `query` values are strings, and a repeated query parameter is refused.
- `spec/rules/README.md` **(edge)**: a tool call reported through a hook (Claude Code's `PreToolUse`) is an `mcp` request with `server` set to the hook's name, `claude-code` by default.
- `spec/PROTOCOL-GATEWAY.md` **(edge)**: argument names are clipped to 300 characters, as values are. An `acked_seq` above the highest `seq` sent counts as that `seq`.
- `spec/PROTOCOL-GATEWAY.md` **(edge)**: an event for an agent the gateway doesn't serve isn't stored, and the rest of its batch is. The reply says how many in `not_served`. Any other 4xx answer to a batch drops it, so it can't hold up the queue behind it. An event's `target` is at most 1,000 characters, its `arguments` at most 50 entries, and a batch at most 512 KB.
- `pkg/queue` **(edge)**: `Batch(n, maxBytes)` takes a size limit, so this is a breaking change before the first release. `pkg/sync` drops a batch the platform rejects with a 4xx (other than 429) and adds `ErrRejected`. `pkg/decisions` clips `target` and lists at most 50 arguments.
- `spec/rules/README.md`: a gateway refuses `args` or `body` that repeat a key.
- `spec/rules/README.md`: a new section, Possible requests, says which tools `tools/list` hides.
- `pkg/policy`: the rules engine in Go **(edge)**. `Parse` rejects what `spec/rules/schema.json` rejects (apart from repeats in `quarantined` and `days`, which change nothing), plus duplicate ids, and data after the policy. `Decide` follows `spec/rules/README.md`, Deciding. It passes every policy case in `spec/conformance/`, which `conformance/conformance_test.go` checks in CI. Run limits aren't in it: the gateway doesn't enforce them.
- `pkg/policy`: `Possible` says whether a partly known request could ever be allowed, for `tools/list` filtering.
- `pkg/bundle` **(edge)**. `Verify` checks a bundle's signature over the exact payload bytes, its key, its `gateway_id` and its policy. `Store` keeps the current bundle, refuses any version that isn't newer, and keeps the last good bundle on disk, written atomically with mode `0600`. A newer bundle takes effect even if saving it fails, since it may carry a quarantine. Unknown payload fields are ignored, so the platform can add some.
- `pkg/decisions` **(edge)**. `Event` is the decision event, with unset fields sent as `null`. `Target` builds the `target` string for each subject. `Arguments` gives argument names by default, or values, with names and values clipped to 300 characters. `Summary` is the approval text, ported from the SDK's: every argument is shown, long values are cut, control, invisible and quote-like characters are escaped, and the whole is at most 2,000 characters. `RequestHash` is the approval's `request_hash`. Arguments are listed in key order, because a decoded JSON object doesn't keep the order it was sent in.
- `pkg/queue` **(edge)**: the SQLite event queue. `Push` gives each event its `seq`, which is never reused, even after a restart. `Batch` returns the oldest events with their `seq`, and `Ack` deletes up to `acked_seq`, capped at the highest `seq` sent. The database file is created with mode `0600`. Once the queue reaches its max (100,000 by default), the oldest events are dropped and counted in `Dropped`, so `Push` never blocks. A push takes about 20 µs. The first dependency is `modernc.org/sqlite`, which is pure Go so builds need no cgo. Go 1.26 is now the minimum. `decisions.Event` has no `Seq` field any more: the queue adds it.
- `pkg/sync` **(edge)**: talking to the platform, for `gateway` and `device` clients.
  - `Enroll` creates the client's Ed25519 key and saves its identity with mode `0600`. `Post` signs every request.
  - The URL must be https, or http to localhost, and redirects are never followed.
  - `Syncer` runs the heartbeat and bundle pull: ±20% jitter, every 2 s while an approval is pending, 1 s backoff doubling to 5 minutes with full jitter, and a circuit that opens after 5 failures and then tries once a minute.
  - A command is applied once and acknowledged each time the platform re-sends it. A malformed command is skipped. On `401`, syncing stops and an error is logged every minute.
  - `Ship` sends queued events every 2 s, or once 100 are waiting, up to 500 per batch. A `409` counts as acknowledged, and a `403` batch is dropped and logged. A reply without `acked_seq` keeps the batch queued.

### Gateway (`internal/`, not a public API)

- `internal/mcp`: the MCP gateway. It serves one remote MCP server per upstream, at `/mcp/{upstream}`, over streamable HTTP. The agent is identified from its Fences token on every request, and may reach only the upstreams assigned to it. `tools/list` hides what isn't possible, and `tools/call` is decided before it's forwarded. A denied call gets an MCP error result carrying the reason. Upstream credentials stay in the gateway's config. Arguments that repeat a key are refused. A reply from an upstream is capped at 16 MB, and a call at 2 minutes.
- `internal/engine`: decisions for every surface. It covers quarantine commands that hold until a newer bundle, limit history reserved before forwarding, approvals held up to `approval_timeout_s` and decided again once granted, `on_unavailable` when the platform can't be asked, and a decision event for every request. Unauthenticated events are capped at 10 a second. It also keeps the metrics for health.
- `internal/approvals`: approval requests, and answers delivered by command.
- `internal/hook`: `POST /hook/{name}` decides a tool call an agent reports before making it itself, with the same limits, approvals, quarantine and events as an MCP call. Nothing is forwarded. The agent must be assigned `{name}` as an upstream. `internal/engine` finds the agent from its token (`Agent`), for every surface.
- `internal/proxy`: the HTTP API gateway. It's a reverse proxy per API at `/http/{api}/{path...}`, configured under `apis`. Each request is decided on its method, path, query and JSON body before it's forwarded, with the same limits (including `sum` caps reserved before forwarding), approvals, quarantine and events as MCP. A body that is a JSON object is decided on whatever its Content-Type says. The agent's token is removed and the API's headers from the config are added. Protocol upgrades (WebSocket) are refused. Denied requests get `403`, rate-limited ones `429`, and an unreachable API `502`. A 5xx counts as an upstream error in health. `docs/http-proxy.md` covers it.
- `internal/k8s`:
  - `POST /k8s/admit` is the validating admission webhook for agents' service accounts.
  - Approvals that can't be held are refused at once and allowed on the retry after the grant. `internal/engine` adds `ServiceAccount` and `approveLater`, and `internal/approvals` adds `Send`.
  - Containment moves a quarantined agent out of its labeled write bindings and back on release, and its result goes in the quarantine's second ack.
  - `POST /k8s/audit` records reads from the API server's audit webhook.
  - `cmd/fences-gateway` takes `tls` and `kubernetes` settings, and the Helm chart's `kubernetes.enabled` sets up the webhook, TLS and RBAC. `docs/kubernetes.md` covers it.
- `cmd/fences-hook`: a Claude Code `PreToolUse` hook. It asks the gateway, and blocks the call with the reason Claude is shown if it isn't allowed. It fails closed. File paths are relative inside the project and absolute outside it. `docs/claude-code.md` covers setup, with an example policy in `docs/examples/claude-code.json`.
- `cmd/fences-gateway`: a config with no upstreams is valid, for a gateway that only answers hooks.
- `cmd/fences-gateway`: the gateway process.
  - It reads a JSON config, which rejects unknown keys, and header values can name environment variables, written `${CRM_TOKEN}`. Only that form is expanded, so a secret can contain a bare `$`.
  - On first start it enrolls with `FENCES_ENROLL_TOKEN`, and `pinned_signing_keys` override the keys from enrollment.
  - It keeps its identity, the last good bundle and the event queue in `data_dir`, runs sync and event shipping, and serves `/mcp/{upstream}`, `/healthz` and `/readyz` (`503` until there's a bundle). It shuts down cleanly on SIGTERM.
- `Dockerfile`: a multi-arch image (amd64 and arm64) on distroless, running as a non-root user, about 15 MB. `release.yml` builds and pushes it to GHCR on a `v*` tag, with the image tagged without the `v`.
- `deploy/helm/fences-gateway`: a chart.
  - It runs a StatefulSet, so the identity, bundle and queue survive restarts on a volume. It has one replica, because each replica is its own enrolled gateway until Phase 7.
  - The enrollment token and upstream secrets come from Secrets.
  - The pod runs on a read-only root filesystem with no capabilities, and `/readyz` is its readiness probe.
  - CI lints the chart.
- `pkg/sync` has an example program for `fences-edge` to copy, compiled with the tests. Every exported name in `pkg/` has a doc comment.

## v0.0.1 (specs only, no gateway code)

- `spec/PROTOCOL.md`: the SDK ↔ server protocol, moved from `fences` with its history, unchanged.
- `spec/PROTOCOL-GATEWAY.md`: first version **(edge)**. It covers enrollment, signed requests, sync, signed bundles, decision events, approvals, the `quarantine` and `approval` commands, and fail mode. A quarantine is released by a new bundle, never by a command.
- `spec/rules/`: the rules spec and its JSON Schema **(edge)**. It covers subjects `mcp`, `http` and `k8s`, conditions, time windows, rate and amount limits, and the decision order. It also covers run limits (checkpoint and guard), as the SDKs and the platform already enforce them.
- `spec/conformance/`: 109 cases. They run against the reference engine (`conformance/reference.py`) in CI. The run-limit cases also pass against `agentfences` 0.9.2's own checks.
