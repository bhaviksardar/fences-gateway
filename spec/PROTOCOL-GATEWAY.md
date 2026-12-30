# Fences Gateway ↔ platform protocol

What a Fences Gateway (or a Fences Edge device) sends to the Fences platform, and what it expects back. The gateway in this repo and the platform in `fences-platform` both implement this file. When they disagree, fix one of them, or change this file first.

The gateway decides every request locally, from a signed policy bundle it pulls from the platform ([rules/README.md](rules/README.md)). The platform is never on the hot path. It issues bundles, receives decision events, answers approvals and sends quarantines.

The SDK's protocol is a separate file, [PROTOCOL.md](PROTOCOL.md). This one reuses its ideas (commands with `id`s, acknowledgements, approvals), adapted to a long-lived process that serves many agents.

---

## Conventions

- **Transport:** HTTPS, `POST` with a JSON body, JSON responses. The gateway waits 5 seconds per request.
- **Version:** every request carries `X-Fences-Client: gateway/0.1.0` (`device/0.1.0` from Fences Edge).
- **Auth:** enrollment uses a one-time token. Every request after that is signed with the gateway's own key (see Signing requests).
- **Ownership:** a gateway only receives bundles, commands and approvals for the agents its team assigned to it, and can only report for those agents. An approval request for any other agent is rejected (`403`). An event for any other agent isn't stored, and the rest of its batch is (see Decision events): an agent unassigned or revoked while its events were queued mustn't cost the others theirs.

| Response | What the gateway does |
|---|---|
| 2xx with JSON | Uses the body |
| 401 | Its key was revoked or never enrolled, or its clock is more than 300 seconds off. It keeps enforcing the last good bundle, tries again once a minute and logs an error each time, so a corrected clock recovers without a restart. It never fails open because of this. |
| 403 | The request named an agent this gateway doesn't serve. It drops that request and logs it. |
| Any other 4xx (400, 413, 422) | The platform will never accept this request as it is. A batch of events is dropped and logged, so it can't hold up the queue behind it. Other requests count as failed. |
| 409 | A repeat the platform already has. Treated as success. |
| 429, 5xx, timeout, non-JSON | Backs off and retries (see Sync) |

---

## Enrollment: `POST /api/gateways/enroll`

Sent once, at first start. The gateway creates an Ed25519 key pair and keeps the private key on disk (mode `0600`). The private key never leaves the gateway.

```json
{"token": "fge_...", "kind": "gateway", "name": "prod-mcp-1", "public_key": "<base64, 32 bytes>", "version": "0.1.0"}
```

- `token`: created in the dashboard. It enrolls as many gateways as it was made for (one by default), and expires after 24 hours. Gateways enrolled with the same token are **replicas** of one group (see Replicas).
- `kind`: `gateway` or `device`.

**Response:**
```json
{"gateway_id": "gw_8f2c...", "signing_keys": [{"key_id": "k1", "public_key": "<base64>"}], "sync_interval_s": 2}
```

`signing_keys` are the platform's public keys for verifying bundles. A gateway configured with `pinned_signing_keys` uses only those and ignores the list here, so a platform that swaps keys can't push a bundle (threat model, [decisions.md](../docs/decisions.md)).

A used-up, expired or unknown token gets `401`.

## Signing requests

Every request after enrollment carries:

| Header | Value |
|---|---|
| `X-Fences-Gateway-Id` | `gateway_id` |
| `X-Fences-Timestamp` | Unix seconds |
| `X-Fences-Signature` | base64 Ed25519 signature, with the gateway's key, of `POST\n<path>\n<timestamp>\n<hex sha256 of the body>` |

The platform rejects a request with `401` if its timestamp is more than 300 seconds from the platform's clock, if the signature is bad, or if the gateway is revoked. A request replayed within those 300 seconds does no harm: syncs are reads, events are deduplicated by `seq`, and approval requests by `approval_id`.

---

## Sync: `POST /api/gateways/sync`

This is the gateway's heartbeat and bundle pull in one request. It's sent every `sync_interval_s` (default 2 s, so a quarantine reaches the gateway within about 2 seconds) with ±20% jitter, and every 2 s while an approval is pending.

```json
{"bundle_version": 41,
 "acks": [{"id": "quarantine:support-bot:1793610000", "type": "quarantine", "received_at": 1793610001.2}],
 "health": {"version": "0.1.0", "uptime_s": 86400, "queue_depth": 12, "dropped_events": 0, "bundle_error": null,
            "decisions_per_s": 140.5, "p99_added_ms": 1.8, "upstream_errors": {"crm": 0, "mail": 3}}}
```

**Response:**
```json
{"bundle": {...}, "commands": [...]}
```
- `bundle` is present only when the platform has a newer version than `bundle_version`.
- `health.supports` lists what the gateway understands beyond the first version of this protocol: `catalogs`, `learning`, `leases`, `notices`, `oauth`. The platform puts a policy's `learning` only in bundles for gateways that list `learning` (an older one refuses a policy with a field it doesn't know, and keeps its last bundle), and signs agents in only for gateways that list `oauth`.
- `health.upstreams`: the names of its configured upstreams, sorted: what an agent that signs in may be given.
- `health.public_url`: the gateway's address as agents reach it (`https://host`), when it's configured. The platform signs agents in for `<public_url>/mcp` and issues their tokens to this gateway alone; it ignores an address another of its gateways already has.
- `commands` works as in PROTOCOL.md: commands are derived from state and re-sent until the gateway acknowledges them.

**Tool catalogs.** A gateway serving MCP upstreams reports what each one lists, so the platform knows a tool exists before an agent calls it:

```json
{"bundle_version": 41, "acks": [], "health": {...},
 "catalogs": [{"upstream": "crm", "listed_at": 1793610000.5, "digest": "3f2a...", "truncated": false,
               "tools": [{"name": "get_ticket", "description": "Reads a ticket", "inputs": ["id"]},
                         {"name": "delete_ticket", "description": "", "inputs": ["id", "reason"]}]}]}
```

- The gateway lists an upstream's tools (`tools/list`, every page) at start, when the upstream sends `notifications/tools/list_changed`, and every 10 minutes.
- It sends an upstream's catalog only when its `digest` differs from the last one a sync carried successfully. After a restart it sends each once.
- `digest` is the lowercase hex SHA-256 of the catalog's `tools`, sorted by `name`, as compact JSON. The platform treats it as opaque.
- `inputs` are the top-level property names of the tool's `inputSchema`. Nothing else from the schema is sent.
- Limits: 64 catalogs a sync, 500 tools a catalog, a `name` of 200 characters, a `description` cut to 1000 characters, 100 `inputs` of 100 characters each. A catalog with more tools sends the first 500 by name and `truncated: true`.
- `catalogs` is optional. A platform that doesn't know it ignores it. The platform drops a catalog it can't read, never the sync.
- **The catalog is the upstream's word.** Names, descriptions and annotations may be hostile. Neither side decides anything from them: the platform may *propose* access from tool names for a person to review, shows descriptions as text, and never gives them to a model as instructions. `tools/list` filtering still uses names and the policy only.

**When it fails** (network error, `429`, `5xx`), the gateway retries with exponential backoff: 1 s, doubling, up to 5 minutes, with full jitter. After 5 failures in a row, the circuit opens and the gateway tries once a minute until a sync succeeds. Throughout, it keeps enforcing its last good bundle (see Fail mode).

## Bundles

```json
{"key_id": "k1", "payload": "<base64 of the payload's JSON bytes>", "signature": "<base64 Ed25519 signature of those bytes>"}
```

The gateway verifies the exact bytes it received, then parses them. It never re-serializes before checking. The payload:

```json
{"version": 42, "gateway_id": "gw_8f2c...", "issued_at": 1793610000,
 "agents": {
   "support-bot": {"credentials": [{"type": "token", "sha256": "9c1e..."}], "upstreams": ["crm", "mail"]},
   "sre-bot": {"credentials": [{"type": "k8s_service_account", "name": "system:serviceaccount:ops:sre-bot"}]},
   "refund-vendor": {"credentials": [{"type": "header", "header": "X-Api-Key", "sha256": "71ab..."}]},
   "claude-billing": {"credentials": [{"type": "oauth_token", "sha256": "4d0f...", "expires_at": 1793610600}], "upstreams": ["billing"]}
 },
 "policy": {"default": "deny", "quarantined": [], "rules": [...]},
 "approval_timeout_s": 600}
```

| Field | Meaning |
|---|---|
| `version` | Increases by at least 1 with every new bundle for this gateway. |
| `agents` | Every agent this gateway serves, and how to recognize it. A **token** is one Fences issued, sent by an MCP client as `Authorization: Bearer`. A **header** is an API key the vendor sends in a named header (reserved: the platform doesn't issue these yet, and a gateway refuses a request that offers only one). An **oauth_token** is an access token the platform issued when a person connected the agent by signing in (see One link and sign-in): it holds until `expires_at`, and only while the gateway has synced within the last 60 seconds. Only SHA-256 hashes are in the bundle, never the secrets. |
| `upstreams` | The upstream MCP servers (names from the gateway's config) the agent may reach. Upstream credentials stay in the gateway's config and are never in a bundle. |
| `policy` | A policy, per [rules/README.md](rules/README.md). |
| `approval_timeout_s` | How long a call waits for an approval before it's denied. |
| `group` | Optional. The gateways that pass quarantine notices to each other: a replica group's id, or the gateway's own. See Quarantine notices. |
| `lease_s`, `on_lease_expired` | Optional. How long the bundle may be used without a fresh one, and what happens after: `keep` (go on deciding with it, as with no lease), `ask` (every call it would allow needs an approval) or `deny` (every call is denied). See Leases. |

**Accepting a bundle.** The gateway accepts a bundle only if all of these hold:
- `key_id` is a signing key it trusts
- the signature verifies
- `gateway_id` is its own
- `version` is greater than the version it has, or the same `version` with a later `issued_at` (a **renewal**: the platform re-signs the bundle it has, to renew its lease)
- the policy is valid per the [rules spec](rules/README.md) and [schema](rules/schema.json)

Otherwise it keeps the bundle it has and reports why in `health.bundle_error`. An older version is always refused, so a replayed bundle can't roll the policy back.

An accepted bundle is written to disk atomically (a temp file, then a rename) as the **last good bundle**, and applied to the next request. Requests already in flight finish under the bundle they started with.

**Identity.** Each request's agent comes from the credential it presents, matched against `agents`, never from anything the agent says about itself. If the credential matches no agent, the request is refused (`401` over HTTP, an MCP auth error, a denied admission). It's recorded as a decision with `agent: null` and `reason: "unknown credential"`.

---

## Decision events: `POST /api/gateways/decisions`

One event for every request the gateway decides. Events go into a local SQLite queue before the request is answered. They're sent in batches every 2 s, or as soon as 100 are waiting, up to 500 per batch.

```json
{"events": [
  {"seq": 1048, "at": 1793610000.12, "agent": "support-bot", "on": "mcp", "target": "crm/get_ticket",
   "arguments": ["id"], "decision": "allow", "rule": "crm-reads", "reason": null, "bundle_version": 42,
   "degraded": false, "approval_id": null, "latency_ms": 0.8, "upstream_status": "ok", "upstream_ms": 212}
]}
```

| Field | Meaning |
|---|---|
| `seq` | Per gateway: starts at 1, increases by 1, is stored on disk and never reused. |
| `on`, `target` | `mcp`: `server/tool`. `http`: `METHOD /path`. `k8s`: `verb kind namespace/name`. |
| `arguments` | Argument (or body field) **names only**, by default. With `report_argument_values: true` in the gateway's config, it's an object of the values instead. Names and values are each clipped to 300 characters. |
| `decision`, `rule`, `reason` | From the rules spec, plus `unauthenticated` (unknown credential). |
| `degraded` | `true` if the fail mode decided this, not the policy (see Fail mode). |
| `trace_id` | The W3C trace id of the request's `traceparent` header (32 lowercase hex), if it carried a valid one. Recorded, passed through to the upstream with the header, and never used to decide anything. |
| `would_have` | Only in learning mode (rules spec, Deciding step 8): `{decision, rule, reason}`, what the policy would have decided. The call was allowed and forwarded. |
| `latency_ms` | Time the gateway added: policy, queue and bookkeeping. It doesn't include the upstream. |
| `upstream_status` | `ok` or `error` for MCP, the status code for HTTP, `null` for a k8s admission or when the call wasn't forwarded. |

**Kubernetes reads** never reach the admission webhook, so the gateway records them from the cluster's audit log: an event with `decision: "allow"`, `rule: null`, `reason: "Seen in the cluster's audit log"`, and the API server's response code in `upstream_status`. The audit log names the resource, not the kind, so the target reads `list pods shop/`. Fences didn't decide these, and they don't count against limits.

**Size.** An event's `target` is at most 1,000 characters and its `arguments` at most 50 entries; the gateway clips them (a cut `target` ends in `…`, and a 51st entry says how many more there were). A batch is at most 512 KB of JSON, so it stays inside the platform's request limit.

**Response:** `{"acked_seq": 1048, "not_served": 0}`, the highest `seq` up to which the platform has stored every event. The gateway deletes events up to it and sends the rest again. An `acked_seq` above the highest `seq` the gateway has sent is taken as that `seq`, so a wrong answer can't delete events that were never sent. Delivery is **at least once**, and the platform stores each `(gateway_id, seq)` once. `not_served` counts the batch's events for agents this gateway doesn't serve, which weren't stored.

**When the queue is full.** If the platform is unreachable for a long time, the queue keeps up to 100,000 events and 256 MB of them (both configurable: `max_queued_events`, `max_queued_bytes`; a small device sets the second). Past either, it drops **routine** events first, oldest first: an `allow` with no `approval_id`, no `would_have` and not `degraded`. Everything else (denials, quarantines among them, approvals, rate limits, unknown credentials, learning-mode and fail-mode decisions) is dropped only once no routine event is left, oldest first. Drops are counted in `health.dropped_events`. It never blocks requests because the queue is full.

**Gaps.** What was dropped is recorded as a gap, kept on disk with the queue, and sent with the next batch (a batch may be only gaps):

```json
{"events": [...],
 "gaps": [{"id": 3, "dropped": 312, "routine": 300, "first_at": 1793606400.0, "last_at": 1793613600.0}]}
```

| Field | Meaning |
|---|---|
| `id` | Per gateway: increases, stored on disk, never reused. The platform stores each `(gateway_id, id)` once. |
| `dropped`, `routine` | How many events were dropped, and how many of them were routine. |
| `first_at`, `last_at` | The `at` of the earliest and latest event dropped: "312 events lost between 2:00 and 4:00". |

- Drops go into the newest gap until a batch carries it; after that, a new gap starts.
- A gap is deleted once a batch carrying it is answered `200`, and sent again otherwise. At most 50 gaps a batch.
- `gaps` is optional. An older platform ignores it; the drops are still in `health.dropped_events`.

**Late events.** An event the platform receives more than 5 minutes after its `at` is stored at its `at`, marked as arrived late (`fences.late`). It counts towards incidents and rules like any other, but doesn't page anyone or fire automations: a late incident says so on its timeline instead.

**On the platform:** each event becomes a span on a synthetic run for that agent, one run per agent per hour. That way incidents, detectors and replay work as they do for SDK runs.

---

## Approvals: `POST /api/gateways/approvals`

Sent when the policy says `require_approval`.

```json
{"approval_id": "0c3e...", "agent": "refund-vendor", "on": "http", "target": "POST /refunds", "rule": "big-refunds",
 "reason": "Refunds over $100 need approval", "summary": "POST /refunds {\"order_id\": \"1182\", \"amount\": 240}",
 "request_hash": "5d41...", "timeout_s": 600}
```

- `approval_id`: a UUID the gateway chooses. A repeat is the same request.
- `summary`: the full request, with values, so the person approving sees what they're approving. Values are clipped, control characters escaped, and the whole summary is at most 2,000 characters, as in PROTOCOL.md. A clipped value keeps its start and its end (`git status …; rm -rf /`), so padding can't push what matters out of view. When not every argument fits, the summary says how many it leaves out.
- `request_hash`: SHA-256 of the request as the rules spec describes it, minus `at`, serialized as JSON with sorted keys and no whitespace. An approval applies only to a request with this hash.

**Response:** `{"ok": true}` once the request is stored and someone has been notified (Slack, PagerDuty, dashboard).

The answer comes back as a command:

```json
{"type": "approval", "id": "approval:0c3e...", "approval_id": "0c3e...", "granted": true, "by": "dana@example.com", "note": ""}
```

**How each surface waits:**
- **MCP and HTTP:** the call is held open until the answer arrives or `timeout_s` passes. A grant re-decides the call with `approved: true`, because the limits may have changed while it waited. A denial or a timeout returns the deny to the agent.
- **Kubernetes:** an admission webhook can't hold a request open. The gateway denies it at once with a message naming the approval (`Waiting for approval 0c3e...: Credential rotation needs approval. Retry once it's approved.`). If a request with the same `request_hash` comes back from the same agent within 10 minutes of the grant, it's decided with `approved: true`.

Each approval can be used once. The platform expires it at `timeout_s` and shows a late answer as expired.

---

## Commands

Commands arrive in sync responses and are applied in the order listed. Unknown types are ignored. Every command has an `id` and is acknowledged once, in the next sync's `acks`.

| Command | Effect in the gateway |
|---|---|
| `{"type": "quarantine", "id", "agent", "bundle_version", "by"?, "reason"?, "notice"?}` | Every request from `agent` is denied at once, and its open MCP sessions and held calls are closed. On Kubernetes, the gateway runs its containment action: it removes the agent's service account from its write role bindings and keeps read access. Write bindings are the RoleBindings and ClusterRoleBindings labeled `fences.dev/containment=write`. The service account moves from the binding's `subjects` into its `fences.dev/removed-subjects` annotation, and back when a bundle releases the agent. This holds until the gateway applies a bundle whose `version` is at least `bundle_version`. From then on, the bundle's `quarantined` list decides. |
| `{"type": "approval", "id", "approval_id", "granted", "by", "note"?}` | Answers a pending approval (see Approvals). |

A quarantine's `notice` is a signed quarantine notice for the gateway's peers (see Quarantine notices). A gateway with peers verifies it and passes it on; one without ignores it.

**There's no release command.** A quarantine is released by a new bundle that no longer lists the agent. Bundles are signed and commands aren't, so the only thing a command can do is make the gateway stricter, apart from answering an approval the gateway itself asked for. Someone who can send commands but can't sign bundles can't open anything up.

**Acknowledgements**, as in PROTOCOL.md:
```json
{"id": "quarantine:sre-bot:1793610000", "type": "quarantine", "received_at": 1793610001.2}
{"id": "quarantine:sre-bot:1793610000", "type": "quarantine", "containment": "failed", "detail": "rolebindings.rbac.authorization.k8s.io \"sre-bot-write\" is forbidden", "finished_at": 1793610002.0}
```
- The receipt ack is sent as soon as the command is applied, and triggers an immediate sync.
- A quarantine with a containment action gets a second ack when the action finishes. Its `containment` is `ok` or `failed` (with `detail`, ≤300 characters).
- **On the platform:** no receipt within 30 seconds means the gateway didn't get the quarantine. Show it on the incident, fire the agent's containment webhooks, and page again.

### Quarantine notices

A quarantine that reached one gateway of a group reaches the others while the platform is unreachable. Commands aren't signed, so a gateway can't trust one another passes on; a **notice** is.

```json
{"key_id": "k1", "payload": "<base64 of {\"type\": \"quarantine_notice\", \"id\", \"agent\", \"group\", \"issued_at\", \"expires_at\"}>", "signature": "<base64 Ed25519>"}
```

- **Signed with the bundle key**, as a bundle is, and checked the same way: a trusted `key_id`, the signature over the exact payload bytes, then parsed.
- **It can only make a gateway stricter.** The agent is quarantined until the gateway applies a bundle *issued after* the notice (`issued_at`, the platform's clock: bundle versions are each gateway's own), or until `expires_at`. There's no signed release: a release still needs a new bundle.
- **Accepted** only if it verifies, is a `quarantine_notice` for the gateway's own `group` (from its bundle; with no bundle, none), and hasn't expired. A repeat (the same `id`) is ignored.
- **Passed on once.** A gateway that accepts a notice, from the platform or a peer, keeps it on disk and sends it to every peer in its configured list until that peer has taken it (`200`) or refused it (`422`), or it expires. A peer cut off now gets it when the network rejoins. Notices are re-checked after a restart.
- **Between peers: mutual TLS**, `POST /peer/notices` with the envelope as the body, on a listener of its own. Both sides present a certificate signed by the group's CA and trust only that CA. Peers come from a configured list (`peers.urls`); there's no discovery.
- Quarantining at a node, with no platform, would need a local operator key. Not yet.
- **On the platform:** every quarantine command carries a notice, `expires_at` 30 days on. A gateway that supports notices lists `notices` in `health.supports`.

---

## Replicas

Several gateways can serve the same agents behind one address: a group, enrolled with one token that allows that many enrollments. Each replica has its own identity, `seq` and bundle. The platform assigns agents to the whole group, so every replica's bundle serves the same agents with the same policy. A replica that enrolls later gets the group's assignments.

**Shared limits.** Each replica keeps a limit's count on its own, so a group of N would allow N times the limit. A group shares its counts through a store that speaks the Redis protocol (Redis, Valkey), set as `shared_limits` in each replica's config:
- A count's key is the limited rule's id, `on`, `where`, `sum` and `per`, plus the request's limit key (agent and `per` values). It's hashed under the configured prefix, so every replica with the same policy uses the same key.
- Before deciding, a replica atomically adds the request to every count it falls under, and gets back each count as it was before the request. It decides with those counts. If the decision isn't `allow`, it takes the request back out.
- Two replicas racing for the last slot may therefore both see it taken and both refuse. They can't both get it. Shared counts can only make a group stricter than one gateway, never looser.
- A count's entries expire with its window, and the times are the replicas' clocks, so keep them in sync (NTP).

If the store can't be reached, the replica counts locally and marks each such decision `degraded: true` (see Fail mode). Each replica's health reports `shared_limits` as `ok` or the last error.

Approval answers go to the replica that asked. A Kubernetes approval is used when the same request comes back to that replica, but the API server picks a replica at random, so a group behind an admission webhook should have one replica until approvals are shared too.

## One link and sign-in

- **`/mcp`** lists the tools of every upstream the agent may reach, each named `<upstream>__<tool>` (only `A-Z a-z 0-9 _ . -`, at most 128 characters: a tool that can't be named so isn't listed). `/mcp/<upstream>` works as before. An upstream's name never contains `__`.
- **A call** to `<upstream>__<tool>` is decided as a call to `<tool>` on `<upstream>`: rules see the real `server` and `tool`. On either path, only a tool the upstream listed, by exactly the name it listed, is forwarded; any other spelling (case, spaces, another prefix) is refused and never reaches an upstream.
- **An upstream that's down** is left out of `/mcp`'s list (each is listed in parallel, for at most 10 s), and a call to it answers an error naming it; the others work.
- **Sign-in** follows the MCP authorization spec (2026-07-28). `/mcp`'s 401 carries `WWW-Authenticate: Bearer realm="fences", resource_metadata="<public_url>/.well-known/oauth-protected-resource/mcp", scope="mcp"`; that document (RFC 9728) names `<public_url>/mcp` as the resource and the platform as its authorization server. The platform issues each signed-in agent its own `oauth_token` credentials, in this gateway's bundle only, so a token works at no other gateway. The token is never passed on: the gateway calls upstreams on its own sessions, with their own credentials.
- **Disconnecting** an agent drops its credentials from the next bundle (about 2 s). With the platform unreachable, `oauth_token` credentials stop holding 60 s after the last sync that succeeded, while a key keeps to its lease: no signed-in agent outlives a disconnect by more than a minute.

## Fail mode

The gateway keeps deciding from its last good bundle when the platform is unreachable, so most requests never notice. The fail mode applies only when the policy can't decide on its own ([decisions.md](../docs/decisions.md), section 4):

| Situation | The gateway |
|---|---|
| No bundle yet (first start, platform unreachable), or no bundle on disk passes verification | Denies every request |
| No sync has succeeded for 60 s (or none since it started) | Refuses every `oauth_token` credential (401); keys go on as usual |
| `require_approval` and the platform can't be reached to ask (no answer, or a 5xx) | Uses the matching rule's `on_unavailable` (default `deny`) |
| `require_approval` and the platform answers the request with a 4xx, `429` included | Denies: the platform is there and refused it, so `on_unavailable` doesn't apply. Otherwise an agent could flood approval requests until it's rate-limited, then go ahead unapproved |
| Replicas share limits (see Replicas) and the shared store is unreachable | Counts locally and keeps deciding. The event carries `degraded: true` |
| Quarantine | Unaffected: it's in the bundle, or in a command already applied |
| The bundle's lease has run out (see Leases) | Its `on_lease_expired`: `keep` decides as usual; `ask` turns every `allow` into `require_approval` (and so, with the platform out of reach, into each rule's `on_unavailable`); `deny` denies every request |

A decision made by the fail mode, not the policy, is reported with `degraded: true`.

### Leases

A disconnected gateway would otherwise enforce an old policy forever, and never hear of a quarantine issued meanwhile. A bundle with `lease_s` may be used for that long; after that, `on_lease_expired` applies until a fresh bundle arrives.

- **Measured from the last bundle accepted** (a new version, or a renewal), not by the wall clock alone: a device's clock can be wrong, or set back. The gateway counts elapsed time on its monotonic clock while it runs, and keeps the count on disk. After a restart it adds the wall-clock time it was down, but never less than zero, so setting the clock back gains nothing. With no count on disk, it starts from the bundle's `issued_at`.
- **Renewal.** A gateway that supports leases says so (`health.supports` lists `leases`) and reports `health.lease`: `{"lease_s", "on_expired", "issued_at", "remaining_s", "expired"}`. The platform re-signs the bundle (same `version`, a new `issued_at`) when half the lease has passed, and whenever `expired` is true.
- **Safe mode.** While expired with `ask` or `deny`, health says `"safe_mode": "lease_expired"`, and the gateway logs entering and leaving it. Only a fresh bundle ends it: a sync that succeeds without one doesn't.
- An unknown `on_lease_expired` counts as `deny`. `lease_s` of 0 or absent means no lease.
- **On the platform:** an owner sets each gateway's lease. Gateways have `keep` unless set; a device enrolled with `kind: "device"` starts with `deny` after 24 hours. The dashboard warns as a lease runs down, and opens an incident when a gateway with `ask` or `deny` has had no fresh bundle for longer than its lease.

---

## Changes to this file

- **Unreleased:** one link and sign-in: `/mcp` with `<upstream>__<tool>` names, exact names on both paths, the `oauth_token` credential with `expires_at`, `health.public_url`, `supports: oauth`, the 401's `resource_metadata` and the protected resource metadata.
- **Unreleased:** quarantine notices: a quarantine command's signed `notice`, passed between a group's gateways over mutual TLS, so a quarantine reaches peers while the platform is unreachable; the bundle's `group`.
- **Unreleased:** leases: a bundle's `lease_s` and `on_lease_expired` (`keep`, `ask`, `deny`), measured from the last bundle accepted on a clock that can't be set back, renewed by a re-signed bundle of the same version, reported as `health.lease` and `safe_mode`. Older gateways ignore the fields.
- **Unreleased:** store and forward: a full queue drops routine events first and keeps denials and approvals, caps by bytes as well as count (`queue_max_bytes`), and reports what it dropped as `gaps`. Events that arrive more than 5 minutes late are marked late and don't page.
- **Unreleased:** decision events may carry `trace_id`, from the request's `traceparent`.
- **Unreleased:** decision events may carry `would_have` (learning mode).
- **Unreleased:** sync may carry `catalogs`, each upstream's tool list, sent when it changes (see Sync).
- **Unreleased:** events for agents a gateway doesn't serve are skipped, not the batch; other 4xx answers drop a batch; event and batch size limits.
- **Unreleased:** first version: enrollment, signed requests, sync, bundles, decision events, approvals, `quarantine` and `approval` commands, fail mode.
