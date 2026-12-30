# Deploying one small test gateway on Railway

A **test** setup: one company, the invented billing system (`demo_billing`), no real customer data or credentials.
One container, one replica, no autoscaling, HTTPS only, and a hard spending cap.

## What it costs

- **Railway Hobby plan: $5 a month**, which includes $5 of usage ([Railway pricing plans](https://docs.railway.com/pricing/plans)).
- **Usage rates:** $10 per GB of RAM a month, $20 per vCPU a month, $0.15 per GB of volume storage a month and $0.05 per GB of egress ([same page](https://docs.railway.com/pricing/plans)).
- **This gateway's estimate:** idle most of the time, about 50 MB of RAM (about $0.50), under 0.01 vCPU on average (about $0.20) and a 1 GB volume ($0.15). That's **about $1 of usage a month**, inside the $5 included, so you pay **$5 a month** in total.
  - This is an estimate from the rates above, not a measurement. Check it on the Usage page after a week.
  - The estimate assumes nothing else in the workspace uses the included $5. If the platform runs in the same workspace, its usage counts against the same $5.

## Before you start

- A Railway account on the Hobby plan.
- In Fences: **Settings → Gateways → Add a gateway**. Copy the one-time enrollment token.

## Cap the spending first

**Workspace → Usage → Usage limits** ([Railway cost control](https://docs.railway.com/pricing/cost-control)):

1. **Custom email alert: $7.** Railway emails you when usage reaches it; nothing stops.
2. **Hard limit: $10.**
   - Railway emails you at 75% and 90% of it.
   - At 100% it **takes every workload in the workspace offline**, so no charge goes past $10.

The CLI does the same: `railway usage limit set --target workspace --soft 7 --hard 10`.

The limits are per workspace. To keep a runaway test from stopping the platform, put this gateway in a workspace of its own.

## Deploy

1. **New project → Deploy from GitHub repo →** this repository, the `mcp-connect` branch. `railway.toml` builds the Dockerfile with one replica and checks `/healthz`.
2. **Add a volume** mounted at `/data`. It holds the gateway's identity, its last bundle and its queue.
3. **Variables:**
   - `PORT` = `8080`
   - `FENCES_ENROLL_TOKEN` = the one-time token. It's used once, on the first start; delete the variable after the gateway enrolls.
   - `FENCES_GATEWAY_CONFIG`: the config itself as JSON, so nothing is baked into the image:
     ```json
     {"platform": "https://YOUR-FENCES", "name": "test-gateway", "data_dir": "/data",
      "public_url": "https://YOUR-GATEWAY.up.railway.app", "trust_proxy": true, "demo_billing": true}
     ```
   - Set `public_url` after step 4, when Railway shows the domain.
4. **Settings → Networking → Generate domain.** Railway serves it over HTTPS. With `trust_proxy`, the gateway refuses any request Railway received over plain http.
5. Deploy. In Fences, the gateway shows as online within a few seconds.
6. If the log shows a permission error writing `/data`: the image runs as a non-root user, and Railway may mount the volume as root-owned. Set the variable `RAILWAY_RUN_UID=0` and redeploy (Railway's volume docs).

## Secrets

- **The image** holds no secret.
- **The enrollment token** is used once and can then be deleted.
- **The gateway's private key** is generated on the volume at enrollment and never leaves it.
- **Agents' tokens** reach the gateway only as SHA-256 hashes in signed bundles.
- **Logs** never contain a token or a tool's arguments.
- `demo_billing` has no credentials at all.

## Limits in place

| What | Limit |
|---|---|
| Requests per address | 1,200 a minute (`limits.per_address_per_minute`) |
| Requests per agent | 600 a minute (`limits.per_agent_per_minute`) |
| New MCP sessions per agent | 60 a minute |
| Request size | 4 MB |
| Reading a request | 60 s |
| A tool call to an upstream | 2 minutes |
| An upstream's reply | 16 MB |
| Listing each upstream's tools at /mcp | 10 s |
| A signed-in agent's token | until it expires, and only while the gateway has heard from Fences in the last 60 s |

## Switch it off

Any one of these:

- **Instantly, without a redeploy:** create a file named `OFF` on the volume (`/data/OFF`). Every request except `/healthz` gets a 503. Delete the file to switch it back on.
- **Set the variable `FENCES_GATEWAY_OFF=1`.** Railway redeploys, then every request gets a 503.
- **Stop it altogether:** Railway → the service → Settings → Remove, or scale the deployment down.
- **In Fences:** Settings → Gateways → Revoke. The gateway can't sync again, and signed-in agents are refused within 60 seconds.

## Delete everything

1. **In Fences:**
   - Settings → Gateways → **Revoke** the gateway.
   - Agents → each test agent → **… → Delete agent**.
2. **In Railway:** the project → Settings → **Delete project**. This removes the service, the volume (identity, bundle, queue) and the domain.
3. **Check:** Workspace → Usage should show no running services, and the usage limits can stay in place.
