# APIForge Gateway

A small, fast API gateway written in Go. Every request is authenticated, rate
limited and proxied using only in-memory config and at most one Redis round
trip per check. The gateway never calls a database or control plane on the
request path, so it keeps serving if the control plane goes down.

It is the data plane of APIForge, an API management platform, but it runs on
its own from a JSON snapshot file: no control plane required.

- **API keys** in the form `af_live_<prefix>_<secret>`, verified with HMAC-SHA256
  (no bcrypt on the hot path), with expiry and instant revocation
- **Shared rate limits** across any number of instances: token bucket (default) or
  sliding window, one atomic Redis Lua call, optional batched local leases
- **Monthly quotas**, counted separately from rate limits
- **Endpoint permissions** per method and path
- **Streaming reverse proxy** with request/response size limits and timeouts
  (`502` on upstream failure, `504` on timeout)
- **SSRF protection**: upstreams resolving to loopback, private, link-local or
  cloud-metadata addresses are refused, re-checked at connect time
- **Usage events** to Redis Streams with a gateway-assigned event ID for
  exactly-once counting downstream
- **Config sync**: versioned snapshots polled from a control plane, pushed by a
  Redis pub/sub nudge, validated, swapped atomically and kept on disk
- **Secrets never logged**: API keys, auth headers and tokens are redacted from
  all log output

Licensed under the [Apache License 2.0](./LICENSE).

## Quick start

Requires Go 1.23+. This proxies `/weather/*` to the public
[Open-Meteo](https://open-meteo.com) API and requires an API key.

```bash
export API_KEY_HMAC_SECRET=change-me
SECRET=$(openssl rand -hex 16)
HASH=$(printf '%s' "$SECRET" | openssl dgst -sha256 -hmac "$API_KEY_HMAC_SECRET" | awk '{print $NF}')

cat > /tmp/apiforge-snapshot.json <<EOF
{
  "version": 1,
  "organization_id": "demo",
  "routes": [{
    "method": "GET",
    "path": "/weather/*",
    "upstream": "https://api.open-meteo.com",
    "key_required": true,
    "endpoints": [{"method": "GET", "path": "/v1/forecast"}]
  }],
  "api_keys": [{"prefix": "demo1", "secret_hash": "$HASH"}]
}
EOF

go run ./cmd/gateway -addr=:8080 -snapshot=/tmp/apiforge-snapshot.json &

curl -H "X-API-Key: af_live_demo1_$SECRET" \
  'http://localhost:8080/weather/v1/forecast?latitude=27.7&longitude=85.3&current=temperature_2m'
```

A wrong key returns `401`, and any path other than `/v1/forecast` returns `403`.

To share rate limits across instances, add `-redis=localhost:6379` and give the
route a `"limit"` (requests per `"limit_window_seconds"`).

## Flags

| Flag | Default | Purpose |
|------|---------|---------|
| `-addr` | `:8080` | Listen address |
| `-snapshot` | `gateway/snapshot.json` | Last good snapshot; must be writable (new versions are saved here) |
| `-redis` | | Redis address for limits, quotas, revocations, usage events and nudges |
| `-control-plane` | | Control plane base URL to poll `GET /api/v1/snapshot` from |
| `-control-plane-token` | | Bearer token for the snapshot API (required with `-control-plane`) |
| `-organization` | | Poll one tenant's snapshot instead of all tenants |
| `-poll` | `5s` | Poll interval; a pub/sub message on `apiforge:config-changed` triggers an immediate poll |
| `-request-log-sample-rate` | `0.1` | Fraction of usage events flagged for request logging |
| `-allow-private-upstream-hosts` | | Host names exempt from the SSRF check. **Local test stacks only.** |

`API_KEY_HMAC_SECRET` must be set for routes with `key_required`.
`GET /healthz` returns the status and the loaded snapshot version.

## Snapshot format

```jsonc
{
  "version": 7,                       // only higher versions replace the current one
  "organization_id": "all",
  "routes": [{
    "organization_id": "org-uuid",    // routes are matched within the key's tenant
    "api_id": "api-uuid",
    "environment_id": "env-uuid",
    "method": "*",                    // "*" or an HTTP method
    "path": "/weather/v1/*",          // "*" suffix = prefix match; the prefix is stripped upstream
    "upstream": "https://weather.example.com",
    "key_required": true,
    "timeout_ms": 10000,              // response-header timeout
    "limit": 600,                     // requests per window, shared by all instances
    "limit_window_seconds": 60,
    "limit_algorithm": "token_bucket",// or "sliding_window"
    "limit_burst": 100,               // token-bucket capacity (defaults to limit)
    "local_batch": 0,                 // >1: lease this many tokens per Redis call
    "monthly_limit": 1000000,         // calendar-month quota per organization
    "redis_fail_open": true,          // Redis down: true = serve, false = 503
    "endpoints": [{"method": "GET", "path": "/current"}], // empty = all endpoints
    "max_request_bytes": 10485760,
    "max_response_bytes": 104857600,
    "sunset_at": "2027-06-01T00:00:00Z"
  }],
  "api_keys": [{
    "organization_id": "org-uuid",
    "api_id": "api-uuid",
    "prefix": "k3y9",
    "secret_hash": "hex HMAC-SHA256(secret, API_KEY_HMAC_SECRET)",
    "expires_at": "2027-01-01T00:00:00Z",
    "revoked_at": null
  }]
}
```

Snapshots that fail validation (bad upstream URL, unknown algorithm, negative
limits, malformed endpoint rules) are rejected, both from the control plane and
from disk, and the gateway keeps its current version.

## Request pipeline

1. Match the route from the in-memory snapshot, scoped to the key's tenant
2. Verify the API key (prefix lookup, constant-time HMAC check, expiry, revocation)
3. Check endpoint permissions and the request size limit
4. Enforce the rate limit (one atomic Redis call)
5. Check the monthly quota
6. Proxy upstream with timeouts, streaming the body
7. Return the response with `X-RateLimit-*` headers
8. Emit a usage event to Redis Streams

## Development

```bash
go test ./...                                   # unit tests
REDIS_TEST_ADDR=127.0.0.1:6379 go test ./...    # plus shared-limit, revocation and pub/sub tests
go run ./cmd/bench -url http://localhost:8080/weather/ -c 100 -d 30s   # load generator
```

Benchmarks, how to reproduce them with only this repository, and their
limitations are in [BENCHMARKS.md](./BENCHMARKS.md).

## Install

```bash
go install github.com/stanbishal/apiforge-gateway/cmd/gateway@latest
```

Or build the container image: `docker build -t apiforge-gateway .`

## Security

Report vulnerabilities privately to the maintainers rather than in a public issue.
