# Benchmarks

What the gateway adds to a request, measured against the same mock upstream
directly and through the gateway. Every number here can be reproduced with
this repository and Docker:

```bash
sh scripts/bench.sh                              # 1, 10, 100, 500, 1000 clients, 15 s each
CONCURRENCY="1 10" SECONDS_EACH=5 sh scripts/bench.sh
```

The script starts Redis, a mock upstream (`traefik/whoami`) and the gateway on a
private Docker network, then runs `cmd/bench` (a closed-loop Go load generator)
inside that network, so host port forwarding is not part of the measurement.
Each gateway request does HMAC key verification, a rate-limit Lua call, a
revocation check and a usage-event `XADD` to Redis.

## Environment

| | |
|---|---|
| Host | Apple M3 Pro, 11 cores, 18 GB, macOS 27.2 |
| Docker | Docker Desktop, engine 29.9, VM limited to 11 CPUs and 8 GB |
| Gateway | `GOMAXPROCS=2`, Redis 8 on the same VM |
| Load | keep-alive, closed loop, 3 s warm-up, 15 s measured, median of 3 runs |
| Date | 2026-11-28 |

Load generator, gateway, Redis and upstream share one VM and compete for CPU.

## Per-request cost (unloaded)

| Clients | Path | Requests/s | p50 ms | p90 ms | p99 ms | Errors |
|---:|---|---:|---:|---:|---:|---:|
| 1 | direct | 5,633 | 0.163 | 0.208 | 0.393 | 0 |
| 1 | gateway | 2,163 | 0.427 | 0.549 | 1.136 | 0 |
| 10 | direct | 9,293 | 0.965 | 1.763 | 2.858 | 0 |
| 10 | gateway | 7,340 | 1.248 | 1.950 | 3.603 | 0 |

**The gateway adds about 0.26–0.28 ms at p50 and about 0.75 ms at p99.** Most of
that is Redis round trips.

## Under load

| Clients | Path | Requests/s | p50 ms | p90 ms | p99 ms | Errors |
|---:|---|---:|---:|---:|---:|---:|
| 100 | direct | 16,263 | 1.71 | 21.42 | 50.10 | 0 |
| 100 | gateway | 10,090 | 9.39 | 14.31 | 22.03 | 0 |
| 500 | direct | 16,297 | 2.78 | 130.54 | 334.45 | 0 |
| 500 | gateway | 10,108 | 48.41 | 57.14 | 75.72 | 0 |
| 1,000 | direct | 16,471 | 4.03 | 267.01 | 626.20 | 0 |
| 1,000 | gateway | 9,794 | 97.76 | 117.10 | 158.82 | 0 |

- **About 10,000 requests/s on two cores, with zero errors** across about 1.35
  million requests.
- At these levels the gateway is saturated, so the extra p50 is queueing, not
  per-request cost: in a closed loop, latency ≈ clients ÷ throughput
  (100 ÷ 10,090 ≈ 9.9 ms, 1,000 ÷ 9,794 ≈ 102 ms).
- Direct p99 is worse than through the gateway because the uncapped upstream
  serves every connection at once on the same cores as the load generator. That
  is an artifact of the shared VM, not something the gateway does for your
  upstream.

## A bug this found

The first run returned **502 for 29% of requests** at 100 clients, at 1,386
requests/s, with about 27,800 open file descriptors. The proxy built a new
`http.Transport` per request, so upstream connections were never reused. With one
shared transport per timeout value: 0 errors and about 10,000 requests/s.
`TestUpstreamConnectionsAreReused` now fails if 50 requests open more than two
upstream connections.

## Limitations

- One machine; results on Linux servers with dedicated cores will differ.
- The gateway was limited to 2 CPUs; scaling with cores is not measured.
- The upstream returns tiny responses; large bodies shift the bottleneck to
  network and copying.
- The published runs loaded routes from a control-plane snapshot; the script
  loads the same snapshot format from a file. The request path is identical.
