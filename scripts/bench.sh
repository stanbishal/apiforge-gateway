#!/usr/bin/env sh
# Measures what the gateway adds: the same load against a mock upstream, directly
# and through the gateway (key auth, rate limit, revocation check, usage event).
# Needs only Docker. Everything runs on one private Docker network.
#
#   sh scripts/bench.sh                         # 1, 10, 100, 500, 1000 clients, 15 s each
#   CONCURRENCY="1 10" SECONDS_EACH=5 sh scripts/bench.sh
set -eu

cd "$(dirname "$0")/.."
NET=apiforge-bench
CONCURRENCY=${CONCURRENCY:-"1 10 100 500 1000"}
SECONDS_EACH=${SECONDS_EACH:-15}
STATE=$(mktemp -d)

remove_containers() {
  docker rm -f apiforge-bench-gateway apiforge-bench-redis apiforge-bench-upstream >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
remove_containers                      # leftovers from an interrupted run
trap 'remove_containers; rm -rf "$STATE"' EXIT

HMAC_SECRET=$(openssl rand -hex 16)
KEY_SECRET=$(openssl rand -hex 16)
KEY_HASH=$(printf '%s' "$KEY_SECRET" | openssl dgst -sha256 -hmac "$HMAC_SECRET" | awk '{print $NF}')
cat > "$STATE/snapshot.json" <<JSON
{"version":1,"organization_id":"bench","routes":[{"method":"GET","path":"/bench/*",
 "upstream":"http://upstream:80","key_required":true,"limit":100000000,"limit_window_seconds":1}],
 "api_keys":[{"prefix":"bench1","secret_hash":"$KEY_HASH"}]}
JSON
chmod 777 "$STATE" && chmod 666 "$STATE/snapshot.json"

docker network create "$NET" >/dev/null
docker run -d --name apiforge-bench-redis --network "$NET" redis:8-alpine >/dev/null
docker run -d --name apiforge-bench-upstream --network "$NET" --network-alias upstream traefik/whoami:v1.11 >/dev/null
docker build -q -t apiforge-gateway-bench . >/dev/null
docker run -d --name apiforge-bench-gateway --network "$NET" -e GOMAXPROCS=2 -e API_KEY_HMAC_SECRET="$HMAC_SECRET" \
  -v "$STATE:/var/lib/apiforge" apiforge-gateway-bench \
  -addr=:8080 -snapshot=/var/lib/apiforge/snapshot.json -redis=apiforge-bench-redis:6379 \
  -allow-private-upstream-hosts=upstream >/dev/null
sleep 2

bench() { # url label clients [header]
  docker run --rm --network "$NET" -v "$PWD:/src:ro" -w /src -e GOFLAGS=-buildvcs=false \
    -v apiforge-bench-gocache:/root/.cache -v apiforge-bench-gomod:/go/pkg/mod \
    golang:1.27-alpine go run ./cmd/bench -url "$1" -label "$2" -c "$3" -d "${SECONDS_EACH}s" ${4:+-header "$4"}
}

for c in $CONCURRENCY; do
  bench http://upstream:80/ direct "$c"
  bench http://apiforge-bench-gateway:8080/bench/ gateway "$c" "X-API-Key: af_live_bench1_$KEY_SECRET"
done
