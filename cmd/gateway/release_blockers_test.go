package main

// Tests for the MVP release blockers in the architecture doc. The ones marked
// "real Redis" need REDIS_TEST_ADDR (CI provides a Redis service).

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

const testHMACSecret = "test-secret"

func testKey(prefix, organizationID string) (string, apiKey) {
	secret := "abcdefghijklmnopqrstuvwxyz" + prefix
	mac := hmac.New(sha256.New, []byte(testHMACSecret))
	_, _ = mac.Write([]byte(secret))
	return "af_live_" + prefix + "_" + secret, apiKey{
		OrganizationID: organizationID,
		Prefix:         prefix,
		SecretHash:     hex.EncodeToString(mac.Sum(nil)),
	}
}

func testGateway(snap snapshot, l requestLimiter) http.Handler {
	return proxyHandler(&store{
		snapshot:            snap,
		allowedPrivateHosts: map[string]bool{"127.0.0.1": true},
	}, l)
}

func countingUpstream(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if handler != nil {
			handler(w, r)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(server.Close)
	return server, &hits
}

func send(handler http.Handler, method, path, rawKey string, body io.Reader) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, body)
	if rawKey != "" {
		request.Header.Set("X-API-Key", rawKey)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func testRedis(t *testing.T) string {
	t.Helper()
	address := os.Getenv("REDIS_TEST_ADDR")
	if address == "" {
		t.Skip("REDIS_TEST_ADDR is not set")
	}
	return address
}

// Release blocker: rate limits hold when traffic is spread across all gateway instances.
func TestNoLimitBypassAcrossThreeGateways(t *testing.T) {
	address := testRedis(t)
	t.Setenv("API_KEY_HMAC_SECRET", testHMACSecret)

	for _, tc := range []struct {
		name      string
		algorithm string
		batch     int64
	}{
		{"token bucket", "token_bucket", 0},
		{"sliding window", "sliding_window", 0},
		{"token bucket with local batches", "token_bucket", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const limit = 20
			upstream, hits := countingUpstream(t, nil)
			organizationID := fmt.Sprintf("org-bypass-%d", time.Now().UnixNano())
			rawKey, key := testKey("bypass1", organizationID)
			snap := snapshot{Version: 1, Routes: []route{{
				OrganizationID: organizationID,
				Method:         "*",
				Path:           "/weather/*",
				Upstream:       upstream.URL,
				KeyRequired:    true,
				Limit:          limit,
				LimitWindow:    3600, // refill is negligible during the test
				LimitAlgorithm: tc.algorithm,
				LocalBatch:     tc.batch,
			}}, APIKeys: []apiKey{key}}

			gateways := make([]http.Handler, 3)
			for i := range gateways {
				l := newLimiter(address)
				t.Cleanup(func() { _ = l.client.Close() })
				gateways[i] = testGateway(snap, l)
			}
			t.Cleanup(func() {
				c := redis.NewClient(&redis.Options{Addr: address})
				defer c.Close()
				_ = c.Del(context.Background(), "apiforge:limit:"+organizationID+":/weather/*:bypass1").Err()
			})

			var accepted, limited atomic.Int64
			var wg sync.WaitGroup
			for i := 0; i < 90; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					switch send(gateways[i%3], http.MethodGet, "/weather/now", rawKey, nil).Code {
					case http.StatusOK:
						accepted.Add(1)
					case http.StatusTooManyRequests:
						limited.Add(1)
					}
				}(i)
			}
			wg.Wait()

			if accepted.Load() > limit {
				t.Fatalf("limit bypassed: %d requests accepted across 3 gateways, limit is %d", accepted.Load(), limit)
			}
			if tc.batch == 0 && accepted.Load() != limit {
				t.Fatalf("expected exactly %d accepted, got %d", limit, accepted.Load())
			}
			if accepted.Load()+limited.Load() != 90 || hits.Load() != accepted.Load() {
				t.Fatalf("accepted=%d limited=%d upstream hits=%d", accepted.Load(), limited.Load(), hits.Load())
			}
		})
	}
}

func TestTokenBucketRefillsAndSlidingWindowDenies(t *testing.T) {
	address := testRedis(t)
	l := newLimiter(address)
	defer l.client.Close()
	ctx := context.Background()
	key := fmt.Sprintf("apiforge:test:bucket:%d", time.Now().UnixNano())
	defer l.client.Del(ctx, key, key+":sw")

	bucket := ratePolicy{Limit: 3, Window: 300 * time.Millisecond}
	for i := 0; i < 3; i++ {
		if granted, _, _, err := l.take(ctx, key, bucket, 1); err != nil || granted != 1 {
			t.Fatalf("token %d: granted=%d err=%v", i, granted, err)
		}
	}
	granted, _, retryMS, err := l.take(ctx, key, bucket, 1)
	if err != nil || granted != 0 || retryMS <= 0 || retryMS > 100 {
		t.Fatalf("expected empty bucket with ~100ms retry, got granted=%d retry=%d err=%v", granted, retryMS, err)
	}
	time.Sleep(time.Duration(retryMS+20) * time.Millisecond)
	if granted, _, _, err := l.take(ctx, key, bucket, 1); err != nil || granted != 1 {
		t.Fatalf("expected a refilled token, got granted=%d err=%v", granted, err)
	}

	window := ratePolicy{Algorithm: "sliding_window", Limit: 5, Window: time.Minute}
	if granted, remaining, _, err := l.take(ctx, key+":sw", window, 10); err != nil || granted != 5 || remaining != 0 {
		t.Fatalf("expected batch request capped at 5, got granted=%d remaining=%d err=%v", granted, remaining, err)
	}
	if granted, _, retryMS, err := l.take(ctx, key+":sw", window, 1); err != nil || granted != 0 || retryMS <= 0 {
		t.Fatalf("expected sliding window to deny, got granted=%d retry=%d err=%v", granted, retryMS, err)
	}
}

type countingTakeLimiter struct {
	fakeRequestLimiter
	takes atomic.Int64
}

func (l *countingTakeLimiter) take(_ context.Context, _ string, _ ratePolicy, want int64) (int64, int64, int64, error) {
	l.takes.Add(1)
	return want, 100, 0, nil
}

func TestLocalBatchServesLeasedTokensFromMemory(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", testHMACSecret)
	upstream, _ := countingUpstream(t, nil)
	rawKey, key := testKey("batch1", "org-1")
	l := &countingTakeLimiter{}
	gateway := testGateway(snapshot{Routes: []route{{
		OrganizationID: "org-1", Method: "*", Path: "/weather/*", Upstream: upstream.URL,
		KeyRequired: true, Limit: 100, LimitWindow: 60, LocalBatch: 5,
	}}, APIKeys: []apiKey{key}}, l)

	for i := 0; i < 10; i++ {
		if code := send(gateway, http.MethodGet, "/weather/now", rawKey, nil).Code; code != http.StatusOK {
			t.Fatalf("request %d: status %d", i, code)
		}
	}
	if got := l.takes.Load(); got != 2 {
		t.Fatalf("expected 10 requests to cost 2 Redis calls with batches of 5, got %d", got)
	}
}

// Release blocker: a revoked key is rejected by every gateway within 5 seconds.
// The control plane writes apiforge:revoked:<prefix> on revoke, so gateways see it
// on the very next request without waiting for a snapshot.
func TestRevocationReachesEveryGatewayImmediately(t *testing.T) {
	address := testRedis(t)
	t.Setenv("API_KEY_HMAC_SECRET", testHMACSecret)
	upstream, _ := countingUpstream(t, nil)
	prefix := fmt.Sprintf("rv%d", time.Now().UnixNano()%1_000_000_000)
	rawKey, key := testKey(prefix, "org-1")
	snap := snapshot{Version: 1, Routes: []route{{
		OrganizationID: "org-1", Method: "*", Path: "/weather/*", Upstream: upstream.URL, KeyRequired: true,
	}}, APIKeys: []apiKey{key}}

	gateways := make([]http.Handler, 3)
	for i := range gateways {
		l := newLimiter(address)
		t.Cleanup(func() { _ = l.client.Close() })
		gateways[i] = testGateway(snap, l)
		if code := send(gateways[i], http.MethodGet, "/weather/now", rawKey, nil).Code; code != http.StatusOK {
			t.Fatalf("gateway %d before revocation: status %d", i, code)
		}
	}

	controlPlane := redis.NewClient(&redis.Options{Addr: address})
	defer controlPlane.Close()
	revokedAt := time.Now()
	if err := controlPlane.Set(context.Background(), "apiforge:revoked:"+prefix, "1", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	defer controlPlane.Del(context.Background(), "apiforge:revoked:"+prefix)

	for i, gateway := range gateways {
		if code := send(gateway, http.MethodGet, "/weather/now", rawKey, nil).Code; code != http.StatusUnauthorized {
			t.Fatalf("gateway %d after revocation: status %d", i, code)
		}
	}
	if elapsed := time.Since(revokedAt); elapsed > 5*time.Second {
		t.Fatalf("revocation took %s", elapsed)
	}
}

// Release blocker: tenant A cannot route to tenant B's upstream.
func TestTenantIsolationThroughTheGateway(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", testHMACSecret)
	upstreamA, hitsA := countingUpstream(t, nil)
	upstreamB, hitsB := countingUpstream(t, nil)
	rawA, keyA := testKey("tenanta1", "org-a")
	rawB, keyB := testKey("tenantb1", "org-b")
	gateway := testGateway(snapshot{Routes: []route{
		{OrganizationID: "org-a", Method: "*", Path: "/weather/*", Upstream: upstreamA.URL, KeyRequired: true},
		{OrganizationID: "org-b", Method: "*", Path: "/weather/*", Upstream: upstreamB.URL, KeyRequired: true},
		{OrganizationID: "org-b", Method: "*", Path: "/billing/*", Upstream: upstreamB.URL, KeyRequired: true},
	}, APIKeys: []apiKey{keyA, keyB}}, &fakeRequestLimiter{allowed: true})

	if code := send(gateway, http.MethodGet, "/weather/now", rawA, nil).Code; code != http.StatusOK {
		t.Fatalf("tenant A on its own route: %d", code)
	}
	if hitsA.Load() != 1 || hitsB.Load() != 0 {
		t.Fatalf("shared path must route by key tenant: hitsA=%d hitsB=%d", hitsA.Load(), hitsB.Load())
	}
	if code := send(gateway, http.MethodGet, "/billing/invoices", rawA, nil).Code; code == http.StatusOK {
		t.Fatal("tenant A reached a route that only tenant B publishes")
	}
	forged := "af_live_tenantb1_" + strings.Split(rawA, "_")[3] // B's prefix, A's secret
	if code := send(gateway, http.MethodGet, "/billing/invoices", forged, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("forged cross-tenant key: expected 401, got %d", code)
	}
	if hitsB.Load() != 0 {
		t.Fatalf("tenant B upstream was reached %d times by tenant A", hitsB.Load())
	}
	if code := send(gateway, http.MethodGet, "/billing/invoices", rawB, nil).Code; code != http.StatusOK || hitsB.Load() != 1 {
		t.Fatalf("tenant B on its own route: status %d hits %d", code, hitsB.Load())
	}
}

// Release blocker: request and response body limits, and timeouts on every upstream call.
func TestBodyLimitsAndTimeouts(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", testHMACSecret)
	rawKey, key := testKey("limits1", "org-1")
	big := strings.Repeat("x", 2048)
	upstream, hits := countingUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		switch r.URL.Path {
		case "/declared":
			_, _ = io.WriteString(w, big) // small enough for net/http to send Content-Length
		case "/streamed":
			for i := 0; i < 4; i++ {
				_, _ = io.WriteString(w, big[:1024])
				w.(http.Flusher).Flush() // chunked: no Content-Length
			}
		case "/slow":
			time.Sleep(300 * time.Millisecond)
		}
	})
	gateway := testGateway(snapshot{Routes: []route{{
		OrganizationID: "org-1", Method: "*", Path: "/api/*", Upstream: upstream.URL, KeyRequired: true,
		MaxRequestBytes: 1024, MaxResponseBytes: 1024, TimeoutMillis: 100,
	}}, APIKeys: []apiKey{key}}, &fakeRequestLimiter{allowed: true})

	if code := send(gateway, http.MethodPost, "/api/upload", rawKey, strings.NewReader(big)).Code; code != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared oversized request: expected 413, got %d", code)
	}
	if hits.Load() != 0 {
		t.Fatal("oversized request reached the upstream")
	}
	request := httptest.NewRequest(http.MethodPost, "/api/upload", io.MultiReader(strings.NewReader(big)))
	request.ContentLength = -1 // chunked upload, size unknown up front
	request.Header.Set("X-API-Key", rawKey)
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversized request: expected 413, got %d", response.Code)
	}

	if code := send(gateway, http.MethodGet, "/api/declared", rawKey, nil).Code; code != http.StatusBadGateway {
		t.Fatalf("declared oversized response: expected 502, got %d", code)
	}
	streamed := send(gateway, http.MethodGet, "/api/streamed", rawKey, nil)
	if streamed.Body.Len() > 1024 {
		t.Fatalf("streamed response exceeded the 1024-byte limit: %d bytes", streamed.Body.Len())
	}
	if code := send(gateway, http.MethodGet, "/api/slow", rawKey, nil).Code; code != http.StatusGatewayTimeout {
		t.Fatalf("slow upstream: expected 504, got %d", code)
	}
}

func TestStandaloneGatewayWithoutRedisServesKeyedRoutes(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", testHMACSecret)
	upstream, _ := countingUpstream(t, nil)
	rawKey, key := testKey("solo1", "")
	revokedRaw, revoked := testKey("solo2", "")
	revoked.RevokedAt = time.Now().Format(time.RFC3339)
	gateway := testGateway(snapshot{Routes: []route{{
		Method: "*", Path: "/open/*", Upstream: upstream.URL, KeyRequired: true,
	}}, APIKeys: []apiKey{key, revoked}}, &limiter{})

	if code := send(gateway, http.MethodGet, "/open/x", rawKey, nil).Code; code != http.StatusOK {
		t.Fatalf("standalone keyed request: expected 200, got %d", code)
	}
	if code := send(gateway, http.MethodGet, "/open/x", revokedRaw, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("snapshot revocation must still apply without Redis, got %d", code)
	}
}

func TestUpstreamConnectionsAreReused(t *testing.T) {
	var connections atomic.Int64
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	upstream.Start()
	defer upstream.Close()
	gateway := testGateway(snapshot{OrganizationID: "org-1", Routes: []route{{
		Method: "*", Path: "/open/*", Upstream: upstream.URL,
	}}}, &fakeRequestLimiter{allowed: true})

	for i := 0; i < 50; i++ {
		if code := send(gateway, http.MethodGet, "/open/x", "", nil).Code; code != http.StatusOK {
			t.Fatalf("request %d: status %d", i, code)
		}
	}
	if got := connections.Load(); got > 2 {
		t.Fatalf("expected keep-alive reuse, but 50 sequential requests opened %d upstream connections", got)
	}
}

func TestEndpointPermissions(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", testHMACSecret)
	upstream, hits := countingUpstream(t, nil)
	rawKey, key := testKey("endpoints1", "org-1")
	gateway := testGateway(snapshot{Routes: []route{{
		OrganizationID: "org-1", Method: "*", Path: "/weather/v1/*", Upstream: upstream.URL, KeyRequired: true,
		Endpoints: []endpointRule{{Method: "GET", Path: "/current"}, {Method: "*", Path: "/forecast/*"}},
	}}, APIKeys: []apiKey{key}}, &fakeRequestLimiter{allowed: true})

	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/weather/v1/current", http.StatusOK},
		{http.MethodPost, "/weather/v1/forecast/daily", http.StatusOK},
		{http.MethodPost, "/weather/v1/current", http.StatusForbidden},
		{http.MethodGet, "/weather/v1/admin", http.StatusForbidden},
	} {
		if code := send(gateway, tc.method, tc.path, rawKey, nil).Code; code != tc.want {
			t.Errorf("%s %s: expected %d, got %d", tc.method, tc.path, tc.want, code)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("expected only permitted endpoints to reach the upstream, got %d hits", hits.Load())
	}
}

func TestUsageEventsCarryUniqueGatewayEventIDs(t *testing.T) {
	upstream, _ := countingUpstream(t, nil)
	l := &fakeRequestLimiter{allowed: true}
	gateway := testGateway(snapshot{OrganizationID: "org-1", Routes: []route{{
		Method: "*", Path: "/open/*", Upstream: upstream.URL,
	}}}, l)
	send(gateway, http.MethodGet, "/open/a", "", nil)
	send(gateway, http.MethodGet, "/open/b", "", nil)

	if len(l.usageEvents) != 2 {
		t.Fatalf("expected 2 usage events, got %d", len(l.usageEvents))
	}
	first, second := l.usageEvents[0].EventID, l.usageEvents[1].EventID
	if len(first) != 32 || first == second {
		t.Fatalf("expected distinct 32-hex event IDs, got %q and %q", first, second)
	}
}

func TestSnapshotsFromDiskAreValidated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.json")
	if err := os.WriteFile(path, []byte(`{"version":3,"routes":[{"method":"*","path":"/x/*","upstream":"file:///etc/passwd"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &store{diskPath: path}
	if err := s.loadDisk(); err == nil {
		t.Fatal("expected invalid snapshot on disk to be rejected")
	}
	if s.current().Version != 0 {
		t.Fatal("rejected disk snapshot must not be served")
	}
}

func TestConfigNudgeTriggersImmediateFetch(t *testing.T) {
	address := testRedis(t)
	var fetches atomic.Int64
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		version := fetches.Add(1)
		fmt.Fprintf(w, `{"version":%d,"organization_id":"all","routes":[],"api_keys":[]}`, version)
	}))
	defer controlPlane.Close()

	l := newLimiter(address)
	defer l.client.Close()
	s := &store{diskPath: filepath.Join(t.TempDir(), "snapshot.json"), limiter: l}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nudge := make(chan struct{}, 1)
	go l.subscribeConfigChanges(ctx, nudge)
	go pollSnapshots(ctx, s, controlPlane.URL, "", "token", time.Hour, nudge)

	waitFor(t, func() bool { return s.current().Version == 1 })
	// The subscription is asynchronous; publish until a subscriber receives it.
	waitFor(t, func() bool {
		received, _ := l.client.Publish(ctx, configChangedChannel, "1").Result()
		return received > 0
	})
	waitFor(t, func() bool { return s.current().Version >= 2 })
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 3s")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSafeDialOnlyExemptsListedPrivateHosts(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	if _, err := safeDialContext(time.Second, nil)(context.Background(), "tcp", listener.Addr().String()); err == nil {
		t.Fatal("expected loopback upstream to be blocked by default")
	}
	conn, err := safeDialContext(time.Second, map[string]bool{"127.0.0.1": true})(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("expected allowlisted host to dial: %v", err)
	}
	_ = conn.Close()
}
