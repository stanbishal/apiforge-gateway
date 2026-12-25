package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRequestLimiter struct {
	allowed        bool
	remaining      int64
	resetMS        int64
	allowErr       error
	revoked        bool
	revocationErr  error
	limitKey       string
	usageEvents    []usageEvent
	reserveAllowed bool
	reserveErr     error
	reservations   []reservationCall
	settlements    []settlementCall
	cacheValue     []byte
	cacheReadKey   string
	cacheWriteKey  string
	cacheErr       error
}

type reservationCall struct {
	key           string
	amount, limit int64
}

type settlementCall struct {
	key        string
	adjustment int64
}

func (l *fakeRequestLimiter) allow(_ context.Context, key string, _ int64, _ time.Duration) (bool, int64, int64, error) {
	l.limitKey = key
	return l.allowed, l.remaining, l.resetMS, l.allowErr
}

func (l *fakeRequestLimiter) take(_ context.Context, key string, _ ratePolicy, want int64) (int64, int64, int64, error) {
	l.limitKey = key
	if l.allowErr != nil || !l.allowed {
		return 0, l.remaining, l.resetMS, l.allowErr
	}
	return want, l.remaining, 0, nil
}

func (l *fakeRequestLimiter) isRevoked(context.Context, string) (bool, error) {
	return l.revoked, l.revocationErr
}

func (l *fakeRequestLimiter) recordUsage(_ context.Context, event usageEvent) error {
	l.usageEvents = append(l.usageEvents, event)
	return nil
}

func (l *fakeRequestLimiter) reserve(_ context.Context, key string, amount, limit int64, _ time.Duration) (bool, error) {
	l.reservations = append(l.reservations, reservationCall{key: key, amount: amount, limit: limit})
	return l.reserveAllowed, l.reserveErr
}

func (l *fakeRequestLimiter) settle(_ context.Context, key string, adjustment int64, _ time.Duration) error {
	l.settlements = append(l.settlements, settlementCall{key: key, adjustment: adjustment})
	return nil
}

func (l *fakeRequestLimiter) getCache(_ context.Context, key string) ([]byte, error) {
	l.cacheReadKey = key
	return append([]byte(nil), l.cacheValue...), l.cacheErr
}

func (l *fakeRequestLimiter) setCache(_ context.Context, key string, value []byte, _ time.Duration) error {
	l.cacheWriteKey = key
	l.cacheValue = append([]byte(nil), value...)
	return nil
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestIsForbiddenIP(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "::1"} {
		if ip := net.ParseIP(value); !isForbiddenIP(ip) {
			t.Errorf("expected %s to be forbidden", value)
		}
	}
	if ip := net.ParseIP("8.8.8.8"); isForbiddenIP(ip) {
		t.Errorf("expected public IP to be allowed")
	}
}

func TestFindRoute(t *testing.T) {
	routes := []route{{Method: "GET", Path: "/weather/*", Upstream: "https://example.com"}}
	request, err := http.NewRequest(http.MethodGet, "http://gateway/weather/current", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findRoute(routes, request); !ok {
		t.Fatal("expected wildcard route to match")
	}
	request.Method = http.MethodPost
	if _, ok := findRoute(routes, request); ok {
		t.Fatal("expected method mismatch")
	}
}

func TestFindRouteForOrganizationDisambiguatesSharedPaths(t *testing.T) {
	routes := []route{
		{OrganizationID: "org-a", Method: http.MethodGet, Path: "/weather/*", Upstream: "https://a.example.test"},
		{OrganizationID: "org-b", Method: http.MethodGet, Path: "/weather/*", Upstream: "https://b.example.test"},
	}
	request := httptest.NewRequest(http.MethodGet, "/weather/current", nil)

	candidate, ok := findRouteForOrganization(routes, request, "org-b")
	if !ok {
		t.Fatal("expected organization-specific route to match")
	}
	if candidate.Upstream != "https://b.example.test" {
		t.Fatalf("expected org-b upstream, got %q", candidate.Upstream)
	}
	if _, ok := findRouteForOrganization(routes, request, "org-c"); ok {
		t.Fatal("expected a tenant without a matching route to be rejected")
	}
}

func TestFindRouteForAPIKeyScopesRouteToAPIAndEnvironment(t *testing.T) {
	routes := []route{
		{
			OrganizationID: "org-a",
			APIID:          "api-a",
			EnvironmentID:  "env-prod",
			Method:         http.MethodGet,
			Path:           "/weather/*",
			Upstream:       "https://prod.example.test",
		},
		{
			OrganizationID: "org-a",
			APIID:          "api-a",
			EnvironmentID:  "env-stage",
			Method:         http.MethodGet,
			Path:           "/weather/*",
			Upstream:       "https://stage.example.test",
		},
		{
			OrganizationID: "org-a",
			APIID:          "api-b",
			EnvironmentID:  "env-prod-b",
			Method:         http.MethodGet,
			Path:           "/weather/*",
			Upstream:       "https://other.example.test",
		},
	}
	request := httptest.NewRequest(http.MethodGet, "/weather/current", nil)
	candidate, ok := findRouteForAPI(routes, request, "org-a", "api-a", "env-stage")
	if !ok || candidate.Upstream != "https://stage.example.test" {
		t.Fatalf("expected API environment to select staging route, got %+v", candidate)
	}
	if _, ok := findRouteForAPI(routes, request, "org-a", "api-c", "env-stage"); ok {
		t.Fatal("expected a key for another API to be denied")
	}
}

func TestFindRouteForAPIChoosesMostSpecificVersionedPath(t *testing.T) {
	routes := []route{
		{Method: http.MethodGet, Path: "/weather/*", Upstream: "https://legacy.example.test"},
		{Method: http.MethodGet, Path: "/weather/v2/*", Upstream: "https://v2.example.test"},
	}
	request := httptest.NewRequest(http.MethodGet, "/weather/v2/current", nil)
	candidate, ok := findRouteForAPI(routes, request, "", "", "")
	if !ok || candidate.Upstream != "https://v2.example.test" {
		t.Fatalf("expected version-specific upstream, got %+v", candidate)
	}
	if got := upstreamPath(candidate, request.URL.Path); got != "/current" {
		t.Fatalf("expected version prefix to be removed, got %q", got)
	}
}

func TestUpstreamPath(t *testing.T) {
	candidate := route{Path: "/weather/*"}
	if got := upstreamPath(candidate, "/weather/current"); got != "/current" {
		t.Fatalf("expected /current, got %s", got)
	}
}

func TestApplyProviderAuthenticationOverridesConsumerAuthorization(t *testing.T) {
	header := make(http.Header)
	header.Set("Authorization", "Bearer consumer-token")
	stripHeaders(header)
	applyProviderAuthentication(route{
		ProviderType:   "openai-compatible",
		UpstreamAPIKey: "provider-token",
	}, header)

	if got := header.Get("Authorization"); got != "Bearer provider-token" {
		t.Fatalf("expected provider credentials to be used, got %q", got)
	}
}

func TestProxyReturnsGoneForSunsetRoute(t *testing.T) {
	expiredAt := time.Now().Add(-time.Hour)
	requestLimiter := &fakeRequestLimiter{allowed: true}
	gatewayStore := &store{snapshot: snapshot{
		Routes: []route{{
			Method:   http.MethodGet,
			Path:     "/weather/v1/*",
			Upstream: "https://weather.example.test",
			SunsetAt: expiredAt.Format(time.RFC3339),
		}},
	}}
	request := httptest.NewRequest(http.MethodGet, "/weather/v1/current", nil)
	response := httptest.NewRecorder()

	proxyHandler(gatewayStore, requestLimiter).ServeHTTP(response, request)

	if response.Code != http.StatusGone {
		t.Fatalf("expected status %d, got %d", http.StatusGone, response.Code)
	}
	if response.Header().Get("Sunset") == "" {
		t.Fatal("expected Sunset response header")
	}
	if len(requestLimiter.usageEvents) != 0 {
		t.Fatal("sunset response must not be proxied or recorded as upstream usage")
	}
}

func TestMonthlyQuotaWindowUsesUTCCalendarMonth(t *testing.T) {
	month, window := monthlyQuotaWindow(time.Date(2026, time.November, 30, 23, 59, 59, 0, time.FixedZone("UTC-5", -5*60*60)))
	if month != "2026-12" {
		t.Fatalf("expected UTC month 2026-12, got %q", month)
	}
	if window <= 0 {
		t.Fatalf("expected a positive quota window, got %s", window)
	}
}

func TestSampleRequestLogHonorsConfiguredBounds(t *testing.T) {
	if sampleRequestLog(0) {
		t.Fatal("sampling rate 0 must not select request logs")
	}
	if !sampleRequestLog(1) {
		t.Fatal("sampling rate 1 must select every request")
	}
	if sampleRequestLog(-0.1) {
		t.Fatal("negative sampling rates must not select request logs")
	}
}

func TestInspectAIRequestAndProviderUsage(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(
		`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}],"max_tokens":20}`,
	))
	parsed, err := inspectAIRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Model != "gpt-4o-mini" || parsed.MaxOutputTokens != 20 || parsed.EstimatedInputTokens == 0 {
		t.Fatalf("unexpected AI request estimate: %+v", parsed)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil || len(body) == 0 {
		t.Fatalf("AI request body was not restored: %v", err)
	}

	response := parseProviderUsage([]byte(`{"model":"gpt-4o-mini","usage":{"prompt_tokens":12,"completion_tokens":4}}`))
	if !response.Present || response.Model != "gpt-4o-mini" || response.InputTokens != 12 || response.OutputTokens != 4 {
		t.Fatalf("unexpected provider usage: %+v", response)
	}

	streamed := parseProviderUsage([]byte("data: {\"model\":\"gpt-4o-mini\",\"choices\":[]}\n" +
		"data: {\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":3}}\n" +
		"data: [DONE]\n"))
	if !streamed.Present || streamed.InputTokens != 8 || streamed.OutputTokens != 3 {
		t.Fatalf("unexpected streamed provider usage: %+v", streamed)
	}
}

func TestCostForTokensRoundsUpToMicrodollars(t *testing.T) {
	if got := costForTokens(1, 1); got != 1 {
		t.Fatalf("expected a fractional microdollar to round up, got %d", got)
	}
	if got := costForTokens(1_000_000, 150_000); got != 150_000 {
		t.Fatalf("expected configured per-million cost, got %d", got)
	}
	if got := costForTokens(100_000_000, 1_000_000_000_000); got != 100_000_000_000_000 {
		t.Fatalf("expected large token cost without overflow, got %d", got)
	}
}

func TestProxyReservesAIRequestCostBeforeForwarding(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", "")
	budget := int64(100)
	requestLimiter := &fakeRequestLimiter{reserveAllowed: false}
	gatewayStore := &store{snapshot: snapshot{
		OrganizationID: "org-1",
		Routes: []route{{
			OrganizationID:        "org-1",
			Method:                http.MethodPost,
			Path:                  "/ai/v1/*",
			Upstream:              "https://provider.example.test",
			ProviderType:          "openai-compatible",
			MonthlyAIBudgetMicros: &budget,
			ModelPrices: []modelPrice{{
				Model:                            "gpt-4o-mini",
				InputCostMicrosPerMillionTokens:  150_000,
				OutputCostMicrosPerMillionTokens: 600_000,
			}},
		}},
	}}
	request := httptest.NewRequest(http.MethodPost, "/ai/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}],"max_tokens":20}`))
	response := httptest.NewRecorder()

	proxyHandler(gatewayStore, requestLimiter).ServeHTTP(response, request)

	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("expected AI budget rejection %d, got %d", http.StatusTooManyRequests, response.Code)
	}
	if len(requestLimiter.reservations) != 1 || requestLimiter.reservations[0].key != "apiforge:ai:budget:org-1:"+time.Now().UTC().Format("2006-01") {
		t.Fatalf("expected a monthly reservation, got %+v", requestLimiter.reservations)
	}
}

func TestFailoverTransportRetriesDialFailureWithFallbackCredentials(t *testing.T) {
	primary, _ := url.Parse("https://primary.example.test/v1")
	fallback, _ := url.Parse("https://fallback.example.test/v1")
	attempts := 0
	base := roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		attempts++
		if attempts == 1 {
			return nil, &net.OpError{Op: "dial", Err: errors.New("connection refused")}
		}
		if request.URL.Host != fallback.Host || request.URL.Path != "/v1/chat/completions" {
			t.Fatalf("unexpected fallback URL: %s", request.URL)
		}
		if request.Header.Get("Authorization") != "Bearer fallback-token" {
			t.Fatalf("fallback credential was not applied")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
			Request:    request,
		}, nil
	})
	request := httptest.NewRequest(http.MethodPost, "https://primary.example.test/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-4o-mini"}`))
	request.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"model":"gpt-4o-mini"}`)), nil
	}
	response, err := (&failoverTransport{
		primary:     primary,
		fallback:    fallback,
		fallbackKey: "fallback-token",
		base:        base,
	}).RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if attempts != 2 {
		t.Fatalf("expected one primary and one fallback request, got %d", attempts)
	}
}

func TestProxyServesTenantScopedCachedAIResponseAndRecordsUsage(t *testing.T) {
	cachedBody := []byte(`{"model":"gpt-4o-mini","usage":{"prompt_tokens":100,"completion_tokens":20}}`)
	cacheValue, err := json.Marshal(cachedResponse{
		StatusCode:  http.StatusOK,
		ContentType: "application/json",
		Body:        cachedBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	requestLimiter := &fakeRequestLimiter{cacheValue: cacheValue}
	candidate := route{
		OrganizationID:  "org-1",
		APIID:           "api-1",
		EnvironmentID:   "env-1",
		Method:          http.MethodPost,
		Path:            "/ai/v1/*",
		Upstream:        "https://provider.example.test",
		ProviderType:    "openai-compatible",
		CacheTTLSeconds: 30,
		ModelPrices: []modelPrice{{
			Model:                            "gpt-4o-mini",
			InputCostMicrosPerMillionTokens:  10_000,
			OutputCostMicrosPerMillionTokens: 10_000,
		}},
	}
	gatewayStore := &store{snapshot: snapshot{
		OrganizationID: "org-1",
		Routes:         []route{candidate},
	}}
	requestBody := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`
	request := httptest.NewRequest(http.MethodPost, "/ai/v1/chat/completions", strings.NewReader(requestBody))
	aiRequest, err := inspectAIRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	expectedCacheKey := responseCacheKey(candidate, "org-1", "", aiRequest.CacheHash)
	request = httptest.NewRequest(http.MethodPost, "/ai/v1/chat/completions", strings.NewReader(requestBody))
	response := httptest.NewRecorder()

	proxyHandler(gatewayStore, requestLimiter).ServeHTTP(response, request)

	if response.Code != http.StatusOK || response.Body.String() != string(cachedBody) {
		t.Fatalf("expected cached response, got %d %q", response.Code, response.Body.String())
	}
	if requestLimiter.cacheReadKey != expectedCacheKey {
		t.Fatalf("expected tenant/API/environment-scoped cache key, got %q", requestLimiter.cacheReadKey)
	}
	if len(requestLimiter.usageEvents) != 1 || requestLimiter.usageEvents[0].CostMicros != 2 {
		t.Fatalf("expected cached token usage to be metered, got %+v", requestLimiter.usageEvents)
	}
}

func TestResponseCaptureTracksStatusAndBytes(t *testing.T) {
	response := httptest.NewRecorder()
	captured := &responseCapture{ResponseWriter: response}

	captured.WriteHeader(http.StatusCreated)
	if _, err := captured.Write([]byte("created")); err != nil {
		t.Fatal(err)
	}

	if captured.statusCode != http.StatusCreated {
		t.Fatalf("expected status %d, got %d", http.StatusCreated, captured.statusCode)
	}
	if captured.bytesWritten != int64(len("created")) {
		t.Fatalf("expected %d response bytes, got %d", len("created"), captured.bytesWritten)
	}
}

func TestVerifyAPIKey(t *testing.T) {
	secret := "abcdefghijklmnopqrstuvwxyz123456"
	mac := hmac.New(sha256.New, []byte("test-secret"))
	_, _ = mac.Write([]byte(secret))
	keys := []apiKey{{Prefix: "ab12cd34ef56", SecretHash: fmt.Sprintf("%x", mac.Sum(nil))}}
	rawKey := "af_live_ab12cd34ef56_" + secret
	if !verifyAPIKey(rawKey, keys, "test-secret") {
		t.Fatal("expected valid key")
	}
	if verifyAPIKey("af_live_wrong_secret", keys, "test-secret") {
		t.Fatal("expected invalid key")
	}
}

func TestProxyRejectsAPIKeysWhenHMACSecretIsMissing(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", "")
	requestLimiter := &fakeRequestLimiter{allowed: true}
	gatewayStore := &store{snapshot: snapshot{
		Routes: []route{{
			Method:      http.MethodGet,
			Path:        "/weather/*",
			Upstream:    "https://weather.example.test",
			KeyRequired: true,
		}},
	}}
	request := httptest.NewRequest(http.MethodGet, "/weather/current", nil)
	request.Header.Set("X-API-Key", "af_live_ab12cd34ef56_abcdefghijklmnopqrstuvwxyz123456")
	response := httptest.NewRecorder()

	proxyHandler(gatewayStore, requestLimiter).ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, response.Code)
	}
}

func TestProxyAppliesRouteRateLimitAfterAPIKeyAuthentication(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", "test-secret")
	secret := "abcdefghijklmnopqrstuvwxyz123456"
	prefix := "ab12cd34ef56"
	mac := hmac.New(sha256.New, []byte("test-secret"))
	_, _ = mac.Write([]byte(secret))
	rawKey := "af_live_" + prefix + "_" + secret
	requestLimiter := &fakeRequestLimiter{
		allowed:   false,
		remaining: 0,
		resetMS:   30000,
	}
	gatewayStore := &store{snapshot: snapshot{
		OrganizationID: "org-1",
		Routes: []route{{
			Method:        http.MethodGet,
			Path:          "/weather/*",
			Upstream:      "http://127.0.0.1:8081",
			KeyRequired:   true,
			Limit:         1,
			LimitWindow:   60,
			RedisFailOpen: false,
		}},
		APIKeys: []apiKey{{
			Prefix:     prefix,
			SecretHash: fmt.Sprintf("%x", mac.Sum(nil)),
		}},
	}}

	request := httptest.NewRequest(http.MethodGet, "/weather/current", nil)
	request.Header.Set("X-API-Key", rawKey)
	response := httptest.NewRecorder()
	proxyHandler(gatewayStore, requestLimiter).ServeHTTP(response, request)

	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("expected status %d, got %d", http.StatusTooManyRequests, response.Code)
	}
	if got := requestLimiter.limitKey; got != "apiforge:limit:org-1:/weather/*:"+prefix {
		t.Fatalf("expected rate-limit key to use key prefix, got %q", got)
	}
	if strings.Contains(requestLimiter.limitKey, secret) {
		t.Fatal("rate-limit key must not contain the API key secret")
	}
	if got := response.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("expected Retry-After 30, got %q", got)
	}
}

func TestProxyFailsClosedWhenRedisRateLimiterIsUnavailable(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", "test-secret")
	secret := "abcdefghijklmnopqrstuvwxyz123456"
	prefix := "ab12cd34ef56"
	mac := hmac.New(sha256.New, []byte("test-secret"))
	_, _ = mac.Write([]byte(secret))
	requestLimiter := &fakeRequestLimiter{
		allowed:  true,
		allowErr: fmt.Errorf("redis unavailable"),
	}
	gatewayStore := &store{snapshot: snapshot{
		OrganizationID: "org-1",
		Routes: []route{{
			Method:        http.MethodGet,
			Path:          "/weather/*",
			Upstream:      "http://127.0.0.1:8081",
			KeyRequired:   true,
			Limit:         1,
			RedisFailOpen: false,
		}},
		APIKeys: []apiKey{{
			Prefix:     prefix,
			SecretHash: fmt.Sprintf("%x", mac.Sum(nil)),
		}},
	}}
	request := httptest.NewRequest(http.MethodGet, "/weather/current", nil)
	request.Header.Set("X-API-Key", "af_live_"+prefix+"_"+secret)
	response := httptest.NewRecorder()

	proxyHandler(gatewayStore, requestLimiter).ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, response.Code)
	}
}

func TestProxyEnforcesMonthlyOrganizationQuota(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", "test-secret")
	secret := "abcdefghijklmnopqrstuvwxyz123456"
	prefix := "ab12cd34ef56"
	mac := hmac.New(sha256.New, []byte("test-secret"))
	_, _ = mac.Write([]byte(secret))
	requestLimiter := &fakeRequestLimiter{
		allowed: false,
		resetMS: 3600000,
	}
	gatewayStore := &store{snapshot: snapshot{
		OrganizationID: "org-1",
		Routes: []route{{
			Method:        http.MethodGet,
			Path:          "/weather/*",
			Upstream:      "http://127.0.0.1:8081",
			KeyRequired:   true,
			MonthlyLimit:  10,
			RedisFailOpen: false,
		}},
		APIKeys: []apiKey{{
			Prefix:     prefix,
			SecretHash: fmt.Sprintf("%x", mac.Sum(nil)),
		}},
	}}
	request := httptest.NewRequest(http.MethodGet, "/weather/current", nil)
	request.Header.Set("X-API-Key", "af_live_"+prefix+"_"+secret)
	response := httptest.NewRecorder()

	proxyHandler(gatewayStore, requestLimiter).ServeHTTP(response, request)

	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("expected status %d, got %d", http.StatusTooManyRequests, response.Code)
	}
	if !strings.HasPrefix(requestLimiter.limitKey, "apiforge:quota:org-1:") {
		t.Fatalf("expected organization-scoped monthly quota key, got %q", requestLimiter.limitKey)
	}
	if got := response.Header().Get("X-Quota-Limit"); got != "10" {
		t.Fatalf("expected quota limit 10, got %q", got)
	}
	if got := response.Header().Get("X-Quota-Remaining"); got != "0" {
		t.Fatalf("expected quota remaining 0, got %q", got)
	}
}

func TestProxyFailsClosedWhenRevocationCheckIsUnavailable(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", "test-secret")
	secret := "abcdefghijklmnopqrstuvwxyz123456"
	prefix := "ab12cd34ef56"
	mac := hmac.New(sha256.New, []byte("test-secret"))
	_, _ = mac.Write([]byte(secret))
	requestLimiter := &fakeRequestLimiter{revocationErr: fmt.Errorf("redis unavailable")}
	gatewayStore := &store{snapshot: snapshot{
		Routes: []route{{
			Method:      http.MethodGet,
			Path:        "/weather/*",
			Upstream:    "http://127.0.0.1:8081",
			KeyRequired: true,
		}},
		APIKeys: []apiKey{{
			Prefix:     prefix,
			SecretHash: fmt.Sprintf("%x", mac.Sum(nil)),
		}},
	}}
	request := httptest.NewRequest(http.MethodGet, "/weather/current", nil)
	request.Header.Set("X-API-Key", "af_live_"+prefix+"_"+secret)
	response := httptest.NewRecorder()

	proxyHandler(gatewayStore, requestLimiter).ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, response.Code)
	}
}

func TestProxyHonorsFailOpenForRevocationCheck(t *testing.T) {
	t.Setenv("API_KEY_HMAC_SECRET", "test-secret")
	secret := "abcdefghijklmnopqrstuvwxyz123456"
	prefix := "ab12cd34ef56"
	mac := hmac.New(sha256.New, []byte("test-secret"))
	_, _ = mac.Write([]byte(secret))
	requestLimiter := &fakeRequestLimiter{
		allowed:       false,
		revocationErr: fmt.Errorf("redis unavailable"),
	}
	gatewayStore := &store{snapshot: snapshot{
		OrganizationID: "org-1",
		Routes: []route{{
			Method:        http.MethodGet,
			Path:          "/weather/*",
			Upstream:      "http://127.0.0.1:8081",
			KeyRequired:   true,
			Limit:         1,
			RedisFailOpen: true,
		}},
		APIKeys: []apiKey{{
			Prefix:     prefix,
			SecretHash: fmt.Sprintf("%x", mac.Sum(nil)),
		}},
	}}
	request := httptest.NewRequest(http.MethodGet, "/weather/current", nil)
	request.Header.Set("X-API-Key", "af_live_"+prefix+"_"+secret)
	response := httptest.NewRecorder()

	proxyHandler(gatewayStore, requestLimiter).ServeHTTP(response, request)

	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("expected request to continue to rate limiting, got status %d", response.Code)
	}
	if got := response.Header().Get("X-API-Key-Revocation-Check"); got != "unavailable" {
		t.Fatalf("expected unavailable revocation header, got %q", got)
	}
}

func TestVerifyAPIKeyRejectsInvalidExpiry(t *testing.T) {
	secret := "abcdefghijklmnopqrstuvwxyz123456"
	mac := hmac.New(sha256.New, []byte("test-secret"))
	_, _ = mac.Write([]byte(secret))
	keys := []apiKey{{
		Prefix:     "ab12cd34ef56",
		SecretHash: fmt.Sprintf("%x", mac.Sum(nil)),
		ExpiresAt:  "not-a-timestamp",
	}}

	if verifyAPIKey("af_live_ab12cd34ef56_"+secret, keys, "test-secret") {
		t.Fatal("expected invalid expiry to reject the API key")
	}
}

func TestStoreAcceptsSnapshotWithNoRoutes(t *testing.T) {
	store := &store{diskPath: filepath.Join(t.TempDir(), "snapshot.json")}
	if err := store.replace(snapshot{Version: 2}); err != nil {
		t.Fatalf("expected empty snapshot to be accepted, got %v", err)
	}
	if got := store.current().Version; got != 2 {
		t.Fatalf("expected snapshot version 2, got %d", got)
	}
}

func TestStoreRejectsInvalidUpstream(t *testing.T) {
	store := &store{diskPath: filepath.Join(t.TempDir(), "snapshot.json")}
	err := store.replace(snapshot{
		Version: 2,
		Routes:  []route{{Upstream: "ftp://example.com"}},
	})
	if err == nil {
		t.Fatal("expected invalid upstream to be rejected")
	}
	if _, statErr := os.Stat(store.diskPath); !os.IsNotExist(statErr) {
		t.Fatal("invalid snapshot should not replace disk snapshot")
	}
}

func TestFetchSnapshotUsesGatewayBearerToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer gateway-secret" {
			t.Errorf("expected gateway bearer token, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":1,"organization_id":"all","routes":[],"api_keys":[]}`))
	}))
	defer server.Close()

	gatewayStore := &store{diskPath: filepath.Join(t.TempDir(), "snapshot.json")}
	fetchSnapshot(context.Background(), server.Client(), gatewayStore, server.URL, "", "gateway-secret")

	if got := gatewayStore.current().Version; got != 1 {
		t.Fatalf("expected snapshot version 1, got %d", got)
	}
}

func TestLimiterFailsOpenWithoutRedis(t *testing.T) {
	limiter := &limiter{}
	allowed, _, _, err := limiter.allow(context.Background(), "test", 10, 60*time.Second)
	if err == nil {
		t.Fatal("expected unavailable Redis error")
	}
	if !allowed {
		t.Fatal("expected fail-open policy to allow traffic")
	}
}

func TestLimiterSharesLimitsAndPublishesRevocations(t *testing.T) {
	address := os.Getenv("REDIS_TEST_ADDR")
	if address == "" {
		t.Skip("REDIS_TEST_ADDR is not set")
	}

	first := newLimiter(address)
	second := newLimiter(address)
	defer first.client.Close()
	defer second.client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := first.client.Ping(ctx).Err(); err != nil {
		t.Fatalf("connect to test Redis: %v", err)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	limitKey := "apiforge:test:limit:" + suffix
	revokedPrefix := "test-" + suffix
	defer first.client.Del(ctx, limitKey, "apiforge:revoked:"+revokedPrefix)

	allowed, _, _, err := first.allow(ctx, limitKey, 1, time.Minute)
	if err != nil {
		t.Fatalf("first limiter request: %v", err)
	}
	if !allowed {
		t.Fatal("expected first request to be allowed")
	}

	allowed, _, _, err = second.allow(ctx, limitKey, 1, time.Minute)
	if err != nil {
		t.Fatalf("second limiter request: %v", err)
	}
	if allowed {
		t.Fatal("expected second gateway client to share the exhausted limit")
	}

	first.syncRevocations(ctx, []apiKey{{Prefix: revokedPrefix, RevokedAt: time.Now().Format(time.RFC3339)}})
	revoked, err := second.isRevoked(ctx, revokedPrefix)
	if err != nil {
		t.Fatalf("check published revocation: %v", err)
	}
	if !revoked {
		t.Fatal("expected second gateway client to observe the revocation")
	}

	if err := first.recordUsage(ctx, usageEvent{
		OrganizationID: "test-org",
		APIKeyPrefix:   "test-prefix",
		Method:         http.MethodGet,
		Path:           "/test",
		StatusCode:     http.StatusOK,
		ResponseBytes:  12,
		DurationMS:     3,
		OccurredAt:     time.Now(),
	}); err != nil {
		t.Fatalf("enqueue usage event: %v", err)
	}
	events, err := first.client.XRevRangeN(ctx, "apiforge:usage", "+", "-", 1).Result()
	if err != nil {
		t.Fatalf("read enqueued usage event: %v", err)
	}
	if len(events) != 1 || events[0].Values["organization_id"] != "test-org" {
		t.Fatalf("expected usage event in Redis stream, got %+v", events)
	}
	defer first.client.XDel(ctx, "apiforge:usage", events[0].ID)
}
