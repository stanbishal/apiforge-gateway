package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stanbishal/apiforge-gateway/internal/redact"
)

type route struct {
	OrganizationID        string       `json:"organization_id,omitempty"`
	APIID                 string       `json:"api_id,omitempty"`
	EnvironmentID         string       `json:"environment_id,omitempty"`
	ProviderType          string       `json:"provider_type,omitempty"`
	UpstreamAPIKey        string       `json:"upstream_api_key,omitempty"`
	FallbackUpstream      string       `json:"fallback_upstream,omitempty"`
	FallbackAPIKey        string       `json:"fallback_api_key,omitempty"`
	CacheTTLSeconds       int64        `json:"cache_ttl_seconds,omitempty"`
	SunsetAt              string       `json:"sunset_at,omitempty"`
	MonthlyAIBudgetMicros *int64       `json:"monthly_ai_budget_micros,omitempty"`
	AITokensPerMinute     *int64       `json:"ai_tokens_per_minute,omitempty"`
	ModelPrices           []modelPrice `json:"model_prices,omitempty"`
	Method                string       `json:"method"`
	Path                  string       `json:"path"`
	Upstream              string       `json:"upstream"`
	RequestLimit          int64        `json:"request_limit,omitempty"`
	TimeoutMillis         int64        `json:"timeout_ms,omitempty"`
	KeyRequired           bool         `json:"key_required,omitempty"`
	Limit                 int64        `json:"limit,omitempty"`
	LimitWindow           int64        `json:"limit_window_seconds,omitempty"`
	MonthlyLimit          int64        `json:"monthly_limit,omitempty"`
	RedisFailOpen         bool         `json:"redis_fail_open,omitempty"`
	// LimitAlgorithm is "token_bucket" (default) or "sliding_window".
	LimitAlgorithm string `json:"limit_algorithm,omitempty"`
	// LimitBurst is the token-bucket capacity; defaults to Limit.
	LimitBurst int64 `json:"limit_burst,omitempty"`
	// LocalBatch > 1 leases that many tokens per Redis call and serves them from memory.
	LocalBatch       int64          `json:"local_batch,omitempty"`
	Endpoints        []endpointRule `json:"endpoints,omitempty"`
	MaxRequestBytes  int64          `json:"max_request_bytes,omitempty"`
	MaxResponseBytes int64          `json:"max_response_bytes,omitempty"`
}

// endpointRule allows one method + path (relative to the API base, "*" suffix = prefix match).
// A route with no rules allows every endpoint.
type endpointRule struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

const (
	defaultMaxRequestBytes  = 10 << 20
	defaultMaxResponseBytes = 100 << 20
)

type cachedResponse struct {
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type"`
	Body        []byte `json:"body"`
}

func responseCacheKey(candidate route, organizationID, keyPrefix, requestHash string) string {
	return fmt.Sprintf(
		"apiforge:response:%s:%s:%s:%s:%s",
		organizationID,
		candidate.APIID,
		candidate.EnvironmentID,
		keyPrefix,
		requestHash,
	)
}

func releaseAIReservations(
	limiter requestLimiter,
	ctx context.Context,
	budgetKey string,
	reservedCostMicros int64,
	budgetWindow time.Duration,
	tokenBudgetKey string,
	reservedTokens int64,
) {
	if budgetKey != "" {
		if err := limiter.settle(ctx, budgetKey, -reservedCostMicros, budgetWindow); err != nil {
			log.Printf("AI budget reservation release failed: %v", err)
		}
	}
	if tokenBudgetKey != "" {
		if err := limiter.settle(ctx, tokenBudgetKey, -reservedTokens, time.Minute); err != nil {
			log.Printf("AI token reservation release failed: %v", err)
		}
	}
}

type modelPrice struct {
	Model                            string `json:"model"`
	InputCostMicrosPerMillionTokens  int64  `json:"input_cost_micros_per_million_tokens"`
	OutputCostMicrosPerMillionTokens int64  `json:"output_cost_micros_per_million_tokens"`
}

type apiKey struct {
	OrganizationID string `json:"organization_id,omitempty"`
	APIID          string `json:"api_id,omitempty"`
	EnvironmentID  string `json:"environment_id,omitempty"`
	Prefix         string `json:"prefix"`
	SecretHash     string `json:"secret_hash"`
	ExpiresAt      string `json:"expires_at,omitempty"`
	RevokedAt      string `json:"revoked_at,omitempty"`
}

type snapshot struct {
	Version        int      `json:"version"`
	OrganizationID string   `json:"organization_id"`
	Routes         []route  `json:"routes"`
	APIKeys        []apiKey `json:"api_keys"`
}

type usageEvent struct {
	EventID            string
	OrganizationID     string
	APIKeyPrefix       string
	Sampled            bool
	Method             string
	Path               string
	StatusCode         int
	ResponseBytes      int64
	DurationMS         int64
	Model              string
	InputTokens        int64
	OutputTokens       int64
	CostMicros         int64
	ReservedCostMicros int64
	OccurredAt         time.Time
}

type store struct {
	mu                   sync.RWMutex
	snapshot             snapshot
	diskPath             string
	limiter              *limiter
	requestLogSampleRate float64
	// allowedPrivateHosts bypasses the SSRF address check for exact host names.
	// Only for local test stacks (e.g. a mock upstream container); empty in production.
	allowedPrivateHosts map[string]bool
	leases              leaseCache
	transportsMu        sync.Mutex
	transports          map[time.Duration]*http.Transport
}

// transport returns the shared upstream transport for a response-header timeout.
// Sharing it is what lets upstream connections be kept alive and reused; a
// transport per request leaks one idle connection per request until ports run out.
func (s *store) transport(responseHeaderTimeout time.Duration) *http.Transport {
	s.transportsMu.Lock()
	defer s.transportsMu.Unlock()
	if t, ok := s.transports[responseHeaderTimeout]; ok {
		return t
	}
	const dialTimeout = 3 * time.Second
	t := &http.Transport{
		DialContext:           safeDialContext(dialTimeout, s.allowedPrivateHosts),
		MaxIdleConns:          4096,
		MaxIdleConnsPerHost:   1024,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if s.transports == nil {
		s.transports = map[time.Duration]*http.Transport{}
	}
	s.transports[responseHeaderTimeout] = t
	return t
}

// leaseCache holds rate-limit tokens leased from Redis in batches (route.LocalBatch).
// Leased tokens that expire unused are dropped, never returned, so batching can only
// under-admit traffic, never exceed the shared limit.
type leaseCache struct {
	mu      sync.Mutex
	entries map[string]*lease
}

type lease struct {
	tokens    int64
	remaining int64
	expires   time.Time
}

const leaseTTL = time.Second

func (c *leaseCache) take(key string, now time.Time) (lease, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || entry.tokens < 1 || !now.Before(entry.expires) {
		delete(c.entries, key)
		return lease{}, false
	}
	entry.tokens--
	return *entry, true
}

func (c *leaseCache) put(key string, tokens, remaining int64, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]*lease{}
	}
	// ponytail: full sweep when the map grows; switch to an LRU if key cardinality gets huge.
	if len(c.entries) > 10_000 {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
	}
	c.entries[key] = &lease{tokens: tokens, remaining: remaining, expires: now.Add(leaseTTL)}
}

func (l *limiter) syncRevocations(ctx context.Context, keys []apiKey) {
	if l == nil || l.client == nil {
		return
	}
	for _, key := range keys {
		if key.RevokedAt != "" {
			if err := l.client.Set(ctx, "apiforge:revoked:"+key.Prefix, "1", 5*time.Minute).Err(); err != nil {
				log.Printf("failed to publish API key revocation for prefix %s: %v", key.Prefix, err)
			}
		}
	}
}

type limiter struct {
	client *redis.Client
}

// quotaScript is a plain counter for calendar-month quotas (volume, not speed).
var quotaScript = redis.NewScript(`
	local current = redis.call("INCR", KEYS[1])
	if current == 1 then
		redis.call("PEXPIRE", KEYS[1], ARGV[2])
	end
	if current > tonumber(ARGV[1]) then
		return {0, 0, redis.call("PTTL", KEYS[1])}
	end
	return {1, tonumber(ARGV[1]) - current, redis.call("PTTL", KEYS[1])}
`)

// tokenBucketScript grants up to ARGV[3] tokens from a bucket of capacity ARGV[1]
// refilled at ARGV[2] tokens/ms. Redis TIME is the clock, so gateway clock skew
// cannot inflate the limit. Returns {granted, remaining, retry_after_ms}.
var tokenBucketScript = redis.NewScript(`
	local capacity = tonumber(ARGV[1])
	local rate = tonumber(ARGV[2])
	local want = tonumber(ARGV[3])
	local t = redis.call("TIME")
	local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
	local state = redis.call("HMGET", KEYS[1], "tokens", "ts")
	local tokens = tonumber(state[1]) or capacity
	local ts = tonumber(state[2]) or now
	if now < ts then now = ts end
	tokens = math.min(capacity, tokens + (now - ts) * rate)
	local granted = math.min(want, math.floor(tokens))
	tokens = tokens - granted
	redis.call("HSET", KEYS[1], "tokens", tostring(tokens), "ts", now)
	redis.call("PEXPIRE", KEYS[1], math.ceil(capacity / rate) + 1000)
	local retry = 0
	if granted < 1 then retry = math.ceil((1 - tokens) / rate) end
	return {granted, math.floor(tokens), retry}
`)

// slidingWindowScript approximates a sliding window from the current and previous
// fixed windows (weighted by overlap), which avoids the 2x burst a fixed window
// allows at its boundary. Returns {granted, remaining, retry_after_ms}.
var slidingWindowScript = redis.NewScript(`
	local limit = tonumber(ARGV[1])
	local window = tonumber(ARGV[2])
	local want = tonumber(ARGV[3])
	local t = redis.call("TIME")
	local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
	local index = math.floor(now / window)
	local elapsed = now - index * window
	local state = redis.call("HMGET", KEYS[1], "w", "cur", "prev")
	local w = tonumber(state[1]) or index
	local cur = tonumber(state[2]) or 0
	local prev = tonumber(state[3]) or 0
	if index == w + 1 then
		prev = cur
		cur = 0
	elseif index > w + 1 then
		prev = 0
		cur = 0
	end
	local weighted = prev * (window - elapsed) / window
	local granted = math.max(0, math.min(want, math.floor(limit - weighted - cur)))
	cur = cur + granted
	redis.call("HSET", KEYS[1], "w", index, "cur", cur, "prev", prev)
	redis.call("PEXPIRE", KEYS[1], window * 2)
	local remaining = math.max(0, math.floor(limit - weighted - cur))
	local retry = 0
	if granted < 1 then
		if prev > 0 and cur < limit - 1 then
			retry = math.ceil(window * (1 - (limit - 1 - cur) / prev) - elapsed)
		end
		if retry <= 0 then retry = window - elapsed end
	end
	return {granted, remaining, retry}
`)

// ratePolicy is the per-route speed limit.
type ratePolicy struct {
	Algorithm string
	Limit     int64
	Burst     int64
	Window    time.Duration
}

func (l *limiter) take(ctx context.Context, key string, policy ratePolicy, want int64) (granted, remaining, retryMS int64, err error) {
	if l == nil || l.client == nil {
		return 0, 0, 0, errors.New("redis limiter unavailable")
	}
	windowMS := policy.Window.Milliseconds()
	if windowMS < 1 {
		windowMS = 1
	}
	var result []int64
	switch policy.Algorithm {
	case "sliding_window":
		result, err = slidingWindowScript.Run(ctx, l.client, []string{key}, policy.Limit, windowMS, want).Int64Slice()
	default:
		capacity := policy.Burst
		if capacity <= 0 {
			capacity = policy.Limit
		}
		rate := strconv.FormatFloat(float64(policy.Limit)/float64(windowMS), 'g', 17, 64)
		result, err = tokenBucketScript.Run(ctx, l.client, []string{key}, capacity, rate, want).Int64Slice()
	}
	if err != nil {
		return 0, 0, 0, err
	}
	if len(result) != 3 {
		return 0, 0, 0, errors.New("invalid Redis limiter result")
	}
	return result[0], result[1], result[2], nil
}

const configChangedChannel = "apiforge:config-changed"

// subscribeConfigChanges turns control-plane pub/sub messages into poll nudges.
// go-redis resubscribes after reconnects; polling still covers lost messages.
func (l *limiter) subscribeConfigChanges(ctx context.Context, nudge chan<- struct{}) {
	if l == nil || l.client == nil {
		return
	}
	pubsub := l.client.Subscribe(ctx, configChangedChannel)
	defer pubsub.Close()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-pubsub.Channel():
			if !ok {
				return
			}
			select {
			case nudge <- struct{}{}:
			default: // a fetch is already pending
			}
		}
	}
}

func newEventID() string {
	var b [16]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return hex.EncodeToString(b[:])
}

func (l *limiter) recordUsage(ctx context.Context, event usageEvent) error {
	if l == nil || l.client == nil {
		return errors.New("Redis usage stream unavailable")
	}
	_, err := l.client.XAdd(ctx, &redis.XAddArgs{
		Stream: "apiforge:usage",
		Values: map[string]interface{}{
			// Generated once per request, so a retried XADD carries the same ID and
			// the control plane's unique key on event_id counts it once.
			"event_id":             event.EventID,
			"organization_id":      event.OrganizationID,
			"api_key_prefix":       event.APIKeyPrefix,
			"sampled":              event.Sampled,
			"method":               event.Method,
			"path":                 event.Path,
			"status_code":          event.StatusCode,
			"response_bytes":       event.ResponseBytes,
			"duration_ms":          event.DurationMS,
			"model":                event.Model,
			"input_tokens":         event.InputTokens,
			"output_tokens":        event.OutputTokens,
			"cost_micros":          event.CostMicros,
			"reserved_cost_micros": event.ReservedCostMicros,
			"occurred_at":          event.OccurredAt.UTC().Format(time.RFC3339Nano),
		},
	}).Result()
	return err
}

func newLimiter(address string) *limiter {
	if address == "" {
		return &limiter{}
	}
	return &limiter{
		client: redis.NewClient(&redis.Options{
			Addr:         address,
			MaxRetries:   1,
			DialTimeout:  500 * time.Millisecond,
			ReadTimeout:  750 * time.Millisecond,
			WriteTimeout: 750 * time.Millisecond,
		}),
	}
}

func (l *limiter) reserve(ctx context.Context, key string, amount, limit int64, window time.Duration) (bool, error) {
	if l == nil || l.client == nil {
		return false, errors.New("Redis reservation service unavailable")
	}
	result, err := l.client.Eval(ctx, `
		local current = tonumber(redis.call("GET", KEYS[1]) or "0")
		local amount = tonumber(ARGV[1])
		local limit = tonumber(ARGV[2])
		if current + amount > limit then
			return 0
		end
		local next = redis.call("INCRBY", KEYS[1], amount)
		if current == 0 then
			redis.call("PEXPIRE", KEYS[1], ARGV[3])
		end
		return 1
	`, []string{key}, amount, limit, window.Milliseconds()).Int64()
	if err != nil {
		return false, err
	}
	return result == 1, nil
}

func (l *limiter) settle(ctx context.Context, key string, adjustment int64, window time.Duration) error {
	if l == nil || l.client == nil {
		return errors.New("Redis reservation service unavailable")
	}
	return l.client.Eval(ctx, `
		local current = tonumber(redis.call("GET", KEYS[1]) or "0")
		local next = current + tonumber(ARGV[1])
		if next < 0 then
			next = 0
		end
		redis.call("SET", KEYS[1], next)
		if redis.call("PTTL", KEYS[1]) < 0 then
			redis.call("PEXPIRE", KEYS[1], ARGV[2])
		end
		return next
	`, []string{key}, adjustment, window.Milliseconds()).Err()
}

func (l *limiter) getCache(ctx context.Context, key string) ([]byte, error) {
	if l == nil || l.client == nil {
		return nil, errors.New("Redis response cache unavailable")
	}
	value, err := l.client.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return value, nil
}

func (l *limiter) setCache(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if l == nil || l.client == nil {
		return errors.New("Redis response cache unavailable")
	}
	return l.client.Set(ctx, key, value, ttl).Err()
}

type failoverTransport struct {
	primary     *url.URL
	fallback    *url.URL
	fallbackKey string
	base        http.RoundTripper
}

func (t *failoverTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(request)
	if err == nil || t.fallback == nil || !safeToFailOver(request, err) {
		return response, err
	}
	if response != nil {
		_ = response.Body.Close()
	}

	retry := request.Clone(request.Context())
	if request.GetBody != nil {
		retryBody, bodyErr := request.GetBody()
		if bodyErr != nil {
			return nil, fmt.Errorf("recreate request body for fallback: %w", bodyErr)
		}
		retry.Body = retryBody
	} else if request.Body != nil && request.ContentLength != 0 {
		return nil, err
	}
	retry.URL = cloneURL(request.URL)
	suffix := strings.TrimPrefix(retry.URL.Path, strings.TrimRight(t.primary.Path, "/"))
	retry.URL.Path = joinURLPath(t.fallback.Path, suffix)
	retry.URL.RawPath = ""
	retry.URL.Scheme = t.fallback.Scheme
	retry.URL.Host = t.fallback.Host
	retry.Host = t.fallback.Host
	if t.fallbackKey != "" {
		retry.Header.Set("Authorization", "Bearer "+t.fallbackKey)
	}

	log.Printf("primary upstream connection failed; trying configured fallback")
	return t.base.RoundTrip(retry)
}

func safeToFailOver(request *http.Request, err error) bool {
	if request.Method != http.MethodGet && request.Method != http.MethodHead &&
		request.Method != http.MethodOptions && request.GetBody == nil {
		return false
	}
	var networkError *net.OpError
	if errors.As(err, &networkError) && networkError.Op == "dial" {
		return true
	}
	var dnsError *net.DNSError
	return errors.As(err, &dnsError)
}

func cloneURL(value *url.URL) *url.URL {
	copy := *value
	return &copy
}

func joinURLPath(base, suffix string) string {
	if suffix == "" {
		if base == "" {
			return "/"
		}
		return base
	}
	if base == "" {
		return "/" + strings.TrimLeft(suffix, "/")
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(suffix, "/")
}

func (l *limiter) allow(ctx context.Context, key string, limit int64, window time.Duration) (allowed bool, remaining int64, resetMS int64, err error) {
	if l == nil || l.client == nil {
		return true, limit, 0, errors.New("redis limiter unavailable")
	}
	result, err := quotaScript.Run(ctx, l.client, []string{key}, limit, window.Milliseconds()).Int64Slice()
	if err != nil {
		return false, 0, 0, err
	}
	if len(result) != 3 {
		return false, 0, 0, errors.New("invalid Redis limiter result")
	}
	return result[0] == 1, result[1], result[2], nil
}

// errRedisNotConfigured means the gateway runs without Redis (standalone): there is
// no shared revocation list, and snapshot revoked_at is the only revocation source.
var errRedisNotConfigured = errors.New("redis not configured")

func (l *limiter) isRevoked(ctx context.Context, prefix string) (bool, error) {
	if l == nil || l.client == nil {
		return false, errRedisNotConfigured
	}
	count, err := l.client.Exists(ctx, "apiforge:revoked:"+prefix).Result()
	return count > 0, err
}

func (s *store) replace(next snapshot) error {
	if next.Version <= s.current().Version {
		return nil
	}
	if err := validateSnapshot(next); err != nil {
		return err
	}

	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tempPath := s.diskPath + ".tmp"
	if err := os.WriteFile(tempPath, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tempPath, s.diskPath); err != nil {
		return err
	}
	s.mu.Lock()
	s.snapshot = next
	s.mu.Unlock()
	s.limiter.syncRevocations(context.Background(), next.APIKeys)
	log.Printf("swapped snapshot to v%d", next.Version)
	return nil
}

// validateSnapshot is applied to every snapshot before it can serve traffic,
// whether it came from the control plane or from local disk.
func validateSnapshot(next snapshot) error {
	for _, candidate := range next.Routes {
		if candidate.LimitAlgorithm != "" && candidate.LimitAlgorithm != "token_bucket" &&
			candidate.LimitAlgorithm != "sliding_window" {
			return fmt.Errorf("snapshot contains unsupported rate-limit algorithm %q", candidate.LimitAlgorithm)
		}
		if candidate.Limit < 0 || candidate.LimitBurst < 0 || candidate.LocalBatch < 0 ||
			candidate.MonthlyLimit < 0 || candidate.LimitWindow < 0 || candidate.TimeoutMillis < 0 ||
			candidate.MaxRequestBytes < 0 || candidate.MaxResponseBytes < 0 {
			return errors.New("snapshot contains negative limits")
		}
		for _, rule := range candidate.Endpoints {
			if rule.Method == "" || !strings.HasPrefix(rule.Path, "/") {
				return fmt.Errorf("snapshot contains invalid endpoint rule %s %q", rule.Method, rule.Path)
			}
		}
		target, err := url.Parse(candidate.Upstream)
		if err != nil || target.Host == "" || target.User != nil ||
			(target.Scheme != "http" && target.Scheme != "https") {
			return fmt.Errorf("snapshot contains invalid upstream %q", candidate.Upstream)
		}
		if candidate.ProviderType != "" && candidate.ProviderType != "http" &&
			candidate.ProviderType != "openai-compatible" {
			return fmt.Errorf("snapshot contains unsupported provider type %q", candidate.ProviderType)
		}
		if candidate.MonthlyAIBudgetMicros != nil && *candidate.MonthlyAIBudgetMicros < 0 ||
			candidate.AITokensPerMinute != nil && *candidate.AITokensPerMinute < 1 {
			return errors.New("snapshot contains invalid AI budget limits")
		}
		for _, price := range candidate.ModelPrices {
			if price.Model == "" || price.InputCostMicrosPerMillionTokens < 0 ||
				price.OutputCostMicrosPerMillionTokens < 0 ||
				price.InputCostMicrosPerMillionTokens > 1_000_000_000_000 ||
				price.OutputCostMicrosPerMillionTokens > 1_000_000_000_000 {
				return errors.New("snapshot contains invalid model prices")
			}
		}
		if candidate.UpstreamAPIKey != "" && candidate.ProviderType != "openai-compatible" {
			return errors.New("snapshot contains provider credentials for an unsupported adapter")
		}
		if candidate.FallbackUpstream != "" {
			fallback, err := url.Parse(candidate.FallbackUpstream)
			if err != nil || fallback.Host == "" || fallback.User != nil ||
				(fallback.Scheme != "http" && fallback.Scheme != "https") {
				return fmt.Errorf("snapshot contains invalid fallback upstream %q", candidate.FallbackUpstream)
			}
		}
		if candidate.FallbackAPIKey != "" &&
			(candidate.FallbackUpstream == "" || candidate.ProviderType != "openai-compatible") {
			return errors.New("snapshot contains fallback credentials for an unsupported adapter")
		}
		if candidate.CacheTTLSeconds < 0 || candidate.CacheTTLSeconds > 3600 ||
			candidate.CacheTTLSeconds > 0 && candidate.ProviderType != "openai-compatible" {
			return errors.New("snapshot contains invalid response cache settings")
		}
		if candidate.SunsetAt != "" {
			if _, err := parseSunsetAt(candidate.SunsetAt); err != nil {
				return fmt.Errorf("snapshot contains invalid route sunset time %q", candidate.SunsetAt)
			}
		}
	}
	return nil
}

func (s *store) loadDisk() error {
	data, err := os.ReadFile(s.diskPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var next snapshot
	if err := json.Unmarshal(data, &next); err != nil {
		return fmt.Errorf("decode snapshot: %w", err)
	}
	if err := validateSnapshot(next); err != nil {
		return fmt.Errorf("snapshot on disk rejected: %w", err)
	}
	s.mu.Lock()
	s.snapshot = next
	s.mu.Unlock()
	log.Printf("loaded snapshot v%d from disk", next.Version)
	s.limiter.syncRevocations(context.Background(), next.APIKeys)
	return nil
}

func (s *store) current() snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshot
}

func isForbiddenIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	return ip.Equal(net.ParseIP("169.254.169.254"))
}

func safeDialContext(timeout time.Duration, allowedPrivateHosts map[string]bool) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if allowedPrivateHosts[strings.ToLower(host)] {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, network, address)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("upstream has no resolvable addresses")
		}
		var dialErr error
		for _, ip := range ips {
			if isForbiddenIP(ip.IP) {
				continue
			}
			d := net.Dialer{Timeout: timeout}
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			dialErr = err
		}
		if dialErr != nil {
			return nil, dialErr
		}
		return nil, fmt.Errorf("upstream resolves only to blocked addresses")
	}
}

func stripHeaders(header http.Header) {
	for _, name := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		header.Del(name)
	}
	header.Del("X-API-Key")
	header.Del("Authorization")
}

func applyProviderAuthentication(candidate route, header http.Header) {
	if candidate.ProviderType == "openai-compatible" && candidate.UpstreamAPIKey != "" {
		header.Set("Authorization", "Bearer "+candidate.UpstreamAPIKey)
	}
}

func findRoute(routes []route, r *http.Request) (route, bool) {
	for _, candidate := range routes {
		if routeMatches(candidate, r) {
			return candidate, true
		}
	}
	return route{}, false
}

func findRouteForOrganization(routes []route, r *http.Request, organizationID string) (route, bool) {
	return findRouteForAPI(routes, r, organizationID, "", "")
}

func findRouteForAPI(
	routes []route,
	r *http.Request,
	organizationID string,
	apiID string,
	environmentID string,
) (route, bool) {
	var best route
	bestPrefixLength := -1
	for _, candidate := range routes {
		if organizationID != "" && candidate.OrganizationID != organizationID {
			continue
		}
		if apiID != "" && candidate.APIID != apiID {
			continue
		}
		if environmentID != "" && candidate.EnvironmentID != environmentID {
			continue
		}
		if routeMatches(candidate, r) {
			prefixLength := len(strings.TrimSuffix(candidate.Path, "*"))
			if prefixLength > bestPrefixLength {
				best = candidate
				bestPrefixLength = prefixLength
			}
		}
	}
	return best, bestPrefixLength >= 0
}

func routeMatches(candidate route, r *http.Request) bool {
	return methodMatches(candidate.Method, r.Method) && pathMatches(candidate.Path, r.URL.Path)
}

func methodMatches(pattern, method string) bool {
	return pattern == "" || pattern == "*" || strings.EqualFold(pattern, method)
}

func pathMatches(pattern, path string) bool {
	return pattern == path || strings.HasSuffix(pattern, "*") &&
		strings.HasPrefix(path, strings.TrimSuffix(pattern, "*"))
}

// endpointAllowed applies the route's endpoint permissions to the path below the API base.
func endpointAllowed(candidate route, method, apiPath string) bool {
	if len(candidate.Endpoints) == 0 {
		return true
	}
	for _, rule := range candidate.Endpoints {
		if methodMatches(rule.Method, method) && pathMatches(rule.Path, apiPath) {
			return true
		}
	}
	return false
}

func upstreamPath(candidate route, requestPath string) string {
	if strings.HasSuffix(candidate.Path, "*") {
		prefix := strings.TrimSuffix(candidate.Path, "*")
		suffix := strings.TrimPrefix(requestPath, prefix)
		if suffix == "" {
			return "/"
		}
		if !strings.HasPrefix(suffix, "/") {
			suffix = "/" + suffix
		}
		return suffix
	}
	return requestPath
}

func parseSunsetAt(value string) (time.Time, error) {
	if sunset, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return sunset, nil
	}
	for _, layout := range []string{"2006-01-02 15:04:05.999999", "2006-01-02 15:04:05"} {
		if sunset, err := time.ParseInLocation(layout, value, time.UTC); err == nil {
			return sunset, nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported sunset time format")
}

func verifyAPIKey(rawKey string, keys []apiKey, hmacSecret string) bool {
	prefix := apiKeyPrefix(rawKey)
	if prefix == "" {
		return false
	}
	secret := strings.Split(rawKey, "_")[3]
	for _, key := range keys {
		if key.Prefix != prefix {
			continue
		}
		if key.RevokedAt != "" {
			return false
		}
		if key.ExpiresAt != "" {
			expires, err := time.Parse(time.RFC3339, key.ExpiresAt)
			if err != nil || !expires.After(time.Now()) {
				return false
			}
		}
		mac := hmac.New(sha256.New, []byte(hmacSecret))
		_, _ = mac.Write([]byte(secret))
		actual := fmt.Sprintf("%x", mac.Sum(nil))
		return hmac.Equal([]byte(actual), []byte(strings.ToLower(key.SecretHash)))
	}
	return false
}

func apiKeyPrefix(rawKey string) string {
	parts := strings.Split(rawKey, "_")
	if len(parts) != 4 || parts[0] != "af" || parts[1] != "live" {
		return ""
	}
	return parts[2]
}

func requestAPIKey(r *http.Request) string {
	if key := r.Header.Get("X-API-Key"); key != "" {
		return key
	}
	authorization := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(authorization), "bearer ") {
		return strings.TrimSpace(authorization[len("bearer "):])
	}
	return ""
}

func monthlyQuotaWindow(now time.Time) (string, time.Duration) {
	now = now.UTC()
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	nextMonth := monthStart.AddDate(0, 1, 0)
	window := nextMonth.Sub(now)
	if window < time.Millisecond {
		window = time.Millisecond
	}
	return monthStart.Format("2006-01"), window
}

func pollSnapshots(
	ctx context.Context,
	store *store,
	controlPlaneURL,
	organizationID,
	controlPlaneToken string,
	interval time.Duration,
	nudge <-chan struct{},
) {
	if controlPlaneURL == "" {
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		fetchSnapshot(ctx, client, store, controlPlaneURL, organizationID, controlPlaneToken)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-nudge:
		}
	}
}

func fetchSnapshot(
	ctx context.Context,
	client *http.Client,
	store *store,
	controlPlaneURL,
	organizationID,
	controlPlaneToken string,
) {
	requestURL := strings.TrimRight(controlPlaneURL, "/") + "/api/v1/snapshot"
	if organizationID != "" {
		requestURL += "?organization_id=" + url.QueryEscape(organizationID)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		log.Printf("snapshot request setup failed: %v", err)
		return
	}
	if controlPlaneToken != "" {
		request.Header.Set("Authorization", "Bearer "+controlPlaneToken)
	}
	response, err := client.Do(request)
	if err != nil {
		log.Printf("snapshot poll failed: %v", err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		log.Printf("snapshot poll returned %s", response.Status)
		return
	}
	var next snapshot
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&next); err != nil {
		log.Printf("snapshot decode failed: %v", err)
		return
	}
	if err := store.replace(next); err != nil {
		log.Printf("snapshot rejected: %v", err)
	}
}

type requestLimiter interface {
	allow(context.Context, string, int64, time.Duration) (bool, int64, int64, error)
	take(context.Context, string, ratePolicy, int64) (int64, int64, int64, error)
	isRevoked(context.Context, string) (bool, error)
	reserve(context.Context, string, int64, int64, time.Duration) (bool, error)
	settle(context.Context, string, int64, time.Duration) error
	getCache(context.Context, string) ([]byte, error)
	setCache(context.Context, string, []byte, time.Duration) error
	recordUsage(context.Context, usageEvent) error
}

type aiRequest struct {
	Model                string
	EstimatedInputTokens int64
	MaxOutputTokens      int64
	Stream               bool
	CacheHash            string
}

func inspectAIRequest(r *http.Request) (aiRequest, error) {
	const maxRequestBody = 2 << 20
	if r.Body == nil {
		return aiRequest{}, errors.New("AI request body is required")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if err != nil {
		return aiRequest{}, fmt.Errorf("read AI request body: %w", err)
	}
	if len(body) > maxRequestBody {
		return aiRequest{}, errors.New("AI request body exceeds 2 MiB")
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	requestBody := append([]byte(nil), body...)
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(requestBody)), nil
	}

	var request struct {
		Model              string          `json:"model"`
		MaxTokens          int64           `json:"max_tokens"`
		MaxCompletionToken int64           `json:"max_completion_tokens"`
		MaxOutputTokens    int64           `json:"max_output_tokens"`
		Messages           json.RawMessage `json:"messages"`
		Input              json.RawMessage `json:"input"`
		Prompt             json.RawMessage `json:"prompt"`
		Stream             bool            `json:"stream"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		return aiRequest{}, fmt.Errorf("decode AI request body: %w", err)
	}
	if len(request.Model) > 128 {
		return aiRequest{}, errors.New("AI model identifier exceeds 128 characters")
	}
	maxOutput := request.MaxCompletionToken
	if maxOutput <= 0 {
		maxOutput = request.MaxTokens
	}
	if maxOutput <= 0 {
		maxOutput = request.MaxOutputTokens
	}
	if maxOutput <= 0 {
		maxOutput = 4096
	}
	if maxOutput > 100_000_000 {
		return aiRequest{}, errors.New("AI output token reservation exceeds the supported limit")
	}
	input := request.Messages
	if len(request.Input) > 0 {
		input = request.Input
	}
	if len(request.Prompt) > 0 {
		input = request.Prompt
	}
	inputTokens := int64((len(input) + 3) / 4)
	if inputTokens == 0 {
		inputTokens = int64((len(body) + 3) / 4)
	}

	hashInput := make([]byte, 0, len(r.URL.RequestURI())+1+len(body))
	hashInput = append(hashInput, r.URL.RequestURI()...)
	hashInput = append(hashInput, '\n')
	hashInput = append(hashInput, body...)
	hash := sha256.Sum256(hashInput)

	return aiRequest{
		Model:                request.Model,
		EstimatedInputTokens: inputTokens,
		MaxOutputTokens:      maxOutput,
		Stream:               request.Stream,
		CacheHash:            fmt.Sprintf("%x", hash),
	}, nil
}

type providerUsage struct {
	Model        string
	InputTokens  int64
	OutputTokens int64
	Present      bool
}

func parseProviderUsage(body []byte) providerUsage {
	var result providerUsage
	if len(body) == 0 {
		return result
	}
	var response map[string]any
	if json.Unmarshal(body, &response) == nil {
		return usageFromResponse(response)
	}
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var event map[string]any
		if json.Unmarshal([]byte(payload), &event) != nil {
			continue
		}
		usage := usageFromResponse(event)
		if usage.Model != "" {
			result.Model = usage.Model
		}
		if usage.Present {
			result.InputTokens = usage.InputTokens
			result.OutputTokens = usage.OutputTokens
			result.Present = true
		}
	}
	return result
}

func usageFromResponse(response map[string]any) providerUsage {
	result := providerUsage{}
	if model, ok := response["model"].(string); ok {
		result.Model = model
	}
	usageResponse := response
	if nested, ok := response["response"].(map[string]any); ok {
		usageResponse = nested
		if result.Model == "" {
			if model, ok := nested["model"].(string); ok {
				result.Model = model
			}
		}
	}
	usage, ok := usageResponse["usage"].(map[string]any)
	if !ok {
		return result
	}
	result.InputTokens, result.Present = usageInteger(usage, "prompt_tokens")
	if !result.Present {
		result.InputTokens, result.Present = usageInteger(usage, "input_tokens")
	}
	var outputPresent bool
	result.OutputTokens, outputPresent = usageInteger(usage, "completion_tokens")
	if !outputPresent {
		result.OutputTokens, outputPresent = usageInteger(usage, "output_tokens")
	}
	result.Present = result.Present || outputPresent
	return result
}

func usageInteger(values map[string]any, key string) (int64, bool) {
	switch value := values[key].(type) {
	case json.Number:
		number, err := value.Int64()
		return number, err == nil && number >= 0
	case float64:
		if value < 0 || value > 100_000_000 || math.Trunc(value) != value {
			return 0, false
		}
		return int64(value), true
	default:
		return 0, false
	}
}

func addCosts(first, second int64) int64 {
	if first > math.MaxInt64-second {
		return math.MaxInt64
	}
	return first + second
}

func costForTokens(tokens, microsPerMillion int64) int64 {
	if tokens <= 0 || microsPerMillion <= 0 {
		return 0
	}
	wholeMillions := tokens / 1_000_000
	remainder := tokens % 1_000_000
	if wholeMillions > math.MaxInt64/microsPerMillion ||
		remainder > math.MaxInt64/microsPerMillion {
		return math.MaxInt64
	}
	cost := wholeMillions * microsPerMillion
	fractionalCost := remainder * microsPerMillion / 1_000_000
	if remainder*microsPerMillion%1_000_000 != 0 {
		fractionalCost++
	}
	return addCosts(cost, fractionalCost)
}

func isAIInferencePath(path string) bool {
	for _, suffix := range []string{"/chat/completions", "/completions", "/responses", "/embeddings"} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

func priceForModel(candidate route, model string) (modelPrice, bool) {
	for _, price := range candidate.ModelPrices {
		if price.Model == model {
			return price, true
		}
	}
	return modelPrice{}, false
}

func proxyHandler(store *store, limiter requestLimiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := store.current()
		prefix := apiKeyPrefix(requestAPIKey(r))
		keyOrganizationID := ""
		keyAPIID := ""
		keyEnvironmentID := ""
		for _, key := range current.APIKeys {
			if key.Prefix == prefix {
				keyOrganizationID = key.OrganizationID
				keyAPIID = key.APIID
				keyEnvironmentID = key.EnvironmentID
				break
			}
		}
		candidate, ok := findRouteForAPI(current.Routes, r, keyOrganizationID, keyAPIID, keyEnvironmentID)
		if !ok {
			http.Error(w, "route not found", http.StatusNotFound)
			return
		}
		organizationID := candidate.OrganizationID
		if organizationID == "" {
			organizationID = current.OrganizationID
		}
		if candidate.KeyRequired {
			hmacSecret := os.Getenv("API_KEY_HMAC_SECRET")
			if hmacSecret == "" {
				http.Error(w, "API key verification is not configured", http.StatusServiceUnavailable)
				return
			}
			rawKey := requestAPIKey(r)
			prefix = apiKeyPrefix(rawKey)
			if prefix != "" {
				revoked, err := limiter.isRevoked(r.Context(), prefix)
				if errors.Is(err, errRedisNotConfigured) {
					err = nil
				}
				if err != nil && !candidate.RedisFailOpen {
					http.Error(w, "API key revocation check unavailable", http.StatusServiceUnavailable)
					return
				}
				if err != nil {
					w.Header().Set("X-API-Key-Revocation-Check", "unavailable")
				}
				if revoked {
					http.Error(w, "invalid or missing API key", http.StatusUnauthorized)
					return
				}
			}
			organizationKeys := make([]apiKey, 0, len(current.APIKeys))
			for _, key := range current.APIKeys {
				if key.OrganizationID == "" || key.OrganizationID == organizationID {
					organizationKeys = append(organizationKeys, key)
				}
			}
			if !verifyAPIKey(rawKey, organizationKeys, hmacSecret) {
				http.Error(w, "invalid or missing API key", http.StatusUnauthorized)
				return
			}
		}
		if candidate.SunsetAt != "" {
			sunset, err := parseSunsetAt(candidate.SunsetAt)
			if err != nil {
				http.Error(w, "API version sunset is misconfigured", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Sunset", sunset.UTC().Format(http.TimeFormat))
			if !time.Now().Before(sunset) {
				http.Error(w, "API version has been sunset", http.StatusGone)
				return
			}
		}
		if !endpointAllowed(candidate, r.Method, upstreamPath(candidate, r.URL.Path)) {
			http.Error(w, "endpoint not permitted", http.StatusForbidden)
			return
		}
		maxRequestBytes := candidate.MaxRequestBytes
		if maxRequestBytes <= 0 {
			maxRequestBytes = defaultMaxRequestBytes
		}
		if r.ContentLength > maxRequestBytes {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
		}

		if candidate.Limit > 0 {
			windowSeconds := candidate.LimitWindow
			if windowSeconds <= 0 {
				windowSeconds = 60
			}
			identity := apiKeyPrefix(requestAPIKey(r))
			if identity == "" {
				identity = r.RemoteAddr
				if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
					identity = host
				}
			}
			limitKey := fmt.Sprintf("apiforge:limit:%s:%s:%s", organizationID, candidate.Path, identity)
			allowed, remaining, resetMS, err := rateLimit(r.Context(), limiter, &store.leases, limitKey, candidate, windowSeconds)
			if err != nil {
				if !candidate.RedisFailOpen {
					http.Error(w, "rate limiter unavailable", http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("X-RateLimit-Error", "redis-unavailable")
			} else {
				w.Header().Set("X-RateLimit-Limit", fmt.Sprintf("%d", candidate.Limit))
				w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%d", remaining))
				w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", resetMS/1000))
				if !allowed {
					if resetMS > 0 {
						w.Header().Set("Retry-After", fmt.Sprintf("%.0f", math.Ceil(float64(resetMS)/1000)))
					}
					http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
					return
				}
			}
		}
		if candidate.MonthlyLimit > 0 {
			month, window := monthlyQuotaWindow(time.Now())
			quotaKey := fmt.Sprintf("apiforge:quota:%s:%s", organizationID, month)
			allowed, remaining, resetMS, err := limiter.allow(r.Context(), quotaKey, candidate.MonthlyLimit, window)
			if err != nil {
				if !candidate.RedisFailOpen {
					http.Error(w, "monthly quota service unavailable", http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("X-Quota-Error", "redis-unavailable")
			} else {
				w.Header().Set("X-Quota-Limit", fmt.Sprintf("%d", candidate.MonthlyLimit))
				w.Header().Set("X-Quota-Remaining", fmt.Sprintf("%d", remaining))
				w.Header().Set("X-Quota-Reset", fmt.Sprintf("%d", resetMS/1000))
				if !allowed {
					if resetMS > 0 {
						w.Header().Set("Retry-After", fmt.Sprintf("%.0f", math.Ceil(float64(resetMS)/1000)))
					}
					http.Error(w, "monthly quota exceeded", http.StatusTooManyRequests)
					return
				}
			}
		}

		target, err := url.Parse(candidate.Upstream)
		if err != nil || (target.Scheme != "http" && target.Scheme != "https") {
			http.Error(w, "invalid upstream", http.StatusBadGateway)
			return
		}
		var aiReq aiRequest
		var estimatedCostMicros int64
		var reservedCostMicros int64
		var reservedTokens int64
		budgetKey := ""
		tokenBudgetKey := ""
		var budgetWindow time.Duration
		if candidate.ProviderType == "openai-compatible" && r.Method == http.MethodPost &&
			isAIInferencePath(r.URL.Path) {
			parsedRequest, err := inspectAIRequest(r)
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			if err != nil {
				http.Error(w, "invalid AI request: "+err.Error(), http.StatusBadRequest)
				return
			}
			aiReq = parsedRequest
			reservedTokens = aiReq.EstimatedInputTokens + aiReq.MaxOutputTokens
			price, priced := priceForModel(candidate, aiReq.Model)
			if priced {
				estimatedCostMicros = addCosts(
					costForTokens(aiReq.EstimatedInputTokens, price.InputCostMicrosPerMillionTokens),
					costForTokens(aiReq.MaxOutputTokens, price.OutputCostMicrosPerMillionTokens),
				)
			}
			if candidate.MonthlyAIBudgetMicros != nil || candidate.AITokensPerMinute != nil {
				if aiReq.Model == "" || !priced {
					http.Error(w, "AI model pricing is not configured", http.StatusUnprocessableEntity)
					return
				}
				if candidate.MonthlyAIBudgetMicros != nil {
					reservedCostMicros = estimatedCostMicros
					month, window := monthlyQuotaWindow(time.Now())
					budgetWindow = window
					budgetKey = fmt.Sprintf("apiforge:ai:budget:%s:%s", organizationID, month)
					reserved, err := limiter.reserve(
						r.Context(),
						budgetKey,
						reservedCostMicros,
						*candidate.MonthlyAIBudgetMicros,
						budgetWindow,
					)
					if err != nil {
						http.Error(w, "AI budget service unavailable", http.StatusServiceUnavailable)
						return
					}
					if !reserved {
						http.Error(w, "monthly AI spend budget exceeded", http.StatusTooManyRequests)
						return
					}
				}
				if candidate.AITokensPerMinute != nil {
					minute := time.Now().UTC().Unix() / 60
					tokenBudgetKey = fmt.Sprintf("apiforge:ai:tokens:%s:%d", organizationID, minute)
					reserved, err := limiter.reserve(
						r.Context(),
						tokenBudgetKey,
						reservedTokens,
						*candidate.AITokensPerMinute,
						time.Minute,
					)
					if err != nil {
						if budgetKey != "" {
							_ = limiter.settle(r.Context(), budgetKey, -reservedCostMicros, budgetWindow)
						}
						http.Error(w, "AI token quota service unavailable", http.StatusServiceUnavailable)
						return
					}
					if !reserved {
						if budgetKey != "" {
							_ = limiter.settle(r.Context(), budgetKey, -reservedCostMicros, budgetWindow)
						}
						http.Error(w, "AI token rate limit exceeded", http.StatusTooManyRequests)
						return
					}
				}
			}
		}
		timeout := 10 * time.Second
		if candidate.TimeoutMillis > 0 {
			timeout = time.Duration(candidate.TimeoutMillis) * time.Millisecond
		}
		transport := store.transport(timeout)
		proxy := httputil.NewSingleHostReverseProxy(target)
		var proxyTransport http.RoundTripper = transport
		if candidate.FallbackUpstream != "" {
			fallbackURL, _ := url.Parse(candidate.FallbackUpstream)
			proxyTransport = &failoverTransport{
				primary:     target,
				fallback:    fallbackURL,
				fallbackKey: candidate.FallbackAPIKey,
				base:        transport,
			}
		}
		proxy.Transport = proxyTransport
		proxy.FlushInterval = -1
		maxResponseBytes := candidate.MaxResponseBytes
		if maxResponseBytes <= 0 {
			maxResponseBytes = defaultMaxResponseBytes
		}
		proxy.ModifyResponse = func(resp *http.Response) error {
			resp.Header.Del("Server")
			resp.Header.Del("X-Powered-By")
			if resp.ContentLength > maxResponseBytes {
				return errResponseTooLarge
			}
			// Unknown or lying lengths are cut off mid-stream at the limit.
			resp.Body = &limitedBody{ReadCloser: resp.Body, remaining: maxResponseBytes}
			return nil
		}
		proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
			log.Printf("upstream proxy error: %v", err)
			var tooLarge *http.MaxBytesError
			var netErr net.Error
			switch {
			case errors.As(err, &tooLarge):
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout():
				http.Error(w, "upstream timed out", http.StatusGatewayTimeout)
			default:
				http.Error(w, "bad gateway", http.StatusBadGateway)
			}
		}

		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		r = r.WithContext(ctx)
		requestPath := r.URL.Path
		keyPrefix := apiKeyPrefix(requestAPIKey(r))
		if !candidate.KeyRequired {
			keyPrefix = ""
		}
		r.URL.Path = upstreamPath(candidate, r.URL.Path)
		r.Host = target.Host
		stripHeaders(r.Header)
		applyProviderAuthentication(candidate, r.Header)
		cacheKey := ""
		if candidate.CacheTTLSeconds > 0 && candidate.ProviderType == "openai-compatible" &&
			r.Method == http.MethodPost && isAIInferencePath(requestPath) && !aiReq.Stream {
			cacheKey = responseCacheKey(candidate, organizationID, keyPrefix, aiReq.CacheHash)
			r.Header.Del("Accept-Encoding")
		}
		startedAt := time.Now()
		captured := &responseCapture{ResponseWriter: w, captureCache: cacheKey != ""}
		cacheHit := false
		if cacheKey != "" {
			cachedBody, err := limiter.getCache(r.Context(), cacheKey)
			if err != nil {
				releaseAIReservations(
					limiter,
					r.Context(),
					budgetKey,
					reservedCostMicros,
					budgetWindow,
					tokenBudgetKey,
					reservedTokens,
				)
				http.Error(w, "response cache unavailable", http.StatusServiceUnavailable)
				return
			}
			if len(cachedBody) > 0 {
				var cached cachedResponse
				if err := json.Unmarshal(cachedBody, &cached); err != nil ||
					cached.StatusCode < 200 || cached.StatusCode >= 300 ||
					!strings.HasPrefix(cached.ContentType, "application/json") || len(cached.Body) > 1<<20 {
					releaseAIReservations(
						limiter,
						r.Context(),
						budgetKey,
						reservedCostMicros,
						budgetWindow,
						tokenBudgetKey,
						reservedTokens,
					)
					http.Error(w, "response cache entry is invalid", http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", cached.ContentType)
				captured.WriteHeader(cached.StatusCode)
				if _, err := captured.Write(cached.Body); err != nil {
					log.Printf("cached AI response write failed for organization %s: %v", organizationID, err)
				}
				cacheHit = true
			}
		}
		if !cacheHit {
			proxy.ServeHTTP(captured, r)
		}
		if cacheKey != "" && !cacheHit && captured.statusCode >= 200 && captured.statusCode < 300 &&
			!captured.cacheOverflow && len(captured.cacheBody) > 0 {
			contentType := w.Header().Get("Content-Type")
			if strings.HasPrefix(contentType, "application/json") {
				cacheValue, err := json.Marshal(cachedResponse{
					StatusCode:  captured.statusCode,
					ContentType: contentType,
					Body:        captured.cacheBody,
				})
				if err != nil {
					log.Printf("encode AI cache entry for organization %s failed: %v", organizationID, err)
				} else if err := limiter.setCache(
					context.Background(),
					cacheKey,
					cacheValue,
					time.Duration(candidate.CacheTTLSeconds)*time.Second,
				); err != nil {
					log.Printf("AI response cache write failed for organization %s: %v", organizationID, err)
				}
			}
		}
		occurredAt := time.Now()
		model := ""
		var inputTokens, outputTokens, costMicros int64
		if candidate.ProviderType == "openai-compatible" {
			providerUsage := parseProviderUsage(captured.usageCapture)
			model = providerUsage.Model
			if model == "" {
				model = aiReq.Model
			}
			if providerUsage.Present {
				inputTokens = providerUsage.InputTokens
				outputTokens = providerUsage.OutputTokens
			} else if reservedTokens > 0 {
				inputTokens = aiReq.EstimatedInputTokens
				outputTokens = aiReq.MaxOutputTokens
			}
			price, priced := priceForModel(candidate, model)
			if !priced && aiReq.Model != "" {
				price, priced = priceForModel(candidate, aiReq.Model)
			}
			if priced && providerUsage.Present {
				costMicros = addCosts(
					costForTokens(inputTokens, price.InputCostMicrosPerMillionTokens),
					costForTokens(outputTokens, price.OutputCostMicrosPerMillionTokens),
				)
			} else if !providerUsage.Present && estimatedCostMicros > 0 {
				costMicros = estimatedCostMicros
			} else if budgetKey != "" {
				costMicros = reservedCostMicros
			}
			usageCtx, usageCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			if budgetKey != "" {
				if err := limiter.settle(usageCtx, budgetKey, costMicros-reservedCostMicros, budgetWindow); err != nil {
					log.Printf("AI budget settlement failed for organization %s: %v", organizationID, err)
				}
			}
			if tokenBudgetKey != "" && providerUsage.Present {
				actualTokens := inputTokens + outputTokens
				if err := limiter.settle(usageCtx, tokenBudgetKey, actualTokens-reservedTokens, time.Minute); err != nil {
					log.Printf("AI token reservation settlement failed for organization %s: %v", organizationID, err)
				}
			}
			usageCancel()
		}
		event := usageEvent{
			EventID:            newEventID(),
			OrganizationID:     organizationID,
			APIKeyPrefix:       keyPrefix,
			Sampled:            sampleRequestLog(store.requestLogSampleRate),
			Method:             r.Method,
			Path:               requestPath,
			StatusCode:         captured.statusCode,
			ResponseBytes:      captured.bytesWritten,
			DurationMS:         occurredAt.Sub(startedAt).Milliseconds(),
			Model:              model,
			InputTokens:        inputTokens,
			OutputTokens:       outputTokens,
			CostMicros:         costMicros,
			ReservedCostMicros: reservedCostMicros,
			OccurredAt:         occurredAt,
		}
		usageCtx, usageCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer usageCancel()
		if err := limiter.recordUsage(usageCtx, event); err != nil {
			log.Printf("usage event enqueue failed for organization %s: %v", organizationID, err)
		}
	})
}

// rateLimit admits one request against the route's shared policy. With LocalBatch > 1
// it leases a batch of tokens per Redis round trip and serves the rest from memory.
func rateLimit(
	ctx context.Context,
	limiter requestLimiter,
	leases *leaseCache,
	key string,
	candidate route,
	windowSeconds int64,
) (allowed bool, remaining, retryMS int64, err error) {
	now := time.Now()
	if candidate.LocalBatch > 1 {
		if leased, ok := leases.take(key, now); ok {
			return true, leased.remaining + leased.tokens, 0, nil
		}
	}
	want := int64(1)
	if candidate.LocalBatch > 1 {
		want = candidate.LocalBatch
	}
	policy := ratePolicy{
		Algorithm: candidate.LimitAlgorithm,
		Limit:     candidate.Limit,
		Burst:     candidate.LimitBurst,
		Window:    time.Duration(windowSeconds) * time.Second,
	}
	granted, remaining, retryMS, err := limiter.take(ctx, key, policy, want)
	if err != nil || granted < 1 {
		return false, remaining, retryMS, err
	}
	if granted > 1 {
		leases.put(key, granted-1, remaining, now)
	}
	return true, remaining + granted - 1, 0, nil
}

func sampleRequestLog(rate float64) bool {
	if rate <= 0 {
		return false
	}
	if rate >= 1 {
		return true
	}
	return rand.Float64() < rate
}

type responseCapture struct {
	http.ResponseWriter
	statusCode    int
	bytesWritten  int64
	usageCapture  []byte
	cacheBody     []byte
	captureCache  bool
	cacheOverflow bool
}

func (w *responseCapture) captureUsage(body []byte) {
	const maxCapture = 1 << 20
	if len(body) >= maxCapture {
		w.usageCapture = append(w.usageCapture[:0], body[len(body)-maxCapture:]...)
		return
	}
	w.usageCapture = append(w.usageCapture, body...)
	if len(w.usageCapture) > maxCapture {
		w.usageCapture = append(w.usageCapture[:0], w.usageCapture[len(w.usageCapture)-maxCapture:]...)
	}
}

func (w *responseCapture) WriteHeader(statusCode int) {
	if w.statusCode != 0 {
		return
	}
	w.statusCode = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *responseCapture) Write(body []byte) (int, error) {
	if w.statusCode == 0 {
		w.WriteHeader(http.StatusOK)
	}
	written, err := w.ResponseWriter.Write(body)
	w.bytesWritten += int64(written)
	w.captureUsage(body[:written])
	if w.captureCache {
		w.captureResponseBody(body[:written])
	}
	return written, err
}

func (w *responseCapture) captureResponseBody(body []byte) {
	const maxCacheBody = 1 << 20
	if w.cacheOverflow {
		return
	}
	if len(w.cacheBody)+len(body) > maxCacheBody {
		w.cacheBody = nil
		w.cacheOverflow = true
		return
	}
	w.cacheBody = append(w.cacheBody, body...)
}

func (w *responseCapture) Flush() {
	if w.statusCode == 0 {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *responseCapture) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *responseCapture) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func (w *responseCapture) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func main() {
	log.SetOutput(redact.NewWriter(os.Stderr))
	addr := flag.String("addr", ":8080", "gateway listen address")
	snapshotPath := flag.String("snapshot", "gateway/snapshot.json", "last known snapshot (must be writable)")
	controlPlaneURL := flag.String("control-plane", "", "control plane URL")
	organizationID := flag.String("organization", "", "organization ID to poll")
	controlPlaneToken := flag.String("control-plane-token", "", "bearer token for the control-plane snapshot API")
	pollInterval := flag.Duration("poll", 5*time.Second, "snapshot poll interval")
	redisAddress := flag.String("redis", "", "Redis address for shared rate limits")
	requestLogSampleRate := flag.Float64("request-log-sample-rate", 0.1, "fraction of requests to persist as request logs")
	allowPrivateHosts := flag.String("allow-private-upstream-hosts", "",
		"comma-separated upstream host names exempt from the SSRF address check (local test stacks only)")
	flag.Parse()
	if *requestLogSampleRate < 0 || *requestLogSampleRate > 1 {
		log.Fatal("-request-log-sample-rate must be between 0 and 1")
	}
	if *controlPlaneURL != "" && *controlPlaneToken == "" {
		log.Fatal("-control-plane-token is required when snapshot polling is enabled")
	}
	allowedPrivateHosts := map[string]bool{}
	for _, host := range strings.Split(*allowPrivateHosts, ",") {
		if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
			allowedPrivateHosts[host] = true
			log.Printf("WARNING: SSRF address check disabled for upstream host %q", host)
		}
	}

	if err := os.MkdirAll(filepath.Dir(*snapshotPath), 0o755); err != nil {
		log.Fatal(err)
	}
	rateLimiter := newLimiter(*redisAddress)
	store := &store{
		diskPath:             *snapshotPath,
		limiter:              rateLimiter,
		requestLogSampleRate: *requestLogSampleRate,
		allowedPrivateHosts:  allowedPrivateHosts,
	}
	if err := store.loadDisk(); err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nudge := make(chan struct{}, 1)
	go rateLimiter.subscribeConfigChanges(ctx, nudge)
	go pollSnapshots(ctx, store, *controlPlaneURL, *organizationID, *controlPlaneToken, *pollInterval, nudge)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":           "ok",
			"snapshot_version": store.current().Version,
		})
	})
	mux.Handle("/", proxyHandler(store, rateLimiter))

	server := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	log.Printf("APIForge gateway listening on %s", *addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

var errResponseTooLarge = errors.New("upstream response exceeds the size limit")

type limitedBody struct {
	io.ReadCloser
	remaining int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, errResponseTooLarge
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func copyResponse(dst io.Writer, src io.Reader) error {
	_, err := io.Copy(dst, src)
	return err
}
