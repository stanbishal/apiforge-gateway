package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestEventFromMessage(t *testing.T) {
	message := redis.XMessage{
		ID: "1764342000000-0",
		Values: map[string]interface{}{
			"organization_id":      "org-1",
			"api_key_prefix":       "abc123",
			"method":               "GET",
			"path":                 "/weather/current",
			"status_code":          "200",
			"response_bytes":       "123",
			"duration_ms":          "9",
			"model":                "gpt-4o-mini",
			"input_tokens":         "12",
			"output_tokens":        "4",
			"cost_micros":          "3",
			"reserved_cost_micros": "10",
			"sampled":              "true",
			"occurred_at":          "2026-11-28T15:00:00Z",
		},
	}

	event, err := eventFromMessage(message)
	if err != nil {
		t.Fatal(err)
	}
	if event.EventID != message.ID || event.OrganizationID != "org-1" ||
		event.StatusCode != 200 || event.ResponseBytes != 123 || event.DurationMS != 9 || !event.Sampled {
		t.Fatalf("unexpected usage event: %+v", event)
	}
	if event.Model != "gpt-4o-mini" || event.InputTokens != 12 || event.OutputTokens != 4 ||
		event.CostMicros != 3 || event.ReservedCostMicros != 10 {
		t.Fatalf("unexpected AI usage fields: %+v", event)
	}
}

func TestRetriedStreamEntriesKeepTheGatewayEventID(t *testing.T) {
	values := map[string]interface{}{
		"event_id":        "3f0c2a9e8b7d4c1a9e8b7d4c1a9e8b7d",
		"organization_id": "org-1",
		"method":          "GET",
		"path":            "/weather/current",
		"status_code":     "200",
		"response_bytes":  "1",
		"duration_ms":     "1",
		"occurred_at":     "2026-11-28T15:00:00Z",
	}
	// Same request written twice (gateway XADD retry): different stream IDs.
	first, err := eventFromMessage(redis.XMessage{ID: "1764342000000-0", Values: values})
	if err != nil {
		t.Fatal(err)
	}
	second, err := eventFromMessage(redis.XMessage{ID: "1764342000001-0", Values: values})
	if err != nil {
		t.Fatal(err)
	}
	if first.EventID != "3f0c2a9e8b7d4c1a9e8b7d4c1a9e8b7d" || first.EventID != second.EventID {
		t.Fatalf("expected both deliveries to carry the gateway event ID, got %q and %q", first.EventID, second.EventID)
	}

	values["event_id"] = string(make([]byte, 65))
	if _, err := eventFromMessage(redis.XMessage{ID: "1-0", Values: values}); err == nil {
		t.Fatal("expected oversized event_id to be rejected")
	}
}

func TestEventFromMessageRejectsInvalidSampledFlag(t *testing.T) {
	message := redis.XMessage{
		ID: "1764342000000-0",
		Values: map[string]interface{}{
			"organization_id": "org-1",
			"method":          "GET",
			"path":            "/weather/current",
			"status_code":     "200",
			"response_bytes":  "0",
			"duration_ms":     "0",
			"sampled":         "sometimes",
			"occurred_at":     "2026-11-28T15:00:00Z",
		},
	}

	if _, err := eventFromMessage(message); err == nil {
		t.Fatal("expected invalid sampled flag to be rejected")
	}
}

func TestEventFromMessageRejectsInvalidStatus(t *testing.T) {
	message := redis.XMessage{
		ID: "1764342000000-0",
		Values: map[string]interface{}{
			"organization_id": "org-1",
			"method":          "GET",
			"path":            "/weather/current",
			"status_code":     "99",
			"response_bytes":  "0",
			"duration_ms":     "0",
			"occurred_at":     "2026-11-28T15:00:00Z",
		},
	}

	if _, err := eventFromMessage(message); err == nil {
		t.Fatal("expected invalid status to be rejected")
	}
}

func TestSignProducesSHA256HMAC(t *testing.T) {
	signature, err := hex.DecodeString(sign([]byte("event"), "secret"))
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if len(signature) != 32 {
		t.Fatalf("expected 32-byte HMAC, got %d bytes", len(signature))
	}
}

type batchFixture struct {
	client   *redis.Client
	group    string
	messages []redis.XMessage
}

// newBatchFixture writes the given entries to the usage stream and reads them
// back through a fresh consumer group, as the worker would.
func newBatchFixture(t *testing.T, ctx context.Context, entries []map[string]interface{}) batchFixture {
	t.Helper()
	address := os.Getenv("REDIS_TEST_ADDR")
	if address == "" {
		t.Skip("REDIS_TEST_ADDR is not set")
	}
	client := redis.NewClient(&redis.Options{Addr: address})
	t.Cleanup(func() { _ = client.Close() })
	group := fmt.Sprintf("usage-worker-test-%d", time.Now().UnixNano())
	if err := client.XGroupCreateMkStream(ctx, usageStream, group, "$").Err(); err != nil {
		t.Fatalf("create test consumer group: %v", err)
	}
	t.Cleanup(func() { client.XGroupDestroy(context.Background(), usageStream, group) })
	for _, values := range entries {
		if err := client.XAdd(ctx, &redis.XAddArgs{Stream: usageStream, Values: values}).Err(); err != nil {
			t.Fatalf("enqueue usage event: %v", err)
		}
	}
	streams, err := client.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group: group, Consumer: "test-consumer", Streams: []string{usageStream, ">"},
		Count: int64(len(entries)), Block: time.Second,
	}).Result()
	if err != nil {
		t.Fatalf("read usage events: %v", err)
	}
	return batchFixture{client: client, group: group, messages: streams[0].Messages}
}

func testUsageEntry(eventID string) map[string]interface{} {
	return map[string]interface{}{
		"event_id": eventID, "organization_id": "org-test", "api_key_prefix": "test-prefix",
		"method": "GET", "path": "/weather/current", "status_code": 200,
		"response_bytes": 123, "duration_ms": 9, "occurred_at": "2026-11-28T15:00:00Z",
	}
}

func TestProcessBatchSendsOneSignedRequestAndDeadLettersRejections(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	suffix := fmt.Sprint(time.Now().UnixNano())
	invalid := testUsageEntry("bad-" + suffix)
	delete(invalid, "path") // fails local validation; never sent
	fixture := newBatchFixture(t, ctx, []map[string]interface{}{
		testUsageEntry("a-" + suffix), testUsageEntry("rejected-" + suffix), invalid, testUsageEntry("c-" + suffix),
	})

	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte("test-secret"))
		_, _ = mac.Write(body)
		if r.Header.Get("X-APIForge-Signature") != fmt.Sprintf("v1=%x", mac.Sum(nil)) {
			t.Error("batch signature did not match request body")
		}
		var batch struct {
			Events []usageEvent `json:"events"`
		}
		if err := json.Unmarshal(body, &batch); err != nil || len(batch.Events) != 3 {
			t.Errorf("expected 3 locally valid events in one batch, got %d (%v)", len(batch.Events), err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"accepted":2,"duplicates":0,"rejected":[{"index":1,"event_id":"rejected","errors":{"organization_id":["invalid"]}}]}`)
	}))
	defer server.Close()

	if err := processBatch(ctx, fixture.client, server.Client(), fixture.group, server.URL, "test-secret", fixture.messages); err != nil {
		t.Fatalf("process batch: %v", err)
	}

	if requests.Load() != 1 {
		t.Fatalf("expected one ingestion request for the batch, got %d", requests.Load())
	}
	pending, err := fixture.client.XPending(ctx, usageStream, fixture.group).Result()
	if err != nil || pending.Count != 0 {
		t.Fatalf("expected every entry acknowledged or dead-lettered, pending=%+v err=%v", pending, err)
	}
	deadLetters, err := fixture.client.XRevRangeN(ctx, "apiforge:usage:deadletter", "+", "-", 20).Result()
	if err != nil {
		t.Fatal(err)
	}
	deadLettered := map[string]bool{}
	for _, entry := range deadLetters {
		deadLettered[fmt.Sprint(entry.Values["source_id"])] = true
	}
	if !deadLettered[fixture.messages[1].ID] || !deadLettered[fixture.messages[2].ID] {
		t.Fatal("expected the server-rejected and the locally invalid entries in the dead-letter stream")
	}
	if deadLettered[fixture.messages[0].ID] || deadLettered[fixture.messages[3].ID] {
		t.Fatal("accepted entries must not be dead-lettered")
	}
}

func TestProcessBatchLeavesEntriesPendingOnRetryableFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	suffix := fmt.Sprint(time.Now().UnixNano())
	fixture := newBatchFixture(t, ctx, []map[string]interface{}{testUsageEntry("x-" + suffix), testUsageEntry("y-" + suffix)})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	if err := processBatch(ctx, fixture.client, server.Client(), fixture.group, server.URL, "test-secret", fixture.messages); err == nil {
		t.Fatal("expected a retryable error")
	}
	pending, err := fixture.client.XPending(ctx, usageStream, fixture.group).Result()
	if err != nil || pending.Count != 2 {
		t.Fatalf("expected both entries to stay pending for redelivery, pending=%+v err=%v", pending, err)
	}
	ids := []string{fixture.messages[0].ID, fixture.messages[1].ID}
	_ = acknowledge(ctx, fixture.client, fixture.group, ids...)
}
