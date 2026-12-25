package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stanbishal/apiforge-gateway/internal/redact"
)

const usageStream = "apiforge:usage"

// batchSize bounds both the stream read and one ingestion request (the control
// plane accepts up to 1,000 events per batch).
const batchSize = 500

type usageEvent struct {
	EventID            string `json:"event_id"`
	OrganizationID     string `json:"organization_id"`
	APIKeyPrefix       string `json:"api_key_prefix,omitempty"`
	Sampled            bool   `json:"sampled,omitempty"`
	Method             string `json:"method"`
	Path               string `json:"path"`
	StatusCode         int    `json:"status_code"`
	ResponseBytes      int64  `json:"response_bytes"`
	DurationMS         int64  `json:"duration_ms"`
	Model              string `json:"model,omitempty"`
	InputTokens        int64  `json:"input_tokens,omitempty"`
	OutputTokens       int64  `json:"output_tokens,omitempty"`
	CostMicros         int64  `json:"cost_micros,omitempty"`
	ReservedCostMicros int64  `json:"reserved_cost_micros,omitempty"`
	OccurredAt         string `json:"occurred_at"`
}

func main() {
	log.SetOutput(redact.NewWriter(os.Stderr))
	redisAddress := os.Getenv("REDIS_ADDR")
	if redisAddress == "" {
		log.Fatal("REDIS_ADDR is required")
	}
	secret := os.Getenv("USAGE_INGEST_HMAC_SECRET")
	if secret == "" {
		log.Fatal("USAGE_INGEST_HMAC_SECRET is required")
	}
	controlPlaneURL := strings.TrimRight(os.Getenv("CONTROL_PLANE_URL"), "/")
	if controlPlaneURL == "" {
		controlPlaneURL = "http://control-plane:8000"
	}

	redisClient := redis.NewClient(&redis.Options{
		Addr:         redisAddress,
		MaxRetries:   1,
		DialTimeout:  500 * time.Millisecond,
		ReadTimeout:  750 * time.Millisecond,
		WriteTimeout: 750 * time.Millisecond,
	})
	defer redisClient.Close()

	hostname, err := os.Hostname()
	if err != nil {
		log.Fatalf("get consumer hostname: %v", err)
	}
	consumer := fmt.Sprintf("%s-%d", hostname, os.Getpid())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := consume(ctx, redisClient, controlPlaneURL+"/api/v1/usage-events/batch", secret, consumer); err != nil {
		log.Fatal(err)
	}
}

func consume(ctx context.Context, client *redis.Client, endpoint, secret, consumer string) error {
	const group = "usage-ingestors"
	err := client.XGroupCreateMkStream(ctx, usageStream, group, "0").Err()
	if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		return fmt.Errorf("create usage consumer group: %w", err)
	}

	httpClient := &http.Client{Timeout: 5 * time.Second}
	for ctx.Err() == nil {
		pending, _, err := client.XAutoClaim(ctx, &redis.XAutoClaimArgs{
			Stream:   usageStream,
			Group:    group,
			Consumer: consumer,
			MinIdle:  30 * time.Second,
			Start:    "0-0",
			Count:    batchSize,
		}).Result()
		if err != nil && !errors.Is(err, redis.Nil) {
			log.Printf("claim pending usage events failed: %v", err)
			if !wait(ctx, time.Second) {
				break
			}
		}
		if len(pending) > 0 {
			if err := processBatch(ctx, client, httpClient, group, endpoint, secret, pending); err != nil {
				log.Printf("process %d pending usage events failed: %v", len(pending), err)
			}
		}

		streams, err := client.XReadGroup(ctx, &redis.XReadGroupArgs{
			Group:    group,
			Consumer: consumer,
			Streams:  []string{usageStream, ">"},
			Count:    batchSize,
			Block:    5 * time.Second,
		}).Result()
		if errors.Is(err, redis.Nil) {
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Printf("read usage events failed: %v", err)
			if !wait(ctx, time.Second) {
				break
			}
			continue
		}
		for _, stream := range streams {
			if err := processBatch(ctx, client, httpClient, group, endpoint, secret, stream.Messages); err != nil {
				log.Printf("process %d usage events failed: %v", len(stream.Messages), err)
			}
		}
	}

	return nil
}

// processBatch sends a batch of stream entries to the control plane in one signed
// request. Entries that fail local validation or that the control plane rejects
// go to the dead-letter stream; the rest are acknowledged together. On transport
// errors or retryable statuses nothing is acknowledged, so the batch is reclaimed
// and resent; event IDs make the resend count once.
func processBatch(
	ctx context.Context,
	redisClient *redis.Client,
	httpClient *http.Client,
	group string,
	endpoint string,
	secret string,
	messages []redis.XMessage,
) error {
	events := make([]usageEvent, 0, len(messages))
	sources := make([]redis.XMessage, 0, len(messages))
	for _, message := range messages {
		event, err := eventFromMessage(message)
		if err != nil {
			if deadLetterErr := deadLetter(ctx, redisClient, group, message, err); deadLetterErr != nil {
				return fmt.Errorf("%v; dead-letter failed: %w", err, deadLetterErr)
			}
			log.Printf("moved invalid usage event %s to dead-letter stream: %v", message.ID, err)
			continue
		}
		events = append(events, event)
		sources = append(sources, message)
	}
	if len(events) == 0 {
		return nil
	}

	payload, err := json.Marshal(map[string][]usageEvent{"events": events})
	if err != nil {
		return fmt.Errorf("encode usage batch: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("create usage ingestion request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-APIForge-Signature", "v1="+sign(payload, secret))
	response, err := httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("send usage batch: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read usage ingestion response: %w", err)
	}

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		if response.StatusCode >= 400 && response.StatusCode < 500 &&
			response.StatusCode != http.StatusUnauthorized &&
			response.StatusCode != http.StatusRequestTimeout &&
			response.StatusCode != http.StatusTooManyRequests {
			rejection := fmt.Errorf("usage ingestion permanently rejected batch: %s", response.Status)
			for _, message := range sources {
				if err := deadLetter(ctx, redisClient, group, message, rejection); err != nil {
					return fmt.Errorf("%v; dead-letter failed: %w", rejection, err)
				}
			}
			log.Printf("moved %d rejected usage events to dead-letter stream: %v", len(sources), rejection)
			return nil
		}
		return fmt.Errorf("usage ingestion returned %s", response.Status)
	}

	var result struct {
		Rejected []struct {
			Index  int             `json:"index"`
			Errors json.RawMessage `json:"errors"`
		} `json:"rejected"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("decode usage ingestion response: %w", err)
	}
	rejected := map[int]bool{}
	for _, item := range result.Rejected {
		if item.Index < 0 || item.Index >= len(sources) || rejected[item.Index] {
			continue
		}
		rejected[item.Index] = true
		cause := fmt.Errorf("usage ingestion rejected event: %s", item.Errors)
		if err := deadLetter(ctx, redisClient, group, sources[item.Index], cause); err != nil {
			return fmt.Errorf("%v; dead-letter failed: %w", cause, err)
		}
		log.Printf("moved rejected usage event %s to dead-letter stream: %v", sources[item.Index].ID, cause)
	}
	accepted := make([]string, 0, len(sources))
	for index, message := range sources {
		if !rejected[index] {
			accepted = append(accepted, message.ID)
		}
	}
	return acknowledge(ctx, redisClient, group, accepted...)
}

func deadLetter(
	ctx context.Context,
	redisClient *redis.Client,
	group string,
	message redis.XMessage,
	cause error,
) error {
	values, err := json.Marshal(message.Values)
	if err != nil {
		return fmt.Errorf("encode rejected event: %w", err)
	}
	pipe := redisClient.TxPipeline()
	pipe.XAdd(ctx, &redis.XAddArgs{
		Stream: "apiforge:usage:deadletter",
		Values: map[string]interface{}{
			"source_id": message.ID,
			"reason":    cause.Error(),
			"event":     string(values),
		},
	})
	pipe.XAck(ctx, usageStream, group, message.ID)
	pipe.XDel(ctx, usageStream, message.ID)
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("store dead-letter event: %w", err)
	}
	return nil
}

func acknowledge(ctx context.Context, redisClient *redis.Client, group string, messageIDs ...string) error {
	if len(messageIDs) == 0 {
		return nil
	}
	pipe := redisClient.TxPipeline()
	pipe.XAck(ctx, usageStream, group, messageIDs...)
	pipe.XDel(ctx, usageStream, messageIDs...)
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("acknowledge %d usage events: %w", len(messageIDs), err)
	}
	return nil
}

func eventFromMessage(message redis.XMessage) (usageEvent, error) {
	statusCode, err := fieldInt(message.Values, "status_code")
	if err != nil {
		return usageEvent{}, err
	}
	responseBytes, err := fieldInt64(message.Values, "response_bytes")
	if err != nil {
		return usageEvent{}, err
	}
	durationMS, err := fieldInt64(message.Values, "duration_ms")
	if err != nil {
		return usageEvent{}, err
	}
	inputTokens, err := optionalFieldInt64(message.Values, "input_tokens")
	if err != nil {
		return usageEvent{}, err
	}
	outputTokens, err := optionalFieldInt64(message.Values, "output_tokens")
	if err != nil {
		return usageEvent{}, err
	}
	costMicros, err := optionalFieldInt64(message.Values, "cost_micros")
	if err != nil {
		return usageEvent{}, err
	}
	reservedCostMicros, err := optionalFieldInt64(message.Values, "reserved_cost_micros")
	if err != nil {
		return usageEvent{}, err
	}

	// The gateway assigns event_id once per request; a retried XADD gets a new stream
	// ID but keeps the same event_id, so the control plane dedupes it. Stream IDs are
	// only a fallback for events written before gateways sent event_id.
	eventID := fieldString(message.Values, "event_id")
	if eventID == "" {
		eventID = message.ID
	}
	event := usageEvent{
		EventID:            eventID,
		OrganizationID:     fieldString(message.Values, "organization_id"),
		APIKeyPrefix:       fieldString(message.Values, "api_key_prefix"),
		Method:             fieldString(message.Values, "method"),
		Path:               fieldString(message.Values, "path"),
		StatusCode:         statusCode,
		ResponseBytes:      responseBytes,
		DurationMS:         durationMS,
		Model:              fieldString(message.Values, "model"),
		InputTokens:        inputTokens,
		OutputTokens:       outputTokens,
		CostMicros:         costMicros,
		ReservedCostMicros: reservedCostMicros,
		OccurredAt:         fieldString(message.Values, "occurred_at"),
	}
	if event.OrganizationID == "" || event.Method == "" || event.Path == "" || event.OccurredAt == "" {
		return usageEvent{}, fmt.Errorf("usage event %s is missing required fields", message.ID)
	}
	if sampled, ok := message.Values["sampled"]; ok {
		value := strings.ToLower(fmt.Sprint(sampled))
		if value != "true" && value != "false" && value != "1" && value != "0" {
			return usageEvent{}, fmt.Errorf("usage event %s has invalid sampled flag", message.ID)
		}
		event.Sampled = value == "true" || value == "1"
	}
	if statusCode < http.StatusContinue || statusCode > 599 || responseBytes < 0 || durationMS < 0 ||
		inputTokens < 0 || inputTokens > 100_000_000 || outputTokens < 0 || outputTokens > 100_000_000 ||
		costMicros < 0 || costMicros > 1_000_000_000_000_000 ||
		reservedCostMicros < 0 || reservedCostMicros > 1_000_000_000_000_000 {
		return usageEvent{}, fmt.Errorf("usage event %s has invalid measurements", message.ID)
	}
	if len(event.EventID) > 64 || len(event.Method) > 16 || len(event.Path) > 2048 ||
		len(event.APIKeyPrefix) > 16 || len(event.Model) > 128 {
		return usageEvent{}, fmt.Errorf("usage event %s exceeds field limits", message.ID)
	}
	if _, err := time.Parse(time.RFC3339Nano, event.OccurredAt); err != nil {
		return usageEvent{}, fmt.Errorf("usage event %s has invalid occurred_at: %w", message.ID, err)
	}
	return event, nil
}

func optionalFieldInt64(values map[string]interface{}, key string) (int64, error) {
	if _, ok := values[key]; !ok {
		return 0, nil
	}
	value, err := fieldInt64(values, key)
	if err != nil {
		return 0, err
	}
	return value, nil
}

func fieldString(values map[string]interface{}, key string) string {
	value, ok := values[key]
	if !ok {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	default:
		return fmt.Sprint(typed)
	}
}

func fieldInt(values map[string]interface{}, key string) (int, error) {
	value, err := strconv.Atoi(fieldString(values, key))
	if err != nil {
		return 0, fmt.Errorf("usage event field %s is not an integer: %w", key, err)
	}
	return value, nil
}

func fieldInt64(values map[string]interface{}, key string) (int64, error) {
	value, err := strconv.ParseInt(fieldString(values, key), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("usage event field %s is not an integer: %w", key, err)
	}
	return value, nil
}

func sign(payload []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	return fmt.Sprintf("%x", mac.Sum(nil))
}

func wait(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
