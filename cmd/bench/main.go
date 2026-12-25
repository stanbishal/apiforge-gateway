// Command bench is a closed-loop HTTP load generator for the APIForge benchmarks.
//
//	go run ./cmd/bench -url http://gateway:8080/weather/ -header "X-API-Key: af_live_..." -c 100 -d 30s
//
// It prints one JSON line: request count, throughput, status counts and latency
// percentiles. Run it once against the upstream directly and once through the
// gateway; the difference is the latency the gateway adds.
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

func main() {
	target := flag.String("url", "", "URL to request")
	header := flag.String("header", "", `optional request header, "Name: value"`)
	concurrency := flag.Int("c", 100, "concurrent clients")
	duration := flag.Duration("d", 30*time.Second, "measurement duration")
	warmup := flag.Duration("warmup", 3*time.Second, "unmeasured warm-up before the run")
	label := flag.String("label", "", "label copied into the output")
	flag.Parse()
	if *target == "" {
		log.Fatal("-url is required")
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        *concurrency,
			MaxIdleConnsPerHost: *concurrency,
			IdleConnTimeout:     90 * time.Second,
		},
	}
	request := func() (int, time.Duration) {
		r, _ := http.NewRequest(http.MethodGet, *target, nil)
		if name, value, ok := strings.Cut(*header, ":"); ok {
			r.Header.Set(strings.TrimSpace(name), strings.TrimSpace(value))
		}
		started := time.Now()
		response, err := client.Do(r)
		if err != nil {
			return 0, time.Since(started)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		return response.StatusCode, time.Since(started)
	}

	run := func(length time.Duration, record bool) ([]time.Duration, map[int]int) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		latencies := make([]time.Duration, 0, 1<<16)
		statuses := map[int]int{}
		deadline := time.Now().Add(length)
		for i := 0; i < *concurrency; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				local := make([]time.Duration, 0, 1024)
				localStatuses := map[int]int{}
				for time.Now().Before(deadline) {
					status, latency := request()
					localStatuses[status]++
					local = append(local, latency)
				}
				if record {
					mu.Lock()
					latencies = append(latencies, local...)
					for status, count := range localStatuses {
						statuses[status] += count
					}
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		return latencies, statuses
	}

	run(*warmup, false)
	latencies, statuses := run(*duration, true)
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	percentile := func(fraction float64) float64 {
		if len(latencies) == 0 {
			return 0
		}
		index := int(float64(len(latencies)-1) * fraction)
		return float64(latencies[index].Microseconds()) / 1000
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"label":               *label,
		"concurrency":         *concurrency,
		"duration_s":          duration.Seconds(),
		"requests":            len(latencies),
		"requests_per_second": float64(len(latencies)) / duration.Seconds(),
		"statuses":            statuses,
		"latency_ms": map[string]float64{
			"p50": percentile(0.50), "p90": percentile(0.90), "p99": percentile(0.99),
		},
	})
}
