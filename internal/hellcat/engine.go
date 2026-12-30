package hellcat

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	xrate "golang.org/x/time/rate"
)

var defaultUserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
}

type RunOptions struct {
	Clients  int
	Rate     int
	Target   string
	Insecure bool
	Timeout  time.Duration
	Verbose  bool
}

type runner struct {
	opts      RunOptions
	success   uint64
	fail      uint64
	bytes     uint64
	errorLogs uint64
	start     time.Time
}

type proxyClient struct {
	proxy  Proxy
	client *http.Client
}

func logf(format string, args ...interface{}) {
	log.Printf("[hellcat-raw] "+format, args...)
}

func run(ctx context.Context, endpoints []*Endpoint, opts RunOptions) error {
	if opts.Clients < 1 {
		return fmt.Errorf("clients must be at least 1")
	}
	if opts.Target == "" {
		return fmt.Errorf("target is empty")
	}
	clients := make([]proxyClient, 0, len(endpoints))
	for _, ep := range endpoints {
		proxy, err := newProxy(ctx, ep)
		if err != nil {
			logf("skip %s %s:%d: %v", ep.Proto, ep.Server, ep.Port, err)
			continue
		}
		clients = append(clients, proxyClient{proxy: proxy, client: newHTTPClient(proxy, opts.Insecure, opts.Clients)})
	}
	if len(clients) == 0 {
		return fmt.Errorf("no usable proxy endpoints")
	}
	defer func() {
		for _, c := range clients {
			c.client.CloseIdleConnections()
			_ = c.proxy.Close()
		}
	}()

	var limiter *xrate.Limiter
	if opts.Rate > 0 {
		burst := opts.Rate
		if burst > 10000 {
			burst = 10000
		}
		limiter = xrate.NewLimiter(xrate.Limit(opts.Rate), burst)
	}

	r := &runner{opts: opts, start: time.Now()}
	logf("starting %d worker(s) across %d endpoint(s)", opts.Clients, len(clients))
	logf("target=%s rate=%d/s timeout=%s insecure-tls=%v", opts.Target, opts.Rate, opts.Timeout, opts.Insecure)

	var wg sync.WaitGroup
	for i := 0; i < opts.Clients; i++ {
		pc := clients[i%len(clients)]
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 32*1024)
			for {
				if ctx.Err() != nil {
					return
				}
				if limiter != nil {
					if err := limiter.Wait(ctx); err != nil {
						return
					}
				}
				ok, n, err := r.doRequest(ctx, pc.client, buf)
				if n > 0 {
					atomic.AddUint64(&r.bytes, uint64(n))
				}
				if ok {
					atomic.AddUint64(&r.success, 1)
				} else {
					atomic.AddUint64(&r.fail, 1)
					if err != nil && ctx.Err() == nil {
						limit := uint64(5)
						if r.opts.Verbose {
							limit = 100
						}
						if atomic.AddUint64(&r.errorLogs, 1) <= limit {
							logf("request failed: %v", err)
						}
					}
					if !sleepCtx(ctx, 100*time.Millisecond) {
						return
					}
				}
			}
		}()
	}

	statsCtx, stopStats := context.WithCancel(ctx)
	statsDone := make(chan struct{})
	go func() {
		defer close(statsDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-statsCtx.Done():
				return
			case <-ticker.C:
				r.printStats("STATS")
			}
		}
	}()

	wg.Wait()
	stopStats()
	<-statsDone
	r.printStats("FINAL")
	return nil
}

func (r *runner) doRequest(ctx context.Context, client *http.Client, buf []byte) (bool, int64, error) {
	reqCtx, cancel := context.WithTimeout(ctx, r.opts.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, r.opts.Target, nil)
	if err != nil {
		return false, 0, err
	}
	req.Header.Set("User-Agent", defaultUserAgents[rand.IntN(len(defaultUserAgents))])
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return false, 0, err
	}
	defer resp.Body.Close()
	n, err := io.CopyBuffer(io.Discard, resp.Body, buf)
	if err != nil {
		return false, n, err
	}
	if resp.StatusCode >= 400 {
		return false, n, fmt.Errorf("target returned %s", resp.Status)
	}
	return true, n, nil
}

func newHTTPClient(proxy Proxy, insecure bool, workers int) *http.Client {
	idleTotal, idlePerHost := idlePoolSizes(workers)
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           proxy.DialContext,
		ForceAttemptHTTP2:     false,
		DisableKeepAlives:     false,
		DisableCompression:    true,
		MaxIdleConns:          idleTotal,
		MaxIdleConnsPerHost:   idlePerHost,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: time.Second,
		ReadBufferSize:        32 * 1024,
		WriteBufferSize:       32 * 1024,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12}, //nolint:gosec
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// idlePoolSizes keeps enough keep-alive connections for the configured
// concurrency. The old fixed 128-per-host cap made 1000-worker runs close and
// redial most REALITY/TLS connections after every wave.
func idlePoolSizes(workers int) (total, perHost int) {
	total = 512
	perHost = 128
	if workers > 0 {
		if workers > perHost {
			perHost = workers
		}
		if workers*2 > total {
			total = workers * 2
		}
	}
	if perHost > 4096 {
		perHost = 4096
	}
	if total > 8192 {
		total = 8192
	}
	if total < perHost {
		total = perHost
	}
	return total, perHost
}

func (r *runner) printStats(label string) {
	success := atomic.LoadUint64(&r.success)
	fail := atomic.LoadUint64(&r.fail)
	bytes := atomic.LoadUint64(&r.bytes)
	elapsed := time.Since(r.start).Seconds()
	if elapsed <= 0 {
		elapsed = 1
	}
	total := success + fail
	if label == "FINAL" {
		logf("=== FINAL RESULTS ===")
		logf("duration: %s", time.Since(r.start).Round(time.Millisecond))
		logf("total requests: %d", total)
		logf("successful: %d (%.1f%%)", success, percent(success, total))
		logf("failed: %d (%.1f%%)", fail, percent(fail, total))
		logf("total bytes: %d", bytes)
		logf("average RPS: %.1f", float64(total)/elapsed)
		logf("average speed: %s", formatSpeed(float64(bytes)/elapsed))
		return
	}
	logf("%s: success=%d fail=%d bytes=%d rps=%.1f speed=%s", label, success, fail, bytes,
		float64(total)/elapsed, formatSpeed(float64(bytes)/elapsed))
}

func percent(part, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(part) / float64(total) * 100
}

func formatSpeed(bytesPerSec float64) string {
	switch {
	case bytesPerSec >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB/s", bytesPerSec/1024/1024/1024)
	case bytesPerSec >= 1024*1024:
		return fmt.Sprintf("%.1f MB/s", bytesPerSec/1024/1024)
	case bytesPerSec >= 1024:
		return fmt.Sprintf("%.0f KB/s", bytesPerSec/1024)
	default:
		return fmt.Sprintf("%.0f B/s", bytesPerSec)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
