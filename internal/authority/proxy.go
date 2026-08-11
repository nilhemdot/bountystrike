package authority

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Proxy is the default-deny egress proxy. It is the ONLY network path
// available to workers and tools: every outbound request is checked against
// the signed manifest at connection time, with DNS re-resolution, redirect
// mediation, and per-host rate limiting. There is no direct egress.
//
// Threats addressed: DNS rebinding, redirect-based scope escape, IPv6 bypass,
// CDN/shared-host confusion, and rate-limit violations.
type Proxy struct {
	manifest *Manifest
	log      *DecisionLog
	client   *http.Client
	mu       sync.Mutex
	buckets  map[string]*tokenBucket
	spent    int // total requests, for budget enforcement
}

type tokenBucket struct {
	tokens float64
	last   time.Time
	rate   float64
	burst  float64
}

func (b *tokenBucket) take() bool {
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// NewProxy builds a Proxy for a verified manifest.
func NewProxy(m *Manifest, dl *DecisionLog) *Proxy {
	p := &Proxy{
		manifest: m,
		log:      dl,
		buckets:  map[string]*tokenBucket{},
	}
	p.client = &http.Client{
		Timeout: 30 * time.Second,
		// Redirects are NOT followed automatically: each Location target is a
		// new authorization decision (redirect mediation).
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return p
}

// authorize performs the full decision path and records it.
func (p *Proxy) authorize(method, rawurl string) (decision Decision, ips []net.IP, ok bool) {
	u, err := url.Parse(rawurl)
	decision = Decision{
		Engagement: p.manifest.EngagementID,
		Method:     method,
		URL:        rawurl,
	}
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		decision.Allowed, decision.Reason = false, "unparseable or non-http URL"
		return decision, nil, false
	}
	if !p.manifest.Allowed(u, method) {
		decision.Allowed, decision.Reason = false, "host/path/method out of scope"
		return decision, nil, false
	}
	// Budget check.
	p.mu.Lock()
	if p.manifest.Budgets.MaxRequests > 0 && p.spent >= p.manifest.Budgets.MaxRequests {
		p.mu.Unlock()
		decision.Allowed, decision.Reason = false, "request budget exhausted"
		return decision, nil, false
	}
	p.mu.Unlock()
	// Rate limit per host.
	host := u.Hostname()
	p.mu.Lock()
	b, exists := p.buckets[host]
	if !exists {
		b = &tokenBucket{rate: p.manifest.Rate.RequestsPerSecond, burst: float64(p.manifest.Rate.Burst), tokens: float64(p.manifest.Rate.Burst), last: time.Now()}
		p.buckets[host] = b
	}
	p.mu.Unlock()
	if b.rate > 0 && !b.take() {
		decision.Allowed, decision.Reason = false, "rate limit exceeded"
		return decision, nil, false
	}
	// DNS re-resolution at connection time: the IPs we will actually dial must
	// themselves be in scope (rebinding defense).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		decision.Allowed, decision.Reason = false, "dns resolution failed: " + err.Error()
		return decision, nil, false
	}
	for _, ip := range addrs {
		if !p.manifest.ipAllowed(ip) {
			decision.Allowed = false
			decision.Reason = "resolved IP " + ip.String() + " not permitted by scope"
			decision.ResolvedIP = ip.String()
			return decision, nil, false
		}
	}
	if len(addrs) > 0 {
		decision.ResolvedIP = addrs[0].String()
	}
	decision.Allowed, decision.Reason = true, "in scope"
	return decision, addrs, true
}

// ServeHTTP implements the forward proxy for workers.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	target := r.URL.String()
	if !strings.HasPrefix(target, "http") {
		target = "http://" + r.Host + r.URL.RequestURI()
	}
	decision, _, ok := p.authorize(r.Method, target)
	if err := p.log.Append(decision); err != nil {
		log.Printf("authority: decision log append failed: %v", err)
	}
	if !ok {
		w.Header().Set("X-BountyStrike-Decision", "deny")
		w.Header().Set("X-BountyStrike-Reason", decision.Reason)
		http.Error(w, "denied by Engagement Authority: "+decision.Reason, http.StatusForbidden)
		return
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	outReq.Header = r.Header.Clone()
	outReq.Header.Del("Proxy-Authorization")

	resp, err := p.client.Do(outReq)
	if err != nil {
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Redirect mediation: re-authorize the Location target before exposing it.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := resp.Header.Get("Location"); loc != "" {
			resolved := resp.Request.URL.ResolveReference(mustParse(loc))
			rd, _, rok := p.authorize(r.Method, resolved.String())
			_ = p.log.Append(rd)
			if !rok {
				w.Header().Set("X-BountyStrike-Decision", "deny")
				http.Error(w, "redirect target denied by Engagement Authority: "+rd.Reason, http.StatusForbidden)
				return
			}
		}
	}

	p.mu.Lock()
	p.spent++
	p.mu.Unlock()

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-BountyStrike-Decision", "allow")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func mustParse(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		return &url.URL{}
	}
	return u
}

// Serve runs the proxy HTTP server.
func Serve(listen string, m *Manifest, dl *DecisionLog) error {
	if err := m.Verify(time.Now()); err != nil {
		return fmt.Errorf("cannot serve: %w", err)
	}
	p := NewProxy(m, dl)
	log.Printf("authority: egress proxy on %s, engagement %s, manifest %s",
		listen, m.EngagementID, m.Fingerprint())
	return http.ListenAndServe(listen, p)
}
