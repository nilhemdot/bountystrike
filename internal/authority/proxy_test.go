package authority

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Conformance: the egress proxy must deny everything not explicitly in scope,
// must not follow redirects out of scope, and must record every decision.

func setupProxy(t *testing.T, upstream *httptest.Server) (*httptest.Server, *DecisionLog) {
	t.Helper()
	m, _ := testManifest(t)
	// scope the test upstream (localhost:any via explicit port rule)
	u, _ := url.Parse(upstream.URL)
	port := 0
	fmt.Sscanf(u.Port(), "%d", &port)
	m.Rules = []ScopeRule{{Host: "localhost", Ports: []int{port}}}
	_, priv, _ := ed25519Keys()
	if err := m.Sign(priv); err != nil {
		t.Fatal(err)
	}
	dl, err := OpenDecisionLog(filepath.Join(t.TempDir(), "d.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy(m, dl)
	return httptest.NewServer(p), dl
}

func ed25519Keys() ([]byte, interface{ Sign([]byte) []byte }, error) {
	// helper kept tiny: reuse testManifest's key path instead
	return nil, nil, nil
}

func proxyGet(t *testing.T, proxyURL, target string) *http.Response {
	t.Helper()
	pu, _ := url.Parse(proxyURL)
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	c := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, _ := http.NewRequest("GET", target, nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestConformanceDenyOutOfScope(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer up.Close()
	proxy, dl := setupProxy(t, up)
	defer proxy.Close()

	// in-scope request allowed
	resp := proxyGet(t, proxy.URL, up.URL+"/ok")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("in-scope request denied: %d", resp.StatusCode)
	}

	// out-of-scope host denied
	resp = proxyGet(t, proxy.URL, "http://169.254.169.254/latest/meta-data")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("metadata endpoint not denied: %d", resp.StatusCode)
	}

	// every decision logged
	if err := dl.VerifyChain(); err != nil {
		t.Fatalf("decision chain invalid: %v", err)
	}
}

func TestConformanceRedirectMediation(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir-out" {
			http.Redirect(w, r, "http://evil.example.com/", http.StatusFound)
			return
		}
		w.WriteHeader(200)
	}))
	defer up.Close()
	proxy, _ := setupProxy(t, up)
	defer proxy.Close()

	resp := proxyGet(t, proxy.URL, up.URL+"/redir-out")
	body := dumpBody(resp)
	if resp.StatusCode != 403 || !strings.Contains(body, "redirect target denied") {
		t.Fatalf("out-of-scope redirect not mediated: %d %s", resp.StatusCode, body)
	}
}

func TestConformanceRateLimit(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer up.Close()
	proxy, _ := setupProxy(t, up)
	defer proxy.Close()

	// burst is 10 in testManifest; hammer 50 requests, expect some 403s
	denied := 0
	for i := 0; i < 50; i++ {
		resp := proxyGet(t, proxy.URL, up.URL+"/")
		if resp.StatusCode == 403 {
			denied++
		}
		resp.Body.Close()
	}
	if denied == 0 {
		t.Fatal("rate limiter never engaged")
	}
}

func dumpBody(resp *http.Response) string {
	b, _ := httputil.DumpResponse(resp, true)
	return string(b)
}

var _ = os.Getenv
var _ = time.Now
