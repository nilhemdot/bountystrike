package authority

import (
	"crypto/ed25519"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testManifest(t *testing.T) (*Manifest, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	m := &Manifest{
		Version:      ManifestVersion,
		EngagementID: "eng-test",
		Operator:     "tester@example.com",
		CreatedAt:    time.Now(),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		Rules: []ScopeRule{
			{Host: "*.example.com", Ports: []int{443}, Methods: []string{"GET", "POST"}},
			{Host: "localhost", Ports: []int{8080}},
		},
		Exclusions: []ExclusionRule{{Host: "admin.example.com"}},
		Rate:       RateLimit{RequestsPerSecond: 5, Burst: 10},
		Budgets:    Budgets{MaxRequests: 1000, MaxUSD: 5, MaxConcurrency: 4},
	}
	if err := m.Sign(priv); err != nil {
		t.Fatal(err)
	}
	return m, priv
}

func TestManifestSignVerify(t *testing.T) {
	m, _ := testManifest(t)
	if err := m.Verify(time.Now()); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
}

func TestManifestTamperRejected(t *testing.T) {
	m, _ := testManifest(t)
	m.Rules = append(m.Rules, ScopeRule{Host: "evil.com"})
	if err := m.Verify(time.Now()); err == nil {
		t.Fatal("tampered manifest verified")
	}
}

func TestManifestExpiry(t *testing.T) {
	m, _ := testManifest(t)
	if err := m.Verify(time.Now().Add(2 * time.Hour)); err == nil {
		t.Fatal("expired manifest verified")
	}
}

func TestAllowed(t *testing.T) {
	m, _ := testManifest(t)
	cases := []struct {
		url    string
		method string
		want   bool
	}{
		{"https://app.example.com/login", "GET", true},
		{"https://deep.sub.example.com/x", "POST", true},
		{"https://app.example.com/login", "DELETE", false}, // method not allowed
		{"http://app.example.com/login", "GET", false},     // port 80 not allowed for this host
		{"https://admin.example.com/", "GET", false},       // excluded
		{"https://other.org/", "GET", false},               // out of scope
		{"http://localhost:8080/search", "GET", true},
		{"http://localhost:9090/", "GET", false}, // wrong port
	}
	for _, c := range cases {
		u, _ := url.Parse(c.url)
		if got := m.Allowed(u, c.method); got != c.want {
			t.Errorf("Allowed(%s, %s) = %v, want %v", c.url, c.method, got, c.want)
		}
	}
}

func TestPrivateIPRequiresExplicitRule(t *testing.T) {
	m, _ := testManifest(t)
	if !m.ipAllowed([]byte{127, 0, 0, 1}) {
		t.Error("localhost should be allowed: manifest includes localhost rule")
	}
	if m.ipAllowed([]byte{10, 0, 0, 7}) {
		t.Error("10.0.0.7 must be denied: no private-host rule covers it")
	}
	if !m.ipAllowed([]byte{93, 184, 216, 34}) {
		t.Error("public IP should be allowed after host match")
	}
}

func TestDecisionLogHashChain(t *testing.T) {
	dir := t.TempDir()
	dl, err := OpenDecisionLog(filepath.Join(dir, "decisions.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := dl.Append(Decision{Allowed: i%2 == 0, Reason: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := dl.VerifyChain(); err != nil {
		t.Fatalf("chain broken: %v", err)
	}
	// corrupt the file
	f, _ := os.OpenFile(dl.path, os.O_WRONLY, 0)
	f.WriteAt([]byte("X"), 40)
	f.Close()
	if err := dl.VerifyChain(); err == nil {
		t.Fatal("corrupted chain verified")
	}
}

func TestManifestJSONRoundTrip(t *testing.T) {
	m, _ := testManifest(t)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var back Manifest
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Verify(time.Now()); err != nil {
		t.Fatalf("round-tripped manifest rejected: %v", err)
	}
	if m.Fingerprint() != back.Fingerprint() {
		t.Error("fingerprint changed across round trip")
	}
}
