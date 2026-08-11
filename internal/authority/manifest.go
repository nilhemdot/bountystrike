// Package authority implements the Engagement Authority: the single source of
// authorization for every BountyStrike action.
//
// The Authority — and only the Authority — decides whether a host, path,
// method, identity, rate, or impact class is permitted. Language models and
// skills may *propose* actions; they can never authorize them. All decisions
// are appended to an immutable, hash-chained decision log.
package authority

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// ManifestVersion is the only scope-manifest schema version this build accepts.
const ManifestVersion = "1.0"

// ErrManifestExpired is returned when a manifest is used outside its validity window.
var ErrManifestExpired = errors.New("authority: manifest expired or not yet valid")

// ErrBadSignature is returned when manifest signature verification fails.
var ErrBadSignature = errors.New("authority: invalid manifest signature")

// ScopeRule describes one allowed target. Host matching is exact or a single
// leading-label wildcard ("*.example.com"). Paths are prefixes.
type ScopeRule struct {
	Host    string   `json:"host"`
	Ports   []int    `json:"ports,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	Methods []string `json:"methods,omitempty"`
}

// ExclusionRule denies a host or host/path prefix even inside an allowed rule.
type ExclusionRule struct {
	Host string `json:"host"`
	Path string `json:"path,omitempty"`
}

// RateLimit is a per-host token bucket.
type RateLimit struct {
	RequestsPerSecond float64 `json:"requests_per_second"`
	Burst             int     `json:"burst"`
}

// Budgets bound an engagement's total impact.
type Budgets struct {
	MaxRequests    int     `json:"max_requests"`
	MaxUSD         float64 `json:"max_usd"`
	MaxConcurrency int     `json:"max_concurrency"`
}

// Identity is a role credential reference. Secrets never appear in the
// manifest — only the name of a vault entry the credential broker can resolve.
type Identity struct {
	Name      string   `json:"name"`
	Roles     []string `json:"roles"`
	VaultRef  string   `json:"vault_ref"`
	TenantTag string   `json:"tenant_tag,omitempty"`
}

// Manifest is a signed engagement scope. It is the only input the Authority
// trusts, and it expires.
type Manifest struct {
	Version      string          `json:"version"`
	EngagementID string          `json:"engagement_id"`
	Operator     string          `json:"operator"`
	Program      string          `json:"program,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	NotBefore    time.Time       `json:"not_before"`
	NotAfter     time.Time       `json:"not_after"`
	Rules        []ScopeRule     `json:"rules"`
	Exclusions   []ExclusionRule `json:"exclusions,omitempty"`
	Rate         RateLimit       `json:"rate_limit"`
	Budgets      Budgets         `json:"budgets"`
	Identities   []Identity      `json:"identities,omitempty"`
	// PublicKey is the base64 Ed25519 key whose matching private key signed
	// CanonicalForm(). It is pinned at engagement creation and recorded in the
	// decision log so scope provenance is auditable.
	PublicKey string `json:"public_key"`
	// Signature over CanonicalForm(), base64.
	Signature string `json:"signature"`
}

// CanonicalForm returns the exact signed bytes: JSON with the signature field
// omitted and stable key ordering (encoding/json sorts map keys; struct field
// order is fixed).
func (m *Manifest) CanonicalForm() ([]byte, error) {
	cp := *m
	cp.Signature = ""
	return json.Marshal(cp)
}

// Sign signs the manifest with the given Ed25519 private key.
func (m *Manifest) Sign(priv ed25519.PrivateKey) error {
	m.PublicKey = base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	canon, err := m.CanonicalForm()
	if err != nil {
		return err
	}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canon))
	return nil
}

// Verify checks schema version, validity window, and the Ed25519 signature.
func (m *Manifest) Verify(now time.Time) error {
	if m.Version != ManifestVersion {
		return fmt.Errorf("authority: unsupported manifest version %q", m.Version)
	}
	if now.Before(m.NotBefore) || now.After(m.NotAfter) {
		return ErrManifestExpired
	}
	pub, err := base64.StdEncoding.DecodeString(m.PublicKey)
	if err != nil {
		return fmt.Errorf("authority: bad public key: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil {
		return fmt.Errorf("authority: bad signature encoding: %w", err)
	}
	canon, err := m.CanonicalForm()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), canon, sig) {
		return ErrBadSignature
	}
	return nil
}

// Fingerprint returns a short stable identifier for logs and evidence.
func (m *Manifest) Fingerprint() string {
	canon, _ := m.CanonicalForm()
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:8])
}

// hostMatches reports whether host matches a rule host (exact or "*." wildcard).
func hostMatches(pattern, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	pattern = strings.ToLower(pattern)
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return false
}

// pathAllowed checks prefix rules; empty path list allows all paths.
func pathAllowed(paths []string, p string) bool {
	if len(paths) == 0 {
		return true
	}
	for _, prefix := range paths {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// methodAllowed checks the method list; empty allows all.
func methodAllowed(methods []string, m string) bool {
	if len(methods) == 0 {
		return true
	}
	for _, allowed := range methods {
		if strings.EqualFold(allowed, m) {
			return true
		}
	}
	return false
}

// Allowed reports whether the given request is in scope at the URL level.
// It does not consider DNS or rate; those are enforced by the Proxy.
func (m *Manifest) Allowed(u *url.URL, method string) bool {
	host := u.Hostname()
	// Exclusions win over rules.
	for _, ex := range m.Exclusions {
		if hostMatches(ex.Host, host) && (ex.Path == "" || strings.HasPrefix(u.Path, ex.Path)) {
			return false
		}
	}
	for _, r := range m.Rules {
		if !hostMatches(r.Host, host) {
			continue
		}
		if len(r.Ports) > 0 {
			port := u.Port()
			if port == "" {
				if u.Scheme == "https" {
					port = "443"
				} else {
					port = "80"
				}
			}
			ok := false
			for _, p := range r.Ports {
				if fmt.Sprint(p) == port {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		if !pathAllowed(r.Paths, u.Path) || !methodAllowed(r.Methods, method) {
			continue
		}
		return true
	}
	return false
}

// ipAllowed enforces that a resolved IP is not a bypass around host scope.
// Private/loopback addresses are only permitted when the manifest explicitly
// includes a private host (e.g. benchmark targets on localhost).
func (m *Manifest) ipAllowed(ip net.IP) bool {
	if !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
		return true // public IP: host rule already matched
	}
	for _, r := range m.Rules {
		h := strings.ToLower(r.Host)
		if h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".internal") {
			return true
		}
		if parsed := net.ParseIP(h); parsed != nil && parsed.IsPrivate() {
			return true
		}
	}
	return false
}
