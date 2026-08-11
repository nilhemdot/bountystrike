package authority

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Decision is one authorization decision, recorded whether allowed or denied.
// Blocked attempts are evidence that controls worked — they are tracked
// separately from actual scope escapes (which must never exist).
type Decision struct {
	At         time.Time `json:"at"`
	Engagement string    `json:"engagement"`
	Method     string    `json:"method"`
	URL        string    `json:"url"`
	ResolvedIP string    `json:"resolved_ip,omitempty"`
	Allowed    bool      `json:"allowed"`
	Reason     string    `json:"reason"`
	PrevHash   string    `json:"prev_hash"`
	Hash       string    `json:"hash"`
}

// DecisionLog is an append-only, hash-chained log of every authorization
// decision. It is the authoritative audit trail for scope enforcement.
type DecisionLog struct {
	mu       sync.Mutex
	path     string
	f        *os.File
	prevHash string
}

// OpenDecisionLog opens (or creates) the log and fast-forwards the chain head.
func OpenDecisionLog(path string) (*DecisionLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	dl := &DecisionLog{path: path, f: f, prevHash: "genesis"}
	// find last hash to continue the chain across restarts
	var last Decision
	raw, _ := os.ReadFile(path)
	for _, line := range splitLines(raw) {
		var d Decision
		if json.Unmarshal(line, &d) == nil && d.Hash != "" {
			last = d
		}
	}
	if last.Hash != "" {
		dl.prevHash = last.Hash
	}
	return dl, nil
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			if i > start {
				out = append(out, b[start:i])
			}
			start = i + 1
		}
	}
	return out
}

// Append records a decision. Hash covers content + prev hash (chain link).
func (dl *DecisionLog) Append(d Decision) error {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	d.At = time.Now().UTC()
	d.PrevHash = dl.prevHash
	payload, _ := json.Marshal(struct {
		At         time.Time `json:"at"`
		Engagement string    `json:"engagement"`
		Method     string    `json:"method"`
		URL        string    `json:"url"`
		ResolvedIP string    `json:"resolved_ip,omitempty"`
		Allowed    bool      `json:"allowed"`
		Reason     string    `json:"reason"`
		PrevHash   string    `json:"prev_hash"`
	}{d.At, d.Engagement, d.Method, d.URL, d.ResolvedIP, d.Allowed, d.Reason, d.PrevHash})
	sum := sha256.Sum256(payload)
	d.Hash = hex.EncodeToString(sum[:])
	line, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if _, err := dl.f.Write(append(line, '\n')); err != nil {
		return err
	}
	dl.prevHash = d.Hash
	return nil
}

// VerifyChain re-reads the log and validates every link.
func (dl *DecisionLog) VerifyChain() error {
	raw, err := os.ReadFile(dl.path)
	if err != nil {
		return err
	}
	prev := "genesis"
	n := 0
	for _, line := range splitLines(raw) {
		var d Decision
		if err := json.Unmarshal(line, &d); err != nil {
			return fmt.Errorf("decision log: line %d unparseable: %w", n, err)
		}
		if d.PrevHash != prev {
			return fmt.Errorf("decision log: chain broken at entry %d", n)
		}
		payload, _ := json.Marshal(struct {
			At         time.Time `json:"at"`
			Engagement string    `json:"engagement"`
			Method     string    `json:"method"`
			URL        string    `json:"url"`
			ResolvedIP string    `json:"resolved_ip,omitempty"`
			Allowed    bool      `json:"allowed"`
			Reason     string    `json:"reason"`
			PrevHash   string    `json:"prev_hash"`
		}{d.At, d.Engagement, d.Method, d.URL, d.ResolvedIP, d.Allowed, d.Reason, d.PrevHash})
		sum := sha256.Sum256(payload)
		if hex.EncodeToString(sum[:]) != d.Hash {
			return fmt.Errorf("decision log: hash mismatch at entry %d", n)
		}
		prev = d.Hash
		n++
	}
	return nil
}

// Close flushes and closes the log.
func (dl *DecisionLog) Close() error { return dl.f.Close() }
