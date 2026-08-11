// Package graph implements BountyStrike's durable, typed state machine.
//
// The attack graph is the single source of truth: assets, endpoints,
// identities, sessions, hypotheses, tests, findings, controls, and evidence
// are typed nodes; every mutation is an event in an append-only log. Agents
// never own state — they receive bounded tasks and emit typed events.
package graph

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// State is the finding lifecycle. Transitions are guarded: a finding cannot
// become Validated without an independent replay, and cannot become
// ReportReady without human adjudication. These guards are code, not policy.
type State string

const (
	StateObserved          State = "Observed"
	StateHypothesized      State = "Hypothesized"
	StateTestAuthorized    State = "TestAuthorized"
	StateExperimentExecuted State = "ExperimentExecuted"
	StateCandidateProduced State = "CandidateProduced"
	StateIndependentReplay State = "IndependentReplay"
	StateControlsPassed    State = "ControlsPassed"
	StateImpactBounded     State = "ImpactBounded"
	StateEvidenceComplete  State = "EvidenceComplete"
	StateHumanAdjudicated  State = "HumanAdjudicated"
	StateReportReady       State = "ReportReady"
	// Terminal non-success states.
	StateRejected       State = "Rejected"
	StateUnreproducible State = "Unreproducible"
	StateFlaky          State = "Flaky"
)

// EventType classifies graph mutations.
type EventType string

const (
	EventNodeUpserted  EventType = "node_upserted"
	EventEdgeAdded     EventType = "edge_added"
	EventTransition    EventType = "transition"
	EventEvidenceBound EventType = "evidence_bound"
	EventApproval      EventType = "approval"
)

// NodeKind enumerates typed graph nodes.
type NodeKind string

const (
	NodeAsset      NodeKind = "asset"
	NodeEndpoint   NodeKind = "endpoint"
	NodeIdentity   NodeKind = "identity"
	NodeSession    NodeKind = "session"
	NodeHypothesis NodeKind = "hypothesis"
	NodeTest       NodeKind = "test"
	NodeFinding    NodeKind = "finding"
	NodeControl    NodeKind = "control"
	NodeEvidence   NodeKind = "evidence"
)

// Node is a typed vertex. Data holds kind-specific fields.
type Node struct {
	ID        string         `json:"id"`
	Kind      NodeKind       `json:"kind"`
	Labels    []string       `json:"labels,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

// Edge is a typed, directed relationship (e.g. finding --proven_by--> evidence).
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
}

// Event is one append-only mutation.
type Event struct {
	Seq        int64           `json:"seq"`
	At         time.Time       `json:"at"`
	Type       EventType       `json:"type"`
	Node       *Node           `json:"node,omitempty"`
	Edge       *Edge           `json:"edge,omitempty"`
	FindingID  string          `json:"finding_id,omitempty"`
	From       State           `json:"from_state,omitempty"`
	To         State           `json:"to_state,omitempty"`
	Actor      string          `json:"actor"`
	EvidenceID string          `json:"evidence_id,omitempty"`
	Note       string          `json:"note,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
}

// ErrIllegalTransition is returned when a guard rejects a state change.
var ErrIllegalTransition = errors.New("graph: illegal state transition")

// transitions defines the allowed edges of the finding state machine.
var transitions = map[State][]State{
	StateObserved:           {StateHypothesized, StateRejected},
	StateHypothesized:       {StateTestAuthorized, StateRejected},
	StateTestAuthorized:     {StateExperimentExecuted, StateRejected},
	StateExperimentExecuted: {StateCandidateProduced, StateUnreproducible},
	StateCandidateProduced:  {StateIndependentReplay},
	StateIndependentReplay:  {StateControlsPassed, StateUnreproducible, StateFlaky},
	StateControlsPassed:     {StateImpactBounded},
	StateImpactBounded:      {StateEvidenceComplete},
	StateEvidenceComplete:   {StateHumanAdjudicated},
	StateHumanAdjudicated:   {StateReportReady},
	StateFlaky:              {StateIndependentReplay, StateRejected},
	StateUnreproducible:     {StateHypothesized, StateRejected},
}

// requiredActor maps transitions that only specific actors may perform.
// The validator plane — never the hypothesis generator — drives replay
// transitions; only a human may adjudicate.
var requiredActor = map[[2]State]string{
	{StateCandidateProduced, StateIndependentReplay}: "validator",
	{StateIndependentReplay, StateControlsPassed}:    "validator",
	{StateIndependentReplay, StateUnreproducible}:    "validator",
	{StateIndependentReplay, StateFlaky}:             "validator",
	{StateEvidenceComplete, StateHumanAdjudicated}:   "human",
	{StateHumanAdjudicated, StateReportReady}:        "human",
}

// Graph is the event-sourced attack graph.
type Graph struct {
	mu       sync.RWMutex
	nodes    map[string]*Node
	edges    []Edge
	states   map[string]State // finding ID -> current state
	evidence map[string][]string
	events   []Event
	path     string
}

// Open loads (or creates) the event log at path and replays it.
func Open(path string) (*Graph, error) {
	g := &Graph{
		nodes:    map[string]*Node{},
		states:   map[string]State{},
		evidence: map[string][]string{},
		path:     path,
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		for _, line := range splitJSONLines(raw) {
			var e Event
			if json.Unmarshal(line, &e) == nil {
				g.apply(e)
			}
		}
	}
	return g, nil
}

func splitJSONLines(b []byte) [][]byte {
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

func (g *Graph) apply(e Event) {
	switch e.Type {
	case EventNodeUpserted:
		if e.Node != nil {
			g.nodes[e.Node.ID] = e.Node
		}
	case EventEdgeAdded:
		if e.Edge != nil {
			g.edges = append(g.edges, *e.Edge)
		}
	case EventTransition:
		g.states[e.FindingID] = e.To
	case EventEvidenceBound:
		g.evidence[e.FindingID] = append(g.evidence[e.FindingID], e.EvidenceID)
	}
	e.Seq = int64(len(g.events) + 1)
	g.events = append(g.events, e)
}

func (g *Graph) persist(e Event) error {
	f, err := os.OpenFile(g.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// UpsertNode adds or replaces a node.
func (g *Graph) UpsertNode(actor string, n Node) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	n.CreatedAt = time.Now().UTC()
	e := Event{At: n.CreatedAt, Type: EventNodeUpserted, Node: &n, Actor: actor}
	g.apply(e)
	return g.persist(e)
}

// AddEdge links two nodes.
func (g *Graph) AddEdge(actor string, e Edge) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	ev := Event{At: time.Now().UTC(), Type: EventEdgeAdded, Edge: &e, Actor: actor}
	g.apply(ev)
	return g.persist(ev)
}

// Transition moves a finding through the state machine, enforcing guards.
func (g *Graph) Transition(actor, findingID string, to State, note string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	from := g.states[findingID]
	if from == "" {
		from = StateObserved
	}
	allowed := false
	for _, next := range transitions[from] {
		if next == to {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, from, to)
	}
	if req, ok := requiredActor[[2]State{from, to}]; ok && actor != req {
		return fmt.Errorf("%w: %s -> %s requires actor %q, got %q", ErrIllegalTransition, from, to, req, actor)
	}
	// Evidence guard: no finding reaches EvidenceComplete with zero artifacts.
	if to == StateEvidenceComplete && len(g.evidence[findingID]) == 0 {
		return fmt.Errorf("%w: evidence required before EvidenceComplete", ErrIllegalTransition)
	}
	e := Event{At: time.Now().UTC(), Type: EventTransition, FindingID: findingID, From: from, To: to, Actor: actor, Note: note}
	g.apply(e)
	return g.persist(e)
}

// BindEvidence attaches an evidence artifact ID to a finding.
func (g *Graph) BindEvidence(actor, findingID, evidenceID string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := Event{At: time.Now().UTC(), Type: EventEvidenceBound, FindingID: findingID, EvidenceID: evidenceID, Actor: actor}
	g.apply(e)
	return g.persist(e)
}

// State returns a finding's current state.
func (g *Graph) State(findingID string) State {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.states[findingID]
}

// Events returns the full event history (for replay and audit).
func (g *Graph) Events() []Event {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Event, len(g.events))
	copy(out, g.events)
	return out
}
