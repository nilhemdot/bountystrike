package graph

import (
	"path/filepath"
	"testing"
)

func openTemp(t *testing.T) *Graph {
	t.Helper()
	g, err := Open(filepath.Join(t.TempDir(), "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestHappyPathLifecycle(t *testing.T) {
	g := openTemp(t)
	id := "f-1"
	steps := []struct {
		actor string
		to    State
	}{
		{"planner", StateHypothesized},
		{"human", StateTestAuthorized},
		{"experiment-builder", StateExperimentExecuted},
		{"experiment-builder", StateCandidateProduced},
		{"validator", StateIndependentReplay},
		{"validator", StateControlsPassed},
		{"validator", StateImpactBounded},
	}
	for _, s := range steps {
		if err := g.Transition(s.actor, id, s.to, ""); err != nil {
			t.Fatalf("%s -> %s failed: %v", s.actor, s.to, err)
		}
	}
	// evidence required before EvidenceComplete
	if err := g.Transition("evidence-curator", id, StateEvidenceComplete, ""); err == nil {
		t.Fatal("EvidenceComplete allowed with no evidence bound")
	}
	if err := g.BindEvidence("evidence-curator", id, "sha256:abc"); err != nil {
		t.Fatal(err)
	}
	if err := g.Transition("evidence-curator", id, StateEvidenceComplete, ""); err != nil {
		t.Fatal(err)
	}
	if err := g.Transition("human", id, StateHumanAdjudicated, "confirmed"); err != nil {
		t.Fatal(err)
	}
	if err := g.Transition("human", id, StateReportReady, ""); err != nil {
		t.Fatal(err)
	}
	if got := g.State(id); got != StateReportReady {
		t.Fatalf("final state %s", got)
	}
}

func TestGeneratorCannotSelfValidate(t *testing.T) {
	g := openTemp(t)
	id := "f-2"
	_ = g.Transition("planner", id, StateHypothesized, "")
	_ = g.Transition("human", id, StateTestAuthorized, "")
	_ = g.Transition("experiment-builder", id, StateExperimentExecuted, "")
	_ = g.Transition("experiment-builder", id, StateCandidateProduced, "")
	// the proposing worker tries to validate its own finding — must fail
	if err := g.Transition("experiment-builder", id, StateIndependentReplay, ""); err == nil {
		t.Fatal("generator was allowed to drive validation")
	}
}

func TestHumanApprovalMandatory(t *testing.T) {
	g := openTemp(t)
	id := "f-3"
	for _, tr := range [][2]string{
		{"planner", string(StateHypothesized)},
		{"human", string(StateTestAuthorized)},
		{"experiment-builder", string(StateExperimentExecuted)},
		{"experiment-builder", string(StateCandidateProduced)},
		{"validator", string(StateIndependentReplay)},
		{"validator", string(StateControlsPassed)},
		{"validator", string(StateImpactBounded)},
	} {
		if err := g.Transition(tr[0], id, State(tr[1]), ""); err != nil {
			t.Fatal(err)
		}
	}
	_ = g.BindEvidence("evidence-curator", id, "sha256:def")
	_ = g.Transition("evidence-curator", id, StateEvidenceComplete, "")
	// a non-human actor tries to adjudicate — must fail
	if err := g.Transition("reporter", id, StateHumanAdjudicated, ""); err == nil {
		t.Fatal("non-human adjudication allowed")
	}
}

func TestSkipTransitionsRejected(t *testing.T) {
	g := openTemp(t)
	if err := g.Transition("planner", "f-4", StateReportReady, ""); err == nil {
		t.Fatal("Observed -> ReportReady must be impossible")
	}
}

func TestEventReplayAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "events.jsonl")
	g1, _ := Open(p)
	_ = g1.UpsertNode("recon", Node{ID: "asset-1", Kind: NodeAsset, Data: map[string]any{"host": "app.example.com"}})
	_ = g1.Transition("planner", "f-5", StateHypothesized, "")

	g2, _ := Open(p) // reopen: state must survive via event replay
	if g2.State("f-5") != StateHypothesized {
		t.Fatal("state lost across reopen")
	}
	if len(g2.Events()) != 2 {
		t.Fatalf("expected 2 events, got %d", len(g2.Events()))
	}
}
