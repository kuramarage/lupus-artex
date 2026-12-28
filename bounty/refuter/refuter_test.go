// refuter_test.go
package refuter

import (
	"context"
	"testing"
)

func TestControlProbeKills(t *testing.T) {
	ev := Evidence{Class: "bug", Artifacted: true}
	r := New(ev, Budget{Requests: 5, Seconds: 10})
	r.Register("bug", NewRealControlProbe(ev))
	v, err := r.Run(context.Background(), Target{Class: "bug", Endpoint: "/x", Anchor: "a1"})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Killed {
		t.Error("expected kill")
	}
	if v.Reason != "target is a known artifact" {
		t.Errorf("got reason %q", v.Reason)
	}
	if v.ProbesRun != 1 {
		t.Errorf("expected 1 probe run, got %d", v.ProbesRun)
	}
}

func TestControlProbeSurvivesClean(t *testing.T) {
	ev := Evidence{Class: "bug", Artifacted: false}
	r := New(ev, Budget{Requests: 5, Seconds: 10})
	r.Register("bug", NewRealControlProbe(ev))
	v, err := r.Run(context.Background(), Target{Class: "bug", Endpoint: "/x", Anchor: "a1"})
	if err != nil {
		t.Fatal(err)
	}
	if v.Killed {
		t.Error("expected no kill for clean evidence")
	}
}

func TestScopeProbeKills(t *testing.T) {
	ev := Evidence{Class: "vuln", ScopeOK: false, ProofRung: 1}
	r := New(ev, Budget{Requests: 5, Seconds: 10})
	r.Register("vuln", NewRealScopeProbe(ev))
	v, err := r.Run(context.Background(), Target{Class: "vuln", Endpoint: "/y", Anchor: "b2"})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Killed {
		t.Error("expected kill")
	}
	if v.Reason != "receipt scope check failed" {
		t.Errorf("got reason %q", v.Reason)
	}
}

func TestStagingProbeKills(t *testing.T) {
	ev := Evidence{Class: "env", Env: "staging"}
	r := New(ev, Budget{Requests: 5, Seconds: 10})
	r.Register("env", NewRealStagingProbe(ev))
	v, err := r.Run(context.Background(), Target{Class: "env", Endpoint: "/z", Anchor: "c3"})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Killed {
		t.Error("expected kill")
	}
	if v.Reason != "environment is not production" {
		t.Errorf("got reason %q", v.Reason)
	}
}

func TestStagingProbeSurvivesProd(t *testing.T) {
	ev := Evidence{Class: "env", Env: "prod"}
	r := New(ev, Budget{Requests: 5, Seconds: 10})
	r.Register("env", NewRealStagingProbe(ev))
	v, err := r.Run(context.Background(), Target{Class: "env", Endpoint: "/z", Anchor: "c3"})
	if err != nil {
		t.Fatal(err)
	}
	if v.Killed {
		t.Error("expected no kill for prod env")
	}
}

func TestReproProbeKills(t *testing.T) {
	ev := Evidence{Class: "repro", Repros: 1}
	r := New(ev, Budget{Requests: 5, Seconds: 10})
	r.Register("repro", NewRealReproProbe(ev))
	v, err := r.Run(context.Background(), Target{Class: "repro", Endpoint: "/w", Anchor: "d4"})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Killed {
		t.Error("expected kill")
	}
	if v.Reason != "insufficient reproductions" {
		t.Errorf("got reason %q", v.Reason)
	}
}

func TestReproProbeSurvives(t *testing.T) {
	ev := Evidence{Class: "repro", Repros: 5}
	r := New(ev, Budget{Requests: 5, Seconds: 10})
	r.Register("repro", NewRealReproProbe(ev))
	v, err := r.Run(context.Background(), Target{Class: "repro", Endpoint: "/w", Anchor: "d4"})
	if err != nil {
		t.Fatal(err)
	}
	if v.Killed {
		t.Error("expected no kill for sufficient repros")
	}
}

func TestBudgetStopsProbes(t *testing.T) {
	ev := Evidence{Class: "multi", Artifacted: true, ScopeOK: false}
	r := New(ev, Budget{Requests: 1, Seconds: 10})
	// Register two probes; only first should run.
	r.Register("multi", NewRealControlProbe(ev))
	r.Register("multi", NewRealScopeProbe(ev))
	v, err := r.Run(context.Background(), Target{Class: "multi", Endpoint: "/m", Anchor: "e5"})
	if err != nil {
		t.Fatal(err)
	}
	// First probe (control) explains, so it should kill within budget of 1.
	if !v.Killed {
		t.Error("expected kill from first probe within budget")
	}
	if v.ProbesRun != 1 {
		t.Errorf("expected 1 probe run, got %d", v.ProbesRun)
	}
}

func TestBudgetExhaustedNoProbes(t *testing.T) {
	ev := Evidence{Class: "multi", Artifacted: true}
	r := New(ev, Budget{Requests: 0, Seconds: 10})
	r.Register("multi", NewRealControlProbe(ev))
	v, err := r.Run(context.Background(), Target{Class: "multi", Endpoint: "/m", Anchor: "e5"})
	if err != nil {
		t.Fatal(err)
	}
	if v.Killed {
		t.Error("expected no kill when budget is zero")
	}
	if v.Reason != "budget exhausted" {
		t.Errorf("got reason %q", v.Reason)
	}
}

func TestScoreMath(t *testing.T) {
	ev := Evidence{Class: "bug", Artifacted: true}
	r := New(ev, Budget{Requests: 10, Seconds: 10})
	r.Register("bug", NewRealControlProbe(ev))

	// Run 3 times: all kills.
	for i := 0; i < 3; i++ {
		_, _ = r.Run(context.Background(), Target{Class: "bug", Endpoint: "/x", Anchor: "a1"})
	}
	precision, killRate := r.Score()
	if precision != 1.0 {
		t.Errorf("expected precision 1.0, got %f", precision)
	}
	if killRate != 1.0 {
		t.Errorf("expected killRate 1.0, got %f", killRate)
	}

	// Now add a clean run.
	evClean := Evidence{Class: "bug", Artifacted: false}
	r2 := New(evClean, Budget{Requests: 10, Seconds: 10})
	r2.Register("bug", NewRealControlProbe(evClean))
	_, _ = r2.Run(context.Background(), Target{Class: "bug", Endpoint: "/x", Anchor: "a1"})
	precision2, killRate2 := r2.Score()
	if precision2 != 0.0 {
		t.Errorf("expected precision 0.0, got %f", precision2)
	}
	if killRate2 != 0.0 {
		t.Errorf("expected killRate 0.0, got %f", killRate2)
	}
}

func TestNoProbesRegistered(t *testing.T) {
	ev := Evidence{Class: "unknown"}
	r := New(ev, Budget{Requests: 5, Seconds: 10})
	v, err := r.Run(context.Background(), Target{Class: "unknown", Endpoint: "/q", Anchor: "f6"})
	if err != nil {
		t.Fatal(err)
	}
	if v.Killed {
		t.Error("expected no kill")
	}
	if v.Reason != "no probes registered" {
		t.Errorf("got reason %q", v.Reason)
	}
}

func TestMultipleProbesFirstExplains(t *testing.T) {
	ev := Evidence{Class: "combo", Artifacted: true, ScopeOK: false}
	r := New(ev, Budget{Requests: 5, Seconds: 10})
	// Register scope first (would kill), then control (would kill).
	// Scope is first, so it should kill.
	r.Register("combo", NewRealScopeProbe(ev))
	r.Register("combo", NewRealControlProbe(ev))
	v, err := r.Run(context.Background(), Target{Class: "combo", Endpoint: "/c", Anchor: "g7"})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Killed {
		t.Error("expected kill")
	}
	if v.ProbesRun != 1 {
		t.Errorf("expected 1 probe run, got %d", v.ProbesRun)
	}
}
