package claims

import (
	"testing"
	"time"
)

func provenFinding(now time.Time) Finding {
	mk := func(k Kind, stmt string) Claim {
		c := NewClaim(k, "node-1", stmt, Structural, 0.95, now)
		c.Prove("evidence-"+stmt, now)
		c.SurviveRefutation("refuter-"+stmt, now)
		return c
	}
	return Finding{ID: "f1", Title: "x", Claims: []Claim{
		mk(Scope, "host in program scope"),
		mk(Env, "production environment"),
		mk(Mechanism, "mechanism holds"),
		mk(Impact, "data read demonstrated"),
	}}
}

func TestGatePassesProvenFinding(t *testing.T) {
	now := time.Now()
	ok, reasons := provenFinding(now).Gate(now, 0.5)
	if !ok {
		t.Fatalf("expected pass, got %v", reasons)
	}
}

func TestGateBlocksUnrefuted(t *testing.T) {
	now := time.Now()
	f := provenFinding(now)
	f.Claims[2].RefuterVerdict = ""
	ok, reasons := f.Gate(now, 0.5)
	if ok || len(reasons) == 0 {
		t.Fatal("expected block for unrefuted mechanism claim")
	}
}

func TestGateBlocksRefutedAndMissing(t *testing.T) {
	now := time.Now()
	f := provenFinding(now)
	f.Claims[0].Refute("out of scope")
	f.Claims = f.Claims[:3] // drop impact
	ok, reasons := f.Gate(now, 0.5)
	if ok || len(reasons) < 2 {
		t.Fatalf("expected at least 2 reasons, got %v", reasons)
	}
}

func TestDecayKillsStaleTransient(t *testing.T) {
	now := time.Now()
	c := NewClaim(Mechanism, "node-9", "cache artifact", Transient, 0.9, now.Add(-48*time.Hour))
	c.Prove("ev", now.Add(-48*time.Hour))
	if s := c.EffectiveScore(now); s > 0.1 {
		t.Fatalf("expected decayed score, got %.3f", s)
	}
}

func TestDedupCollapsesRootCause(t *testing.T) {
	now := time.Now()
	a := NewClaim(Mechanism, "node-1", "same root", Structural, 0.9, now)
	b := NewClaim(Mechanism, "node-1", "same root", Structural, 0.8, now)
	if a.ID != b.ID {
		t.Fatal("same anchor+statement must share claim ID")
	}
	if got := Dedup([]Claim{a, b}); len(got) != 1 {
		t.Fatalf("expected 1 claim, got %d", len(got))
	}
}
