package calibration

import (
	"math"
	"testing"
)

func assertClose(t *testing.T, got, want, eps float64, msg string) {
	t.Helper()
	if math.Abs(got-want) > eps {
		t.Fatalf("%s: got %v want %v", msg, got, want)
	}
}

func TestScoreCaps(t *testing.T) {
	base := Vector{Impact: 1, Exploitability: 1, ScopeConfidence: 1, EnvConfidence: 1, RefuterSurvived: true, Reproductions: 2}

	if got := Score(base); got != 1 {
		t.Fatalf("no caps: want 1 got %v", got)
	}

	v := base
	v.RefuterSurvived = false
	if got := Score(v); got != 0.49 {
		t.Fatalf("unrefuted: want 0.49 got %v", got)
	}

	v = base
	v.Reproductions = 1
	if got := Score(v); got != 0.39 {
		t.Fatalf("repro<2: want 0.39 got %v", got)
	}

	v = base
	v.ScopeConfidence = 0.5
	if got := Score(v); got != 0.29 {
		t.Fatalf("low scope conf: want 0.29 got %v", got)
	}

	v = base
	v.RefuterSurvived = false
	v.Reproductions = 1
	v.ScopeConfidence = 0.5
	if got := Score(v); got != 0.29 {
		t.Fatalf("combined caps: want 0.29 (tightest) got %v", got)
	}

	v = base
	v.Impact = 0.5
	v.Exploitability = 0.5
	if got := Score(v); got != 0.25 {
		t.Fatalf("raw multiply: want 0.25 got %v", got)
	}
}

func TestBand(t *testing.T) {
	cases := []struct {
		score float64
		want  string
	}{
		{0.95, "critical"},
		{0.9, "critical"},
		{0.8, "high"},
		{0.75, "high"},
		{0.6, "medium"},
		{0.5, "medium"},
		{0.4, "low"},
		{0.25, "low"},
		{0.24, "info"},
		{0, "info"},
	}
	for _, c := range cases {
		if got := Band(c.score); got != c.want {
			t.Fatalf("Band(%v)=%q want %q", c.score, got, c.want)
		}
	}
}

func TestBrierPerfectAndWorst(t *testing.T) {
	perfect := NewTracker()
	perfect.Record("c", 1, true)
	perfect.Record("c", 0, false)
	assertClose(t, perfect.Brier("c"), 0, 1e-12, "brier perfect")

	worst := NewTracker()
	worst.Record("c", 0, true)
	worst.Record("c", 1, false)
	assertClose(t, worst.Brier("c"), 1, 1e-12, "brier worst")
}

func TestCalibrationErrorBuckets(t *testing.T) {
	tr := NewTracker()
	tr.Record("c", 0.1, false)
	tr.Record("c", 0.1, false)
	tr.Record("c", 0.9, true)
	tr.Record("c", 0.9, true)

	out := tr.CalibrationError("c")
	assertClose(t, out[0], 0.1, 1e-9, "bucket0")
	assertClose(t, out[4], 0.1, 1e-9, "bucket4")
	if out[1] != 0 || out[2] != 0 || out[3] != 0 {
		t.Fatalf("empty buckets want 0 got %v", out)
	}
}

func TestTopRejectionsOrder(t *testing.T) {
	m := NewCaseMemory()
	m.RecordCase("x", "auth-bypass", false)
	m.RecordCase("x", "auth-bypass", false)
	m.RecordCase("x", "auth-bypass", false)
	m.RecordCase("x", "info-leak", false)
	m.RecordCase("x", "info-leak", false)
	m.RecordCase("x", "crash", false)
	m.RecordCase("x", "accepted-tag", true)

	top := m.TopRejections("x", 2)
	if len(top) != 2 {
		t.Fatalf("want 2 got %d", len(top))
	}
	if top[0].Tag != "auth-bypass" || top[0].Count != 3 {
		t.Fatalf("top[0] = %+v", top[0])
	}
	if top[1].Tag != "info-leak" || top[1].Count != 2 {
		t.Fatalf("top[1] = %+v", top[1])
	}

	all := m.TopRejections("x", 10)
	if len(all) != 3 {
		t.Fatalf("want 3 distinct rejection tags got %d", len(all))
	}
	if all[2].Tag != "crash" || all[2].Count != 1 {
		t.Fatalf("all[2] = %+v", all[2])
	}

	m2 := NewCaseMemory()
	m2.RecordCase("y", "b", false)
	m2.RecordCase("y", "a", false)
	top2 := m2.TopRejections("y", 2)
	if top2[0].Tag != "a" || top2[1].Tag != "b" {
		t.Fatalf("tie order = %+v", top2)
	}
}

func TestRejectionRate(t *testing.T) {
	m := NewCaseMemory()
	m.RecordCase("c", "t", false)
	m.RecordCase("c", "t", false)
	m.RecordCase("c", "t", true)
	m.RecordCase("c", "other", false)
	assertClose(t, m.RejectionRate("c", "t"), 2.0/3.0, 1e-9, "rejection rate")
	if m.RejectionRate("c", "missing") != 0 {
		t.Fatalf("missing tag should be 0")
	}
}

func TestCount(t *testing.T) {
	tr := NewTracker()
	tr.Record("a", 0.5, true)
	tr.Record("a", 0.2, false)
	tr.Record("b", 0.9, true)
	if tr.Count() != 3 {
		t.Fatalf("Count = %d want 3", tr.Count())
	}
	if tr.CountOf("a") != 2 {
		t.Fatalf("CountOf(a) = %d want 2", tr.CountOf("a"))
	}
}
