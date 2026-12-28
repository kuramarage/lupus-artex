package ladder

import "testing"

func full() Evidence {
	return Evidence{BaselineHash: "a", TestHash: "b", Reproductions: 3,
		CanarySeen: true, ScopeReceipt: true, EnvProd: true,
		SinkSeen: true, DataRead: true, ExecutionSeen: true}
}

func TestAllClassesCompleteOnFullEvidence(t *testing.T) {
	for _, c := range Classes() {
		l, _ := Get(c)
		if !l.Complete(full()) {
			t.Fatalf("class %s should complete", c)
		}
	}
}

func TestControlFiredKillsContrast(t *testing.T) {
	e := full()
	e.ControlFired = true
	l, _ := Get("bola")
	if p, failed := l.Evaluate(e); failed != "baseline-contrast" || p != 1 {
		t.Fatalf("expected contrast failure at rung 1, got %d %s", p, failed)
	}
}

func TestStagingFailsFirstRung(t *testing.T) {
	e := full()
	e.EnvProd = false
	l, _ := Get("sqli")
	if _, failed := l.Evaluate(e); failed != "scope-and-env" {
		t.Fatalf("expected scope-and-env failure, got %s", failed)
	}
}
