package alloy

import "testing"

func sets() map[string][]Model {
	return map[string][]Model{"worker": {{Name: "a", Weight: 0.8}, {Name: "b", Weight: 0.2}}}
}

func TestWeightedDistribution(t *testing.T) {
	r := New(1, sets())
	a := 0
	for i := 0; i < 1000; i++ {
		if r.Pick("worker").Name == "a" {
			a++
		}
	}
	if a < 700 || a > 900 {
		t.Fatalf("expected ~800 a picks, got %d", a)
	}
}

func TestPairDistinctAndAdaptive(t *testing.T) {
	r := New(2, sets())
	x, y := r.PickPair("worker")
	if x.Name == y.Name {
		t.Fatal("pair must differ")
	}
	for i := 0; i < 50; i++ {
		r.Record("b", true)
		r.Record("a", false)
	}
	if r.SuccessRate("b") != 1 || r.SuccessRate("a") != 0 {
		t.Fatal("success rates wrong")
	}
}
