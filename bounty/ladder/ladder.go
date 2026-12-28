// Package ladder defines minimum sufficient proof per bug class.
// Ladders are data: ordered rungs, each with an automated pass test
// over recorded evidence. A finding below its ladder is a hypothesis.
package ladder

import "sort"

type Evidence struct {
	BaselineHash string
	TestHash     string
	Reproductions int
	CanarySeen   bool
	ControlFired bool
	ScopeReceipt bool
	EnvProd      bool
	SinkSeen     bool
	DataRead     bool
	ExecutionSeen bool
}

type Rung struct {
	Name string
	Test func(Evidence) bool
}

type Ladder struct {
	Class string
	Rungs []Rung
}

func contrast(e Evidence) bool {
	return e.BaselineHash != "" && e.TestHash != "" && e.BaselineHash != e.TestHash && !e.ControlFired
}
func repro(e Evidence) bool  { return e.Reproductions >= 2 }
func scoped(e Evidence) bool { return e.ScopeReceipt && e.EnvProd }

var registry = map[string]Ladder{}

func Register(l Ladder) { registry[l.Class] = l }
func Get(class string) (Ladder, bool) {
	l, ok := registry[class]
	return l, ok
}
func Classes() []string {
	var out []string
	for c := range registry {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func init() {
	Register(Ladder{"bola", []Rung{
		{"scope-and-env", scoped},
		{"baseline-contrast", contrast},
		{"reproduced", repro},
		{"cross-principal-data", func(e Evidence) bool { return e.DataRead && e.CanarySeen }},
	}})
	Register(Ladder{"xss", []Rung{
		{"scope-and-env", scoped},
		{"baseline-contrast", contrast},
		{"reproduced", repro},
		{"execution-context", func(e Evidence) bool { return e.ExecutionSeen }},
	}})
	Register(Ladder{"sqli", []Rung{
		{"scope-and-env", scoped},
		{"baseline-contrast", contrast},
		{"reproduced", repro},
		{"data-read", func(e Evidence) bool { return e.DataRead }},
	}})
	Register(Ladder{"ssrf", []Rung{
		{"scope-and-env", scoped},
		{"baseline-contrast", contrast},
		{"reproduced", repro},
		{"sink-observed", func(e Evidence) bool { return e.SinkSeen && e.CanarySeen }},
	}})
	Register(Ladder{"stored", []Rung{
		{"scope-and-env", scoped},
		{"baseline-contrast", contrast},
		{"reproduced", repro},
		{"second-order-sink", func(e Evidence) bool { return e.SinkSeen && e.CanarySeen }},
	}})
}

// Evaluate returns the highest consecutive rung passed and the first
// failing rung name. Gate requires all rungs.
func (l Ladder) Evaluate(e Evidence) (passed int, failed string) {
	for _, r := range l.Rungs {
		if !r.Test(e) {
			return passed, r.Name
		}
		passed++
	}
	return passed, ""
}

func (l Ladder) Complete(e Evidence) bool {
	p, _ := l.Evaluate(e)
	return p == len(l.Rungs)
}
