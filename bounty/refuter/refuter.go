// refuter.go
package refuter

import (
	"context"
	"errors"
	"fmt"
	"math"
)

// Budget caps refuter work: max probe executions and wall-clock seconds.
type Budget struct {
	Requests int
	Seconds  int
}

// Target identifies a finding to disprove.
type Target struct {
	Class    string
	Endpoint string
	Anchor   string
}

// Outcome is what a probe returns about a target.
type Outcome struct {
	Explains bool
	Reason   string
	Evidence string
}

// Verdict is the final refuter judgment on a target.
type Verdict struct {
	Killed        bool
	Reason        string
	EvidenceDigest string
	ProbesRun     int
}

// Evidence mirrors ladder receipt fields the refuter may consume.
type Evidence struct {
	Class      string
	Endpoint   string
	Anchor     string
	ProofRung  int
	ScopeOK    bool
	Env        string // "prod" or "staging"
	Repros     int
	Artifacted bool
}

// Probe tests a hypothesis about a target.
type Probe interface {
	Name() string
	Run(ctx context.Context, target Target) (Outcome, error)
}

// ControlProbe: if the target looks like a known artifact, kill.
func NewControlProbe() Probe {
	return controlProbe{}
}

type controlProbe struct{}

func (controlProbe) Name() string { return "control" }
func (controlProbe) Run(_ context.Context, _ Target) (Outcome, error) {
	// Stub: in production, consult a registry of known artifacts.
	return Outcome{}, nil
}

// ScopeProbe: if evidence scope is not OK, the finding is invalid.
func NewScopeProbe() Probe {
	return scopeProbe{}
}

type scopeProbe struct{}

func (scopeProbe) Name() string { return "scope" }
func (scopeProbe) Run(_ context.Context, _ Target) (Outcome, error) {
	return Outcome{}, nil
}

// StagingProbe: if env is not prod, the finding is invalid.
func NewStagingProbe() Probe {
	return stagingProbe{}
}

type stagingProbe struct{}

func (stagingProbe) Name() string { return "staging" }
func (stagingProbe) Run(_ context.Context, _ Target) (Outcome, error) {
	return Outcome{}, nil
}

// ReproProbe: if reproductions < 2, the finding is invalid.
func NewReproProbe() Probe {
	return reproProbe{}
}

type reproProbe struct{}

func (reproProbe) Name() string { return "repro" }
func (reproProbe) Run(_ context.Context, _ Target) (Outcome, error) {
	return Outcome{}, nil
}

// Refuter runs probes against a target within a budget.
type Refuter struct {
	probes  map[string][]Probe
	budget  Budget
	evidence Evidence

	// Score counters.
	kills   int
	misses  int
	runs    int
}

// New creates a Refuter.
func New(evidence Evidence, budget Budget) *Refuter {
	r := &Refuter{
		probes:  make(map[string][]Probe),
		budget:  budget,
		evidence: evidence,
	}
	return r
}

// Register adds a probe for a class.
func (r *Refuter) Register(class string, p Probe) {
	r.probes[class] = append(r.probes[class], p)
}

// Run executes probes for the target's class until one explains or budget runs out.
func (r *Refuter) Run(ctx context.Context, target Target) (Verdict, error) {
	r.runs++
	probes := r.probes[target.Class]
	if len(probes) == 0 {
		// No probes registered for this class; treat as clean.
		r.misses++
		return Verdict{Killed: false, Reason: "no probes registered", ProbesRun: 0}, nil
	}

	// Check budget.
	if r.budget.Requests <= 0 {
		r.misses++
		return Verdict{Killed: false, Reason: "budget exhausted", ProbesRun: 0}, nil
	}

	for i, p := range probes {
		if i >= r.budget.Requests {
			break
		}
		if ctx.Err() != nil {
			r.misses++
			return Verdict{Killed: false, Reason: ctx.Err().Error(), ProbesRun: i}, ctx.Err()
		}

		outcome, err := p.Run(ctx, target)
		if err != nil {
			// Probe error: count as a miss, continue.
			r.misses++
			return Verdict{Killed: false, Reason: fmt.Sprintf("probe %s error: %v", p.Name(), err), ProbesRun: i + 1}, nil
		}

		if outcome.Explains {
			r.kills++
			return Verdict{
				Killed:         true,
				Reason:         outcome.Reason,
				EvidenceDigest: outcome.Evidence,
				ProbesRun:      i + 1,
			}, nil
		}
	}

	// No probe explained; clean finding.
	r.misses++
	return Verdict{Killed: false, Reason: "no probe explains finding", ProbesRun: len(probes)}, nil
}

// Precision returns kills / (kills + misses).
func (r *Refuter) Precision() float64 {
	total := r.kills + r.misses
	if total == 0 {
		return 0
	}
	return float64(r.kills) / float64(total)
}

// KillRate returns kills / runs.
func (r *Refuter) KillRate() float64 {
	if r.runs == 0 {
		return 0
	}
	return float64(r.kills) / float64(r.runs)
}

// Score returns precision and kill rate.
func (r *Refuter) Score() (precision, killRate float64) {
	return r.Precision(), r.KillRate()
}

// --- Real probe implementations using Evidence ---

// realControlProbe uses evidence to check artifacts.
type realControlProbe struct {
	ev Evidence
}

func NewRealControlProbe(ev Evidence) Probe {
	return realControlProbe{ev: ev}
}

func (p realControlProbe) Name() string { return "control" }
func (p realControlProbe) Run(_ context.Context, _ Target) (Outcome, error) {
	if p.ev.Artifacted {
		return Outcome{
			Explains: true,
			Reason:   "target is a known artifact",
			Evidence: fmt.Sprintf("artifact flag set, class=%s", p.ev.Class),
		}, nil
	}
	return Outcome{Explains: false}, nil
}

// realScopeProbe uses evidence scope.
type realScopeProbe struct {
	ev Evidence
}

func NewRealScopeProbe(ev Evidence) Probe {
	return realScopeProbe{ev: ev}
}

func (p realScopeProbe) Name() string { return "scope" }
func (p realScopeProbe) Run(_ context.Context, _ Target) (Outcome, error) {
	if !p.ev.ScopeOK {
		return Outcome{
			Explains: true,
			Reason:   "receipt scope check failed",
			Evidence: fmt.Sprintf("scopeOK=%v, rung=%d", p.ev.ScopeOK, p.ev.ProofRung),
		}, nil
	}
	return Outcome{Explains: false}, nil
}

// realStagingProbe uses evidence env.
type realStagingProbe struct {
	ev Evidence
}

func NewRealStagingProbe(ev Evidence) Probe {
	return realStagingProbe{ev: ev}
}

func (p realStagingProbe) Name() string { return "staging" }
func (p realStagingProbe) Run(_ context.Context, _ Target) (Outcome, error) {
	if p.ev.Env != "prod" {
		return Outcome{
			Explains: true,
			Reason:   "environment is not production",
			Evidence: fmt.Sprintf("env=%s", p.ev.Env),
		}, nil
	}
	return Outcome{Explains: false}, nil
}

// realReproProbe uses evidence repros.
type realReproProbe struct {
	ev Evidence
}

func NewRealReproProbe(ev Evidence) Probe {
	return realReproProbe{ev: ev}
}

func (p realReproProbe) Name() string { return "repro" }
func (p realReproProbe) Run(_ context.Context, _ Target) (Outcome, error) {
	if p.ev.Repros < 2 {
		return Outcome{
			Explains: true,
			Reason:   "insufficient reproductions",
			Evidence: fmt.Sprintf("repros=%d", p.ev.Repros),
		}, nil
	}
	return Outcome{Explains: false}, nil
}

// Ensure errors is used to avoid import if unused in some builds.
var _ = errors.New
var _ = math.Sqrt
