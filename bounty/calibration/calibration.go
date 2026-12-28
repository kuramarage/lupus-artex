// Package calibration provides arithmetic severity scoring and outcome
// calibration for the ARTEX bounty pipeline.
//
// Severity is derived purely arithmetically from a Vector; no model opinion
// is involved. Tracker and CaseMemory record predicted-versus-actual outcomes
// so that calibration drift and rejection patterns can be measured.
package calibration

import (
	"math"
	"sort"
	"sync"
)

// Vector is the scored input for a single bounty.
type Vector struct {
	Impact          float64 // 0..1
	Exploitability  float64 // 0..1
	ScopeConfidence float64
	EnvConfidence   float64
	RefuterSurvived bool
	Reproductions   int
}

// TagCount pairs a rejection reason tag with its count.
type TagCount struct {
	Tag   string
	Count int
}

// clamp01 clamps x into [0,1].
func clamp01(x float64) float64 {
	if x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}

// abs returns the absolute value of x.
func abs(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}

// Score combines the four factors multiplicatively and applies the hard caps
// that encode the anti-invalid posture. The tightest applicable cap wins.
func Score(v Vector) float64 {
	raw := clamp01(v.Impact) *
		clamp01(v.Exploitability) *
		clamp01(v.ScopeConfidence) *
		clamp01(v.EnvConfidence)

	cap := 1.0
	if !v.RefuterSurvived {
		cap = minFloat(cap, 0.49)
	}
	if v.Reproductions < 2 {
		cap = minFloat(cap, 0.39)
	}
	if v.ScopeConfidence < 0.75 || v.EnvConfidence < 0.75 {
		cap = minFloat(cap, 0.29)
	}

	s := raw
	if s > cap {
		s = cap
	}
	return clamp01(s)
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// Band maps a score to a discrete severity band.
func Band(score float64) string {
	switch {
	case score >= 0.9:
		return "critical"
	case score >= 0.75:
		return "high"
	case score >= 0.5:
		return "medium"
	case score >= 0.25:
		return "low"
	default:
		return "info"
	}
}

// record is a single predicted-outcome observation.
type record struct {
	class     string
	predicted float64
	accepted  bool
}

// Tracker accumulates predicted vs. actual outcomes per class.
type Tracker struct {
	mu      sync.Mutex
	records []record
}

// NewTracker returns an empty Tracker.
func NewTracker() *Tracker { return &Tracker{} }

// Record stores one outcome.
func (t *Tracker) Record(class string, predicted float64, accepted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.records = append(t.records, record{class: class, predicted: predicted, accepted: accepted})
}

// Count returns the total number of recorded outcomes.
func (t *Tracker) Count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.records)
}

// CountOf returns the number of recorded outcomes for a class.
func (t *Tracker) CountOf(class string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, r := range t.records {
		if r.class == class {
			n++
		}
	}
	return n
}

// Brier returns the mean Brier score for a class: mean of (p - o)^2.
// Returns 0 when no records exist.
func (t *Tracker) Brier(class string) float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	sum, n := 0.0, 0
	for _, r := range t.records {
		if r.class != class {
			continue
		}
		o := 0.0
		if r.accepted {
			o = 1.0
		}
		d := r.predicted - o
		sum += d * d
		n++
	}
	if n == 0 {
		return 0
	}
	return sum / float64(n)
}

// logEps guards log() against 0.
const logEps = 1e-12

// LogLoss returns the mean log loss for a class. Predicted probabilities are
// clamped into [logEps, 1-logEps]. Returns 0 when no records exist.
func (t *Tracker) LogLoss(class string) float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	sum, n := 0.0, 0
	for _, r := range t.records {
		if r.class != class {
			continue
		}
		p := r.predicted
		if p < logEps {
			p = logEps
		} else if p > 1-logEps {
			p = 1 - logEps
		}
		if r.accepted {
			sum += -math.Log(p)
		} else {
			sum += -math.Log(1 - p)
		}
		n++
	}
	if n == 0 {
		return 0
	}
	return sum / float64(n)
}

// bucketIndex maps a probability into one of 5 equal-width buckets.
func bucketIndex(p float64) int {
	if p >= 1 {
		return 4
	}
	b := int(p * 5)
	if b > 4 {
		b = 4
	}
	if b < 0 {
		b = 0
	}
	return b
}

// CalibrationError returns per-bucket calibration error across 5 equal-width
// probability buckets. Element i is |observedAcceptRate - avgPredicted| for
// bucket i, or 0 when the bucket is empty.
func (t *Tracker) CalibrationError(class string) [5]float64 {
	var out [5]float64
	t.mu.Lock()
	defer t.mu.Unlock()
	var counts [5]int
	var obsSum [5]float64
	var predSum [5]float64
	for _, r := range t.records {
		if r.class != class {
			continue
		}
		b := bucketIndex(r.predicted)
		counts[b]++
		predSum[b] += r.predicted
		if r.accepted {
			obsSum[b] += 1
		}
	}
	for i := 0; i < 5; i++ {
		if counts[i] == 0 {
			continue
		}
		obsRate := obsSum[i] / float64(counts[i])
		avgPred := predSum[i] / float64(counts[i])
		out[i] = abs(obsRate - avgPred)
	}
	return out
}

// caseRec is a single recorded case.
type caseRec struct {
	class    string
	tag      string
	accepted bool
}

// CaseMemory records rejected/accepted cases with reason tags.
type CaseMemory struct {
	mu    sync.Mutex
	cases []caseRec
}

// NewCaseMemory returns an empty CaseMemory.
func NewCaseMemory() *CaseMemory { return &CaseMemory{} }

// RecordCase stores one case.
func (m *CaseMemory) RecordCase(class, tag string, accepted bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cases = append(m.cases, caseRec{class: class, tag: tag, accepted: accepted})
}

// RejectionRate returns the fraction of recorded cases for (class, tag) that
// were rejected. Returns 0 when no cases match.
func (m *CaseMemory) RejectionRate(class, tag string) float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	total, rej := 0, 0
	for _, c := range m.cases {
		if c.class != class || c.tag != tag {
			continue
		}
		total++
		if !c.accepted {
			rej++
		}
	}
	if total == 0 {
		return 0
	}
	return float64(rej) / float64(total)
}

// TopRejections returns the n most frequent rejection tags for a class,
// sorted by count descending, ties broken alphabetically by tag.
func (m *CaseMemory) TopRejections(class string, n int) []TagCount {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n <= 0 {
		return nil
	}
	counts := make(map[string]int)
	for _, c := range m.cases {
		if c.class != class || c.accepted {
			continue
		}
		counts[c.tag]++
	}
	out := make([]TagCount, 0, len(counts))
	for tag, cnt := range counts {
		out = append(out, TagCount{Tag: tag, Count: cnt})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Tag < out[j].Tag
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
