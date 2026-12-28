// Package claims decomposes a finding into atomic sub-claims, each with
// its own evidence, refuter verdict, and decay. A finding is the join of
// its claims; it cannot pass the gate while any required claim is
// unproven, refuted, or decayed below threshold.
package claims

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

type Kind string

const (
	Scope     Kind = "scope"
	Env       Kind = "env"
	Mechanism Kind = "mechanism"
	Impact    Kind = "impact"
	Sink      Kind = "sink"
)

type Status string

const (
	Hypothesis Status = "hypothesis"
	Proven     Status = "proven"
	Refuted    Status = "refuted"
	Retired    Status = "retired"
)

type DecayClass string

const (
	Transient  DecayClass = "transient"  // cache/filter artifacts, hours
	Session    DecayClass = "session"    // auth-state dependent, days
	Structural DecayClass = "structural" // code level, months
)

func (d DecayClass) halfLife() time.Duration {
	switch d {
	case Transient:
		return 6 * time.Hour
	case Session:
		return 72 * time.Hour
	default:
		return 90 * 24 * time.Hour
	}
}

type Claim struct {
	ID             string
	Kind           Kind
	Statement      string
	Anchor         string // exploration graph node id, root-cause identity
	Status         Status
	EvidenceDigest string
	RefuterDigest  string
	RefuterVerdict Status // Proven means refuter failed to kill it
	Decay          DecayClass
	Score          float64 // 0..1 at creation
	CreatedAt      time.Time
	VerifiedAt     time.Time
	RetireReason   string
}

func digest(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}

// NewClaim anchors identity to the graph node, so two reports of one root
// cause produce the same claim ID and collapse structurally.
func NewClaim(kind Kind, anchor, statement string, decay DecayClass, score float64, now time.Time) Claim {
	return Claim{
		ID:        digest(string(kind), anchor, statement)[:16],
		Kind:      kind,
		Statement: statement,
		Anchor:    anchor,
		Status:    Hypothesis,
		Decay:     decay,
		Score:     score,
		CreatedAt: now,
	}
}

func (c *Claim) Prove(evidence string, now time.Time) {
	c.EvidenceDigest = digest(evidence)
	c.Status = Proven
	c.VerifiedAt = now
}

func (c *Claim) Refute(evidence string) {
	c.RefuterDigest = digest(evidence)
	c.RefuterVerdict = Refuted
	c.Status = Refuted
}

func (c *Claim) SurviveRefutation(evidence string, now time.Time) {
	c.RefuterDigest = digest(evidence)
	c.RefuterVerdict = Proven
	c.VerifiedAt = now
}

// EffectiveScore decays unverified claims faster: an unrefuted claim is a
// liability, not an asset.
func (c Claim) EffectiveScore(now time.Time) float64 {
	age := now.Sub(c.CreatedAt)
	if age < 0 {
		age = 0
	}
	half := c.Decay.halfLife()
	if c.RefuterVerdict != Proven {
		half /= 4
	}
	return c.Score * math.Exp(-math.Ln2*float64(age)/float64(half))
}

type Finding struct {
	ID     string
	Title  string
	Claims []Claim
}

// Gate is the anti-invalid boundary. Required kinds must be proven,
// survive refutation, and hold score above threshold.
func (f Finding) Gate(now time.Time, threshold float64) (bool, []string) {
	required := map[Kind]bool{Scope: true, Env: true, Mechanism: true, Impact: true}
	seen := map[Kind]bool{}
	var reasons []string
	for _, c := range f.Claims {
		seen[c.Kind] = true
		if c.Status == Refuted {
			reasons = append(reasons, fmt.Sprintf("claim %s (%s) refuted", c.ID, c.Kind))
			continue
		}
		if c.Status != Proven {
			reasons = append(reasons, fmt.Sprintf("claim %s (%s) not proven", c.ID, c.Kind))
			continue
		}
		if c.RefuterVerdict != Proven {
			reasons = append(reasons, fmt.Sprintf("claim %s (%s) has no surviving refutation", c.ID, c.Kind))
		}
		if s := c.EffectiveScore(now); s < threshold {
			reasons = append(reasons, fmt.Sprintf("claim %s (%s) decayed to %.3f", c.ID, c.Kind, s))
		}
	}
	for k := range required {
		if !seen[k] {
			reasons = append(reasons, fmt.Sprintf("missing required %s claim", k))
		}
	}
	sort.Strings(reasons)
	return len(reasons) == 0, reasons
}

// Dedup collapses claims with identical identity across findings.
func Dedup(in []Claim) []Claim {
	seen := map[string]bool{}
	var out []Claim
	for _, c := range in {
		if seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		out = append(out, c)
	}
	return out
}
