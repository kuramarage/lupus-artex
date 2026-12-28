// Package gate is the single anti-invalid boundary a finding must cross
// before it may exist: claims proven and refuted-surviving, proof ladder
// complete, scope receipt passing.
package gate

import (
	"fmt"
	"time"

	"github.com/Autumn-27/artex/bounty/claims"
	"github.com/Autumn-27/artex/bounty/ladder"
	"github.com/Autumn-27/artex/bounty/receipt"
)

type Input struct {
	Class    string
	Claims   []claims.Claim
	Evidence ladder.Evidence
	Receipt  receipt.Receipt
	Now      time.Time
	Threshold float64
}

func Check(in Input) (bool, []string) {
	var reasons []string
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	threshold := in.Threshold
	if threshold == 0 {
		threshold = 0.5
	}
	f := claims.Finding{Claims: in.Claims}
	if ok, rs := f.Gate(now, threshold); !ok {
		reasons = append(reasons, rs...)
	}
	l, ok := ladder.Get(in.Class)
	if !ok {
		reasons = append(reasons, fmt.Sprintf("no proof ladder for class %q", in.Class))
	} else if p, failed := l.Evaluate(in.Evidence); failed != "" {
		reasons = append(reasons, fmt.Sprintf("ladder %s stopped at rung %d: %s", in.Class, p, failed))
	}
	if !in.Receipt.Passes() {
		reasons = append(reasons, fmt.Sprintf("scope receipt fails: env=%s in_scope=%v prod_score=%.2f",
			in.Receipt.Env, in.Receipt.InScope, in.Receipt.ProdScore))
	}
	return len(reasons) == 0, reasons
}
