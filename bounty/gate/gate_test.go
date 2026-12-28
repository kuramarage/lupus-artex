package gate

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/bounty/claims"
	"github.com/Autumn-27/artex/bounty/ladder"
	"github.com/Autumn-27/artex/bounty/receipt"
)

func good(now time.Time) Input {
	mk := func(k claims.Kind, s string) claims.Claim {
		c := claims.NewClaim(k, "node-1", s, claims.Structural, 0.95, now)
		c.Prove("ev-"+s, now)
		c.SurviveRefutation("ref-"+s, now)
		return c
	}
	return Input{
		Class: "bola",
		Claims: []claims.Claim{
			mk(claims.Scope, "in scope"), mk(claims.Env, "prod"),
			mk(claims.Mechanism, "holds"), mk(claims.Impact, "data read"),
		},
		Evidence: ladder.Evidence{BaselineHash: "a", TestHash: "b", Reproductions: 3,
			CanarySeen: true, ScopeReceipt: true, EnvProd: true, DataRead: true},
		Receipt: receipt.Build(receipt.Observation{
			Host: "app.example.com", TLSNames: []string{"app.example.com"}, CanaryEnv: "prod"},
			receipt.Boundary{AllowSuffixes: []string{"example.com"}}),
		Now: now,
	}
}

func TestGatePasses(t *testing.T) {
	if ok, rs := Check(good(time.Now())); !ok {
		t.Fatalf("expected pass: %v", rs)
	}
}

func TestGateBlocksStaging(t *testing.T) {
	in := good(time.Now())
	in.Receipt = receipt.Build(receipt.Observation{
		Host: "app.example.com", TLSNames: []string{"app.example.com"}, CanaryEnv: "staging"},
		receipt.Boundary{AllowSuffixes: []string{"example.com"}})
	if ok, _ := Check(in); ok {
		t.Fatal("staging receipt must block")
	}
}
