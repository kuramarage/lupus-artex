package db

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/bounty/claims"
	"github.com/Autumn-27/artex/bounty/gate"
	"github.com/Autumn-27/artex/bounty/ladder"
	"github.com/Autumn-27/artex/bounty/receipt"
)

// Lupus anti-invalid gate wiring. When LUPUS_GATE=1, AddFinding refuses
// findings whose evidence JSON does not carry a passing gate_input:
// claims proven and refutation-surviving, proof ladder complete, scope
// receipt passing. Default off so existing deployments keep working
// until the planner emits gate_input.
type gateEvidence struct {
	GateInput *struct {
		Class    string          `json:"class"`
		Claims   []claims.Claim  `json:"claims"`
		Evidence ladder.Evidence `json:"evidence"`
		Receipt  receipt.Receipt `json:"receipt"`
	} `json:"gate_input"`
}

func checkFindingGate(vulnclass, evidence string) error {
	if os.Getenv("LUPUS_GATE") != "1" {
		return nil
	}
	var ge gateEvidence
	if err := json.Unmarshal([]byte(evidence), &ge); err != nil || ge.GateInput == nil {
		return fmt.Errorf("lupus gate: finding rejected, evidence carries no gate_input")
	}
	class := ge.GateInput.Class
	if class == "" {
		class = vulnclass
	}
	ok, reasons := gate.Check(gate.Input{
		Class: class, Claims: ge.GateInput.Claims,
		Evidence: ge.GateInput.Evidence, Receipt: ge.GateInput.Receipt,
		Now: time.Now(),
	})
	if !ok {
		return fmt.Errorf("lupus gate: finding rejected: %s", strings.Join(reasons, "; "))
	}
	return nil
}
