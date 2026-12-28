package validator

import (
	"context"
	"fmt"
)

// SQLiValidator proves SQL injection via boolean contrast + reproduction.
type SQLiValidator struct {
	T Transport
}

func (v *SQLiValidator) Class() string { return "sqli" }

func (v *SQLiValidator) Validate(ctx context.Context, c Candidate) Verdict {
	_, ctrl, err := v.T.Do(ctx, c.Method, c.URL, c.Headers, c.ControlBody)
	if err != nil {
		return Verdict{Reason: fmt.Sprintf("sqli: control err: %v", err), EvidenceDigest: evidenceDigest("sqli",  c.URL,  "ctrl-err")}
	}
	if c.Marker != "" && controlKilled(ctrl, c.Marker) {
		return Verdict{Proven: false, Reason: "sqli: marker in control; killed", EvidenceDigest: evidenceDigest("sqli",  c.URL,  "killed")}
	}

	_, test, err := v.T.Do(ctx, c.Method, c.URL, c.Headers, c.Body)
	if err != nil {
		return Verdict{Reason: fmt.Sprintf("sqli: test err: %v", err), EvidenceDigest: evidenceDigest("sqli",  c.URL,  "test-err")}
	}

	baseHash := sha256Hex(ctrl)
	testHash := sha256Hex(test)
	contrast := baseHash != testHash
	reproOK := c.Reproductions >= 2
	proven := contrast && reproOK

	reason := fmt.Sprintf("sqli: contrast=%v repro=%d (need≥2)", contrast, c.Reproductions)
	if !proven {
		if !contrast {
			reason = "sqli: hash match — no difference"
		} else {
			reason = fmt.Sprintf("sqli: contrast ok but only %d repro(s)", c.Reproductions)
		}
	}
	return Verdict{Proven: proven, Reason: reason, EvidenceDigest: evidenceDigest("sqli",  c.URL, fmt.Sprint(baseHash), fmt.Sprint(testHash), fmt.Sprint(fmt.Sprint(c.Reproductions)))}
}
