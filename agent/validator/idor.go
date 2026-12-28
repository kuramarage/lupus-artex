package validator

import (
	"context"
	"fmt"
	"strings"
)

// IDORValidator proves Insecure Direct Object Reference.
type IDORValidator struct {
	T Transport
}

func (v *IDORValidator) Class() string { return "idor" }

func (v *IDORValidator) Validate(ctx context.Context, c Candidate) Verdict {
	if c.Marker == "" {
		return Verdict{Reason: "idor: marker empty", EvidenceDigest: evidenceDigest("idor",  c.URL,  "no-marker")}
	}

	hdrsA := cloneHeaders(c.Headers)
	if c.PrincipalA != "" {
		hdrsA["X-Principal"] = c.PrincipalA
	}
	hdrsB := cloneHeaders(c.Headers)
	if c.PrincipalB != "" {
		hdrsB["X-Principal"] = c.PrincipalB
	}

	_, ctrl, err := v.T.Do(ctx, c.Method, c.URL, hdrsA, c.ControlBody)
	if err != nil {
		return Verdict{Reason: fmt.Sprintf("idor: control err: %v", err), EvidenceDigest: evidenceDigest("idor",  c.URL,  "ctrl-err")}
	}

	// Kill: marker in control.
	if controlKilled(ctrl, c.Marker) {
		return Verdict{
			Proven:         false,
			Reason:         "idor: marker in control; killed",
			EvidenceDigest: evidenceDigest("idor",  c.URL,  "killed",  c.Marker),
		}
	}

	_, test, err := v.T.Do(ctx, c.Method, c.URL, hdrsB, c.Body)
	if err != nil {
		return Verdict{Reason: fmt.Sprintf("idor: test err: %v", err), EvidenceDigest: evidenceDigest("idor",  c.URL,  "test-err")}
	}

	inCtrl := strings.Contains(ctrl, c.Marker)
	inTest := strings.Contains(test, c.Marker)
	proven := inTest && !inCtrl

	reason := fmt.Sprintf("idor: marker %q inB=%v inA=%v", c.Marker, inTest, inCtrl)
	if !proven {
		reason += " — not proven"
	}
	return Verdict{Proven: proven, Reason: reason, EvidenceDigest: evidenceDigest("idor",  c.URL, fmt.Sprint(inCtrl), fmt.Sprint(inTest),  c.Marker)}
}
