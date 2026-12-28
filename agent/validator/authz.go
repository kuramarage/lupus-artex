package validator

import (
	"context"
	"fmt"
	"strings"
)

// AuthZValidator proves authorization bypass via unauthenticated replay.
type AuthZValidator struct {
	T Transport
}

func (v *AuthZValidator) Class() string { return "authz" }

func (v *AuthZValidator) Validate(ctx context.Context, c Candidate) Verdict {
	if c.Marker == "" {
		return Verdict{Reason: "authz: marker empty", EvidenceDigest: evidenceDigest("authz",  c.URL,  "no-marker")}
	}

	authHdrs := cloneHeaders(c.Headers)
	if c.PrincipalA != "" {
		authHdrs["Authorization"] = "Bearer " + c.PrincipalA
	}
	_, ctrl, err := v.T.Do(ctx, c.Method, c.URL, authHdrs, c.ControlBody)
	if err != nil {
		return Verdict{Reason: fmt.Sprintf("authz: control err: %v", err), EvidenceDigest: evidenceDigest("authz",  c.URL,  "ctrl-err")}
	}
	if controlKilled(ctrl, c.Marker) {
		return Verdict{Proven: false, Reason: "authz: marker in control; killed", EvidenceDigest: evidenceDigest("authz",  c.URL,  "killed")}
	}

	// Strip auth-related headers for the unauthenticated replay.
	anon := map[string]string{}
	for k, val := range c.Headers {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "authoriz") || strings.Contains(lk, "auth") ||
			strings.Contains(lk, "cookie") || strings.Contains(lk, "token") ||
			strings.Contains(lk, "x-principal") || strings.Contains(lk, "x-user") {
			continue
		}
		anon[k] = val
	}
	_, unauth, err := v.T.Do(ctx, c.Method, c.URL, anon, c.Body)
	if err != nil {
		return Verdict{Reason: fmt.Sprintf("authz: unauth err: %v", err), EvidenceDigest: evidenceDigest("authz",  c.URL,  "unauth-err")}
	}

	inUnauth := strings.Contains(unauth, c.Marker)
	proven := inUnauth
	reason := fmt.Sprintf("authz: marker %q inUnauth=%v", c.Marker, inUnauth)
	if !proven {
		reason += " — not proven"
	}
	return Verdict{Proven: proven, Reason: reason, EvidenceDigest: evidenceDigest("authz",  c.URL, fmt.Sprint(inUnauth),  c.Marker)}
}
