package validator

import (
	"context"
	"fmt"
	"strings"
)

// XSSValidator proves reflected XSS via unescaped marker reflection.
type XSSValidator struct {
	T Transport
}

func (v *XSSValidator) Class() string { return "xss" }

func (v *XSSValidator) Validate(ctx context.Context, c Candidate) Verdict {
	if c.Marker == "" {
		return Verdict{Reason: "xss: marker empty", EvidenceDigest: evidenceDigest("xss",  c.URL,  "no-marker")}
	}

	_, ctrl, err := v.T.Do(ctx, c.Method, c.URL, c.Headers, c.ControlBody)
	if err != nil {
		return Verdict{Reason: fmt.Sprintf("xss: control err: %v", err), EvidenceDigest: evidenceDigest("xss",  c.URL,  "ctrl-err")}
	}
	if controlKilled(ctrl, c.Marker) {
		return Verdict{Proven: false, Reason: "xss: marker in control; killed", EvidenceDigest: evidenceDigest("xss",  c.URL,  "killed")}
	}

	_, test, err := v.T.Do(ctx, c.Method, c.URL, c.Headers, c.Body)
	if err != nil {
		return Verdict{Reason: fmt.Sprintf("xss: test err: %v", err), EvidenceDigest: evidenceDigest("xss",  c.URL,  "test-err")}
	}

	raw := strings.Contains(test, c.Marker)
	esc := strings.Contains(test, escapeHTML(c.Marker)) && !raw
	proven := raw && !esc

	reason := fmt.Sprintf("xss: marker %q raw=%v escaped=%v", c.Marker, raw, esc)
	if !proven {
		if esc {
			reason = "xss: marker escaped — not XSS"
		} else {
			reason = "xss: marker not reflected"
		}
	}
	return Verdict{Proven: proven, Reason: reason, EvidenceDigest: evidenceDigest("xss",  c.URL,  c.Marker, fmt.Sprint(raw), fmt.Sprint(esc))}
}

func escapeHTML(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;").Replace(s)
}
