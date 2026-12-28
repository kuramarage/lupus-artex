package validator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Candidate describes a single discovered attack surface to be validated.
type Candidate struct {
	Class       string
	Method      string
	URL         string
	Headers     map[string]string
	Body        string
	ControlBody string
	Marker      string
	BaselineHash string
	TestHash    string
	Reproductions int
	PrincipalA  string
	PrincipalB  string
}

// Verdict is the deterministic outcome of a validator run.
type Verdict struct {
	Proven         bool
	Reason         string
	EvidenceDigest string
}

// Validator is implemented by each deterministic proof engine.
type Validator interface {
	Class() string
	Validate(ctx context.Context, c Candidate) Verdict
}

// Transport is the minimal HTTP surface required by validators.
type Transport interface {
	Do(ctx context.Context, method, url string, headers map[string]string, body string) (status int, respBody string, err error)
}

var registry = map[string]Validator{}

// Register installs v so that Dispatch can route candidates to it.
func Register(v Validator) { registry[v.Class()] = v }

// Dispatch finds the validator for c.Class and runs it.
func Dispatch(ctx context.Context, c Candidate) (Verdict, bool) {
	v, ok := registry[c.Class]
	if !ok {
		return Verdict{
			Reason:         fmt.Sprintf("no validator registered for class %q", c.Class),
			EvidenceDigest: sha256Hex(c.Class + "|" + c.URL),
		}, false
	}
	return v.Validate(ctx, c), true
}

func controlKilled(controlBody, marker string) bool {
	return marker != "" && strings.Contains(controlBody, marker)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func evidenceDigest(parts ...string) string {
	return sha256Hex(strings.Join(parts, "\x00"))
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("validator: mustJSON: %v", err))
	}
	return string(b)
}

func cloneHeaders(h map[string]string) map[string]string {
	if h == nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(h))
	for k, val := range h {
		out[k] = val
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
