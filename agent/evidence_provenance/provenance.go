// Package receipt builds scope and environment proof attached to a
// finding at submission time. No receipt, no exit from the graph.
package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

type Observation struct {
	Host          string
	TLSNames      []string
	ASN           string
	RedirectChain []string
	CookieDomain  string
	Headers       map[string]string
	CanaryEnv     string // "prod", "staging", or ""
}

type Boundary struct {
	AllowSuffixes []string
	DenySuffixes  []string
}

type Receipt struct {
	Host         string
	InScope      bool
	Env          string // prod, staging, unknown
	ProdScore    float64
	Checks       map[string]bool
	Digest       string
}

var stagingMarkers = []string{"staging", "stg.", ".stg", "dev.", "test.", "sandbox", "uat.", "preprod"}

func hostAllowed(host string, b Boundary) bool {
	host = strings.ToLower(host)
	for _, d := range b.DenySuffixes {
		if host == d || strings.HasSuffix(host, "."+d) {
			return false
		}
	}
	for _, a := range b.AllowSuffixes {
		if host == a || strings.HasSuffix(host, "."+a) {
			return true
		}
	}
	return false
}

func Build(o Observation, b Boundary) Receipt {
	host := strings.ToLower(o.Host)
	checks := map[string]bool{}
	checks["allowlist"] = hostAllowed(host, b)
	checks["tls-name"] = false
	for _, n := range o.TLSNames {
		if strings.ToLower(n) == host || strings.HasSuffix(host, strings.TrimPrefix(strings.ToLower(n), "*")) {
			checks["tls-name"] = true
		}
	}
	checks["redirect-stays-in-scope"] = true
	for _, r := range o.RedirectChain {
		if !hostAllowed(r, b) {
			checks["redirect-stays-in-scope"] = false
		}
	}
	staging := false
	for _, m := range stagingMarkers {
		if strings.Contains(host, m) {
			staging = true
		}
	}
	if v := o.Headers["X-Environment"]; v != "" && !strings.EqualFold(v, "prod") && !strings.EqualFold(v, "production") {
		staging = true
	}
	env := "unknown"
	score := 0.5
	if o.CanaryEnv != "" {
		env = o.CanaryEnv
		if env == "prod" {
			score = 0.98
		} else {
			score = 0.02
		}
	} else if staging {
		env = "staging"
		score = 0.1
	} else if checks["tls-name"] && checks["allowlist"] {
		env = "prod"
		score = 0.8
	}
	checks["not-staging"] = env == "prod"
	keys := make([]string, 0, len(checks))
	for k := range checks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	sb.WriteString(host + "|" + o.ASN + "|" + env)
	for _, k := range keys {
		sb.WriteString("|" + k)
		if checks[k] {
			sb.WriteString("=1")
		} else {
			sb.WriteString("=0")
		}
	}
	h := sha256.Sum256([]byte(sb.String()))
	return Receipt{
		Host: host, InScope: checks["allowlist"] && checks["redirect-stays-in-scope"],
		Env: env, ProdScore: score, Checks: checks,
		Digest: hex.EncodeToString(h[:]),
	}
}

func (r Receipt) Passes() bool {
	return r.InScope && r.Env == "prod" && r.ProdScore >= 0.75
}
