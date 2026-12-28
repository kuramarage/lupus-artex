package provenance

import "testing"

var boundary = Boundary{AllowSuffixes: []string{"example.com"}, DenySuffixes: []string{"staging.example.com"}}

func TestProdPasses(t *testing.T) {
	r := Build(Observation{Host: "app.example.com", TLSNames: []string{"app.example.com"}, CanaryEnv: "prod"}, boundary)
	if !r.Passes() {
		t.Fatalf("expected pass: %+v", r)
	}
}

func TestStagingCanaryFails(t *testing.T) {
	r := Build(Observation{Host: "app.example.com", TLSNames: []string{"app.example.com"}, CanaryEnv: "staging"}, boundary)
	if r.Passes() || r.Env != "staging" {
		t.Fatalf("staging canary must fail: %+v", r)
	}
}

func TestOutOfScopeFails(t *testing.T) {
	r := Build(Observation{Host: "evil.other.com", TLSNames: []string{"evil.other.com"}, CanaryEnv: "prod"}, boundary)
	if r.Passes() || r.InScope {
		t.Fatalf("out of scope must fail: %+v", r)
	}
}

func TestRedirectEscapeFails(t *testing.T) {
	r := Build(Observation{Host: "app.example.com", TLSNames: []string{"app.example.com"},
		RedirectChain: []string{"app.example.com", "tracker.other.net"}, CanaryEnv: "prod"}, boundary)
	if r.Passes() {
		t.Fatalf("redirect escape must fail: %+v", r)
	}
}
