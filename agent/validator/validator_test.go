package validator

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Fake transport with per-(method,url,body) overrides
// ---------------------------------------------------------------------------

type fakeTransport struct {
	overrides map[string]fakeResponse
	calls     []fakeCall
}

type fakeCall struct {
	method, url, body string
}

type fakeResponse struct {
	status int
	body   string
	err    error
}

func keyOf(method, url, body string) string {
	return fmt.Sprintf("%s|%s|%s", method, url, body)
}

func newFakeTransport(overrides map[string]fakeResponse) *fakeTransport {
	return &fakeTransport{overrides: overrides}
}

func (f *fakeTransport) Do(_ context.Context, method, url string, headers map[string]string, body string) (int, string, error) {
	f.calls = append(f.calls, fakeCall{method, url, body})
	if f.overrides != nil {
		if r, ok := f.overrides[keyOf(method, url, body)]; ok {
			return r.status, r.body, r.err
		}
	}
	return 200, "", nil
}

var _ Transport = (*fakeTransport)(nil)

// errorTransport always returns an error.
type errorTransport struct{}

func (errorTransport) Do(_ context.Context, _, _ string, _ map[string]string, _ string) (int, string, error) {
	return 0, "", errors.New("refused")
}

var _ Transport = errorTransport{}

// ---------------------------------------------------------------------------
// IDOR
// ---------------------------------------------------------------------------

func TestIDOR_Proven(t *testing.T) {
	marker := "SECRET-42"
	ov := map[string]fakeResponse{
		keyOf("GET", "/res/1", "ctrl"):  {status: 200, body: "public"},
		keyOf("GET", "/res/1", "idor-b"): {status: 200, body: "got " + marker},
	}
	ft := newFakeTransport(ov)
	v := &IDORValidator{T: ft}
	d := v.Validate(context.Background(), Candidate{
		Class: "idor", Method: "GET", URL: "/res/1",
		Headers: map[string]string{}, Body: "idor-b", ControlBody: "ctrl",
		Marker: marker, PrincipalA: "a", PrincipalB: "b",
	})
	if !d.Proven {
		t.Fatalf("want proven, got: %s", d.Reason)
	}
	if d.EvidenceDigest == "" {
		t.Fatal("want digest")
	}
}

func TestIDOR_Killed(t *testing.T) {
	marker := "SECRET-42"
	ov := map[string]fakeResponse{
		keyOf("GET", "/res/1", "ctrl"):   {status: 200, body: marker},
		keyOf("GET", "/res/1", "idor-b"): {status: 200, body: marker},
	}
	v := &IDORValidator{T: newFakeTransport(ov)}
	d := v.Validate(context.Background(), Candidate{
		Class: "idor", Method: "GET", URL: "/res/1",
		Headers: map[string]string{}, Body: "idor-b", ControlBody: "ctrl",
		Marker: marker, PrincipalA: "a", PrincipalB: "b",
	})
	if d.Proven {
		t.Fatal("want killed")
	}
	if !strings.Contains(d.Reason, "killed") {
		t.Fatalf("want 'killed' in reason, got: %s", d.Reason)
	}
}

// ---------------------------------------------------------------------------
// SQLi
// ---------------------------------------------------------------------------

func TestSQLi_Proven(t *testing.T) {
	ov := map[string]fakeResponse{
		keyOf("POST", "/s", "ctrl"): {status: 200, body: "one"},
		keyOf("POST", "/s", "sqli"): {status: 200, body: "two"},
	}
	v := &SQLiValidator{T: newFakeTransport(ov)}
	d := v.Validate(context.Background(), Candidate{
		Class: "sqli", Method: "POST", URL: "/s",
		Headers: map[string]string{}, Body: "sqli", ControlBody: "ctrl",
		Reproductions: 3,
	})
	if !d.Proven {
		t.Fatalf("want proven, got: %s", d.Reason)
	}
}

func TestSQLi_Killed(t *testing.T) {
	ov := map[string]fakeResponse{
		keyOf("POST", "/s", "ctrl"): {status: 200, body: "marker-x"},
	}
	v := &SQLiValidator{T: newFakeTransport(ov)}
	d := v.Validate(context.Background(), Candidate{
		Class: "sqli", Method: "POST", URL: "/s",
		Headers: map[string]string{}, Body: "sqli", ControlBody: "ctrl",
		Marker: "marker-x",
	})
	if d.Proven {
		t.Fatal("want killed")
	}
	if !strings.Contains(d.Reason, "killed") {
		t.Fatalf("want 'killed' in reason, got: %s", d.Reason)
	}
}

func TestSQLi_LowRepro(t *testing.T) {
	ov := map[string]fakeResponse{
		keyOf("POST", "/s", "ctrl"): {status: 200, body: "one"},
		keyOf("POST", "/s", "sqli"): {status: 200, body: "two"},
	}
	v := &SQLiValidator{T: newFakeTransport(ov)}
	d := v.Validate(context.Background(), Candidate{
		Class: "sqli", Method: "POST", URL: "/s",
		Headers: map[string]string{}, Body: "sqli", ControlBody: "ctrl",
		Reproductions: 1,
	})
	if d.Proven {
		t.Fatal("want not proven (1 repro)")
	}
}

// ---------------------------------------------------------------------------
// AuthZ
// ---------------------------------------------------------------------------

func TestAuthZ_Proven(t *testing.T) {
	marker := "ADMIN"
	ov := map[string]fakeResponse{
		keyOf("GET", "/adm", "authed"): {status: 200, body: "ok"},
		keyOf("GET", "/adm", "anon"):   {status: 200, body: marker},
	}
	v := &AuthZValidator{T: newFakeTransport(ov)}
	d := v.Validate(context.Background(), Candidate{
		Class: "authz", Method: "GET", URL: "/adm",
		Headers: map[string]string{"Authorization": "Bearer a"},
		Body: "anon", ControlBody: "authed", Marker: marker, PrincipalA: "a",
	})
	if !d.Proven {
		t.Fatalf("want proven, got: %s", d.Reason)
	}
}

func TestAuthZ_Killed(t *testing.T) {
	marker := "ADMIN"
	ov := map[string]fakeResponse{
		keyOf("GET", "/adm", "authed"): {status: 200, body: marker},
		keyOf("GET", "/adm", "anon"):   {status: 200, body: marker},
	}
	v := &AuthZValidator{T: newFakeTransport(ov)}
	d := v.Validate(context.Background(), Candidate{
		Class: "authz", Method: "GET", URL: "/adm",
		Headers: map[string]string{"Authorization": "Bearer a"},
		Body: "anon", ControlBody: "authed", Marker: marker, PrincipalA: "a",
	})
	if d.Proven {
		t.Fatal("want killed")
	}
}

// ---------------------------------------------------------------------------
// XSS
// ---------------------------------------------------------------------------

func TestXSS_Proven(t *testing.T) {
	marker := `<script>alert(1)</script>`
	ov := map[string]fakeResponse{
		keyOf("GET", "/q", "clean"): {status: 200, body: "safe"},
		keyOf("GET", "/q", marker):   {status: 200, body: "found " + marker},
	}
	v := &XSSValidator{T: newFakeTransport(ov)}
	d := v.Validate(context.Background(), Candidate{
		Class: "xss", Method: "GET", URL: "/q",
		Headers: map[string]string{}, Body: marker, ControlBody: "clean",
		Marker: marker,
	})
	if !d.Proven {
		t.Fatalf("want proven, got: %s", d.Reason)
	}
}

func TestXSS_Killed(t *testing.T) {
	marker := `<script>alert(1)</script>`
	ov := map[string]fakeResponse{
		keyOf("GET", "/q", "clean"): {status: 200, body: marker},
	}
	v := &XSSValidator{T: newFakeTransport(ov)}
	d := v.Validate(context.Background(), Candidate{
		Class: "xss", Method: "GET", URL: "/q",
		Headers: map[string]string{}, Body: marker, ControlBody: "clean",
		Marker: marker,
	})
	if d.Proven {
		t.Fatal("want killed")
	}
}

// ---------------------------------------------------------------------------
// Dispatch / Registry
// ---------------------------------------------------------------------------

func TestDispatch_Registered(t *testing.T) {
	ft := newFakeTransport(nil)
	Register(&IDORValidator{T: ft})
	Register(&SQLiValidator{T: ft})
	Register(&AuthZValidator{T: ft})
	Register(&XSSValidator{T: ft})

	_, ok := Dispatch(context.Background(), Candidate{Class: "idor", URL: "/x", Marker: "m"})
	if !ok {
		t.Fatal("want ok for idor")
	}
}

func TestDispatch_Unregistered(t *testing.T) {
	_, ok := Dispatch(context.Background(), Candidate{Class: "unknown", URL: "/x"})
	if ok {
		t.Fatal("want !ok for unregistered")
	}
}

// ---------------------------------------------------------------------------
// Transport error
// ---------------------------------------------------------------------------

func TestIDOR_TransportError(t *testing.T) {
	v := &IDORValidator{T: errorTransport{}}
	d := v.Validate(context.Background(), Candidate{Class: "idor", URL: "/x", Marker: "m"})
	if d.Proven {
		t.Fatal("want not proven on error")
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func TestSha256Hex(t *testing.T) {
	want := "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if got := sha256Hex("hello"); got != want {
		t.Errorf("sha256Hex: got %s want %s", got, want)
	}
}

func TestEvidenceDigest(t *testing.T) {
	a := evidenceDigest("x",  "y")
	b := evidenceDigest("x",  "y")
	c := evidenceDigest("x",  "z")
	if a != b {
		t.Fatal("digest not deterministic")
	}
	if a == c {
		t.Fatal("digest collision for different inputs")
	}
}

func TestMustJSON(t *testing.T) {
	s := mustJSON(map[string]string{"k": "v"})
	if !strings.Contains(s, `"k"`) || !strings.Contains(s, `"v"`) {
		t.Fatalf("bad json: %s", s)
	}
}

// ---------------------------------------------------------------------------
// Interface assertions (compile-time)
// ---------------------------------------------------------------------------

var (
	_ Validator = (*IDORValidator)(nil)
	_ Validator = (*SQLiValidator)(nil)
	_ Validator = (*AuthZValidator)(nil)
	_ Validator = (*XSSValidator)(nil)
)
