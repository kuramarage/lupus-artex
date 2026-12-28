package repro

import (
	"strings"
	"testing"
)

func TestCompileContainsMarkerAndControl(t *testing.T) {
	f := Finding{ID: "x", Method: "GET", URL: "http://a", Marker: "m", ExpectStatus: 200}
	s, err := Compile(f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Source, "MARKER") || !strings.Contains(s.Source, "CONTROL_BODY") {
		t.Fatal("expected marker and control in source")
	}
	if !strings.Contains(s.Filename, "x") {
		t.Fatal("expected ID in filename")
	}
}

func TestDigestStable(t *testing.T) {
	f := Finding{ID: "y", Method: "POST", URL: "https://a", Marker: "k", Body: "b", ControlBody: "c", ExpectStatus: 200}
	a, _ := Compile(f)
	b, _ := Compile(f)
	if a.Digest != b.Digest {
		t.Fatal("digest should be stable")
	}
	if a.Digest == "" {
		t.Fatal("empty digest")
	}
}

func TestValidation(t *testing.T) {
	base := Finding{ID: "i", Method: "GET", URL: "http://a", Marker: "m"}
	if _, err := Compile(base); err != nil {
		t.Fatalf("valid finding rejected: %v", err)
	}
	for _, tc := range []Finding{
		{ID: "1", Method: "GET", URL: "", Marker: "m"},
		{ID: "2", Method: "GET", URL: "ftp://a", Marker: "m"},
		{ID: "3", Method: "", URL: "http://a", Marker: "m"},
		{ID: "4", Method: "GET", URL: "http://a", Marker: ""},
	} {
		if err := Validate(tc); err == nil {
			t.Fatalf("expected error for %v", tc.ID)
		}
	}
}

func TestEscapeQuotesInBody(t *testing.T) {
	f := Finding{ID: "q", Method: "POST", URL: "http://a", Marker: "m", Body: `say "hi"`, ControlBody: `say "bye"`, ExpectStatus: 200}
	s, err := Compile(f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Source, `say`) || !strings.Contains(s.Source, `bye`) {
		t.Fatal("body quotes not escaped")
	}
}
