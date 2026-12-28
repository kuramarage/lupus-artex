package repro

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

type Finding struct {
	ID          string
	Class       string
	Method      string
	URL         string
	Headers     map[string]string
	Body        string
	ControlBody string
	Marker      string
	ExpectStatus int
}

type Script struct {
	Filename string
	Source   string
	Digest   string
}

var errMissingField = fmt.Errorf("missing required field")

func isHTTP(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func Validate(f Finding) error {
	if f.URL == "" {
		return fmt.Errorf("finding %s: %w", f.ID, errMissingField)
	}
	if !isHTTP(f.URL) {
		return fmt.Errorf("finding %s: url must be http or https", f.ID)
	}
	if f.Method == "" {
		return fmt.Errorf("finding %s: %w", f.ID, errMissingField)
	}
	if f.Marker == "" {
		return fmt.Errorf("finding %s: %w", f.ID, errMissingField)
	}
	return nil
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func buildHeaders(h map[string]string) string {
	if len(h) == 0 {
		return "{}"
	}
	var sb strings.Builder
	sb.WriteByte('{')
	first := true
	for k, v := range h {
		if !first {
			sb.WriteByte(',')
		}
		first = false
		sb.WriteString(quote(k))
		sb.WriteString(": ")
		sb.WriteString(quote(v))
	}
	sb.WriteByte('}')
	return sb.String()
}

func Compile(f Finding) (Script, error) {
	if err := Validate(f); err != nil {
		return Script{}, err
	}

	urlQ := quote(f.URL)
	methodQ := quote(f.Method)
	markerQ := quote(f.Marker)
	bodyQ := quote(f.Body)
	controlBodyQ := quote(f.ControlBody)
	expectQ := fmt.Sprintf("%d", f.ExpectStatus)
	headersQ := buildHeaders(f.Headers)

	var sb strings.Builder
	sb.WriteString("import json, urllib.request, urllib.error\n")
	sb.WriteString("URL=")
	sb.WriteString(urlQ)
	sb.WriteString("\n")
	sb.WriteString("METHOD=")
	sb.WriteString(methodQ)
	sb.WriteString("\n")
	sb.WriteString("MARKER=")
	sb.WriteString(markerQ)
	sb.WriteString("\n")
	sb.WriteString("EXPECT_STATUS=")
	sb.WriteString(expectQ)
	sb.WriteString("\n")
	sb.WriteString("HEADERS=")
	sb.WriteString(headersQ)
	sb.WriteString("\n")
	sb.WriteString("BODY=")
	sb.WriteString(bodyQ)
	sb.WriteString("\n")
	sb.WriteString("CONTROL_BODY=")
	sb.WriteString(controlBodyQ)
	sb.WriteString("\n")
	sb.WriteString("\n")
	sb.WriteString("def run(method, body):\n")
	sb.WriteString("    req = urllib.request.Request(URL, data=body.encode() if body is not None else None,\n")
	sb.WriteString("                                 method=method, headers=HEADERS)\n")
	sb.WriteString("    try:\n")
	sb.WriteString("        resp = urllib.request.urlopen(req, timeout=30)\n")
	sb.WriteString("        text = resp.read().decode('utf-8', 'replace')\n")
	sb.WriteString("        status = resp.status\n")
	sb.WriteString("    except urllib.error.HTTPError as e:\n")
	sb.WriteString("        text = e.read().decode('utf-8', 'replace')\n")
	sb.WriteString("        status = e.code\n")
	sb.WriteString("    except Exception as e:\n")
	sb.WriteString("        text = str(e)\n")
	sb.WriteString("        status = 0\n")
	sb.WriteString("    found = MARKER in text if text else False\n")
	sb.WriteString("    return status, found\n")
	sb.WriteString("\n")
	sb.WriteString("test_status, marker_in_test = run(METHOD, BODY)\n")
	sb.WriteString("control_status, marker_in_control = run(METHOD, CONTROL_BODY)\n")
	sb.WriteString("verdict = 'VALID' if marker_in_test and not marker_in_control else 'INVALID'\n")
	sb.WriteString("out = {\n")
	sb.WriteString("    'test_status': test_status,\n")
	sb.WriteString("    'control_status': control_status,\n")
	sb.WriteString("    'marker_in_test': marker_in_test,\n")
	sb.WriteString("    'marker_in_control': marker_in_control,\n")
	sb.WriteString("    'verdict': verdict,\n")
	sb.WriteString("}\n")
	sb.WriteString("print(json.dumps(out))\n")
	sb.WriteString("import sys\n")
	sb.WriteString("sys.exit(0 if verdict == 'VALID' else 1)\n")

	source := sb.String()
	sum := sha256.Sum256([]byte(source))
	filename := "repro_" + strings.ToLower(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(f.ID, "_")) + ".py"
	if filename == ".py" {
		filename = "repro.py"
	}
	return Script{Filename: filename, Source: source, Digest: hex.EncodeToString(sum[:])}, nil
}
