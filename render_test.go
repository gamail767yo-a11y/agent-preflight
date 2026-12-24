package preflight

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func renderString(t *testing.T, status Status, reason string, format string) string {
	t.Helper()
	var out bytes.Buffer
	if err := Render(&out, Result{Status: status, Reason: reason, Port: 3300}, format); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func renderObject(t *testing.T, status Status, reason string) map[string]any {
	t.Helper()
	var result map[string]any
	if err := json.Unmarshal([]byte(renderString(t, status, reason, "json")), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestRenderJSONHasOnlyDeclaredSafeFields(t *testing.T) {
	value := renderObject(t, StatusMatch, "same_worktree")
	for _, name := range []string{"schema_version", "status", "reason", "endpoint"} {
		if _, ok := value[name]; !ok {
			t.Errorf("missing %s", name)
		}
	}
	wantFields := 4
	if passiveReportScope != "" {
		wantFields++
		if value["evidence_scope"] != passiveReportScope {
			t.Fatalf("missing explicit preview scope: %#v", value)
		}
	}
	if len(value) != wantFields || value["schema_version"] != float64(1) {
		t.Fatalf("unexpected schema: %#v", value)
	}
}

func TestRenderJSONUsesLoopbackAndExactPort(t *testing.T) {
	value := renderObject(t, StatusMatch, "same_worktree")
	if value["endpoint"] != "127.0.0.1:3300" {
		t.Fatal(value)
	}
}

func TestRenderJSONUsesTypedSameWorktreeStatus(t *testing.T) {
	value := renderObject(t, StatusMatch, "same_worktree")
	if value["status"] != string(StatusMatch) || value["reason"] != "same_worktree" {
		t.Fatal(value)
	}
}

func TestRenderDifferentStatusIsNotAWorktreeName(t *testing.T) {
	value := renderObject(t, StatusDifferent, "different_worktree")
	if value["status"] != string(StatusDifferent) || value["reason"] != "different_worktree" {
		t.Fatal(value)
	}
}

func TestRenderNoListenerRemainsUnknownNotFreeOrMatched(t *testing.T) {
	value := renderObject(t, StatusUnknown, "no_listener")
	if value["status"] != string(StatusUnknown) || value["reason"] != "no_listener" {
		t.Fatal(value)
	}
	text := renderString(t, StatusUnknown, "no_listener", "text")
	if strings.Contains(text, "Same worktree") || !strings.Contains(text, "No working-tree match can be confirmed") {
		t.Fatal(text)
	}
}

func TestRenderEveryUnknownReasonInTheConcreteAllowlist(t *testing.T) {
	for _, reason := range []string{"invalid_input", "project_unknown", "listener_scope_unknown", "listener_ambiguous", "listener_owner_unknown", "listener_cwd_unknown", "listener_worktree_unknown", "listener_changed", "unsupported_platform"} {
		t.Run(reason, func(t *testing.T) {
			value := renderObject(t, StatusUnknown, reason)
			if value["reason"] != reason || value["status"] != string(StatusUnknown) {
				t.Fatal(value)
			}
		})
	}
}

func TestRenderUnknownReasonNeverElevatesAuthority(t *testing.T) {
	for _, reason := range []string{"same_worktree", "different_worktree"} {
		value := renderObject(t, StatusUnknown, reason)
		if value["status"] != string(StatusUnknown) || value["reason"] != "listener_scope_unknown" {
			t.Fatal(value)
		}
	}
}

func TestRenderUnexpectedStatusFallsBackSafely(t *testing.T) {
	value := renderObject(t, Status("UNRECOGNIZED_STATUS_CANARY"), "same_worktree")
	if value["status"] != string(StatusUnknown) || value["reason"] != "listener_scope_unknown" {
		t.Fatal(value)
	}
}

func TestRenderRedactsRawReasonAcrossAllFormats(t *testing.T) {
	raw := "PRIVATE /home/someone/proj refs/heads/do-not-copy PID 875 \x1b[31m https://example.invalid <b>private</b>"
	for _, format := range []string{"text", "json", "html"} {
		out := renderString(t, StatusUnknown, raw, format)
		for _, forbidden := range []string{"PRIVATE", "/home/", "do-not-copy", "875", "\x1b", "example.invalid", "<b>private</b>"} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("%s exposed %q", format, forbidden)
			}
		}
	}
}

func TestRenderSuppressesRawConfidentReasonAlso(t *testing.T) {
	out := renderString(t, StatusMatch, "PRIVATE_MATCH_PATH /abc", "json")
	if strings.Contains(out, "PRIVATE") || strings.Contains(out, "/abc") {
		t.Fatal(out)
	}
}

func TestRenderHTMLHasOfflineSecurityAndNoExternalResources(t *testing.T) {
	out := renderString(t, StatusMatch, "same_worktree", "html")
	for _, needle := range []string{"<!doctype html>", "<html lang=\"en\">", "default-src 'none'", "<meta name=\"viewport\"", "<main>"} {
		if !strings.Contains(out, needle) {
			t.Errorf("HTML lacks %q", needle)
		}
	}
	for _, needle := range []string{"https://", "http://", "<script", "<iframe", "src=", "href="} {
		if strings.Contains(out, needle) {
			t.Errorf("unexpected resource %q", needle)
		}
	}
}

func TestRenderHTMLUsesExplicitAccessibleDifferentVerdict(t *testing.T) {
	out := renderString(t, StatusDifferent, "different_worktree", "html")
	if !strings.Contains(out, "<h2 id=\"verdict\">Different worktree</h2>") ||
		!strings.Contains(out, "class=\"marker different\"") || !strings.Contains(out, "127.0.0.1:3300") {
		t.Fatal(out)
	}
}

func TestRenderHTMLDistinguishesUnknownFromDifferent(t *testing.T) {
	out := renderString(t, StatusUnknown, "listener_owner_unknown", "html")
	if !strings.Contains(out, "<h2 id=\"verdict\">Unknown</h2>") ||
		!strings.Contains(out, "class=\"marker unknown\"") || strings.Contains(out, "marker different") {
		t.Fatal(out)
	}
}

func TestRenderTextDisclaimsHTTPHealthIdentityAndChanges(t *testing.T) {
	out := renderString(t, StatusMatch, "same_worktree", "text")
	for _, needle := range []string{"point-in-time", "not an HTTP health check", "No request was sent", "no process was started, stopped, or changed"} {
		if !strings.Contains(out, needle) {
			t.Errorf("text lacks %q", needle)
		}
	}
}

func TestRenderTextExplainsWhyEvidenceMayChange(t *testing.T) {
	out := renderString(t, StatusUnknown, "listener_changed", "text")
	if !strings.Contains(out, "evidence changed during collection") {
		t.Fatal(out)
	}
}

func TestRenderOutputIsDeterministicAcrossFormats(t *testing.T) {
	for _, format := range []string{"text", "json", "html"} {
		first := renderString(t, StatusDifferent, "different_worktree", format)
		second := renderString(t, StatusDifferent, "different_worktree", format)
		if first != second {
			t.Errorf("%s is nondeterministic", format)
		}
	}
}

func TestRenderPortAtValidBoundaries(t *testing.T) {
	for _, port := range []int{1, 65535} {
		var out bytes.Buffer
		if err := Render(&out, Result{Status: StatusUnknown, Port: port}, "json"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "127.0.0.1:") {
			t.Fatal(out.String())
		}
	}
}

func TestRenderRefusesInvalidPortWithoutWriting(t *testing.T) {
	for _, port := range []int{-1, 0, 65536} {
		var out bytes.Buffer
		if err := Render(&out, Result{Status: StatusMatch, Port: port}, "json"); err == nil || out.Len() != 0 {
			t.Fatal(port, out.String())
		}
	}
}

func TestRenderRefusesUnknownOutputWithoutEcho(t *testing.T) {
	var out bytes.Buffer
	err := Render(&out, Result{Status: StatusMatch, Port: 8080}, "/secret/format")
	if err == nil || strings.Contains(err.Error(), "/secret/format") || out.Len() != 0 {
		t.Fatal(err, out.String())
	}
}

func TestRenderRefusesMissingWriter(t *testing.T) {
	if err := Render(nil, Result{Status: StatusMatch, Port: 8080}, "html"); err == nil {
		t.Fatal("missing error")
	}
}

type failingReportWriter struct{}

func (failingReportWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestRenderPropagatesErrorsFromOutputWriter(t *testing.T) {
	for _, format := range []string{"json", "html", "text"} {
		if err := Render(failingReportWriter{}, Result{Status: StatusMatch, Port: 8080}, format); err == nil {
			t.Fatal(format)
		}
	}
}

func TestRenderExposesNoProcessOrPathFieldsInJSON(t *testing.T) {
	value := renderObject(t, StatusMatch, "same_worktree")
	for _, name := range []string{"pid", "process", "cwd", "path", "repository", "branch", "hostname", "timestamp"} {
		if _, ok := value[name]; ok {
			t.Fatal("private field", name)
		}
	}
}

func TestRenderUsesBracketedExplicitIPv6Endpoint(t *testing.T) {
	var stdout bytes.Buffer
	err := Render(&stdout, Result{Port: 4100, Address: "::1", Status: StatusMatch}, "json")
	if err != nil || !strings.Contains(stdout.String(), "[::1]:4100") {
		t.Fatalf("expected explicit IPv6 in JSON: %v %s", err, &stdout)
	}
}

func TestRenderRejectsArbitraryNonLoopbackAddress(t *testing.T) {
	var stdout bytes.Buffer
	err := Render(&stdout, Result{Port: 4100, Address: "arbitrary-name.invalid", Status: StatusMatch}, "html")
	if err == nil || stdout.Len() != 0 {
		t.Fatalf("unguarded report endpoint")
	}
}

func TestRenderBSDSpecificReasonRequiresDarwinPreview(t *testing.T) {
	value := renderObject(t, StatusUnknown, "bsd_listener_not_observed")
	want := "listener_scope_unknown"
	if passiveReportScope != "" {
		want = "bsd_listener_not_observed"
	}
	if value["reason"] != want || value["status"] != string(StatusUnknown) {
		t.Fatal(value)
	}
}
