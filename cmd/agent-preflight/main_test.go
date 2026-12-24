package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestExactPreviewVersionAndHelp(t *testing.T) {
	const wanted = "0.3.0-preview.1"
	if version != wanted {
		t.Fatalf("version %q != %q", version, wanted)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, &stdout, &stderr, nil); code != 0 || stdout.String() != wanted+"\n" || stderr.Len() != 0 {
		t.Fatalf("unexpected --version result: exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := run([]string{"--help"}, &stdout, &stderr, nil); code != 0 || !strings.HasPrefix(stdout.String(), "Agent Preflight "+wanted+"\n") || stderr.Len() != 0 {
		t.Fatalf("unexpected --help result: exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}
