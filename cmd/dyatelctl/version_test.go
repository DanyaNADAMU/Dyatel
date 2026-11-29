package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"version"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("version: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "dyatelctl ") {
		t.Fatalf("unexpected version output %q", buf.String())
	}

	buf.Reset()
	rootCmd.SetArgs([]string{"version", "--json"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("version --json: %v", err)
	}
	var out struct{ Version, OS, Arch string }
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("json version output %q: %v", buf.String(), err)
	}
	if out.Version == "" || out.OS == "" || out.Arch == "" {
		t.Fatalf("incomplete version json: %+v", out)
	}
	rootCmd.SetArgs(nil)
}
