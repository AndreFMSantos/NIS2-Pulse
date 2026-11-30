package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func library(t *testing.T, pinned string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	rows, sums := "# file\turl\tcookies\tlevel\tgroup\ttitle\n", ""
	for _, f := range [][2]string{{"rfc7208.txt", "n"}, {"rfc7489.txt", "n"}, {"page.html", "n"}, {"law.pdf", "manual"}, {"cncs-relatorio-consulta-publica.pdf", "y"}} {
		body := "<html><body>text of " + f[0] + "</body></html>"
		write("files/"+f[0], body)
		rows += f[0] + "\thttps://example.org/" + f[0] + "\t" + f[1] + "\t1\tg\tt\n"
		want := sum(body)
		if pinned != "" {
			want = pinned
		}
		sums += want + "  files/" + f[0] + "\n"
	}
	write("manifest.tsv", rows)
	write("SHA256SUMS", sums)
	return dir
}

func TestBuildFromTheVerifiedLibrary(t *testing.T) {
	srcs, err := build(library(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range srcs {
		got[s.Name] = s.Mode
		if s.Name == "rfc7208.txt" && (s.RFC != 7208 || len(s.SHA256) != 64) {
			t.Errorf("rfc entry = %+v", s)
		}
	}
	for name, mode := range map[string]string{"rfc7208.txt": "bytes", "page.html": "text", "law.pdf": "manual", "cncs-relatorio-consulta-publica.pdf": "manual", "dr-modificacoes-dl-125-2025": "manual"} {
		if got[name] != mode {
			t.Errorf("%s: mode %q, want %q", name, got[name], mode)
		}
	}
	if _, ok := got["rfc7489.txt"]; ok {
		t.Error("a superseded document must not be watched")
	}
}

func TestBuildRefusesACopyThatIsNotTheVerifiedOne(t *testing.T) {
	if _, err := build(library(t, strings.Repeat("0", 64))); err == nil || !strings.Contains(err.Error(), "differs from SHA256SUMS") {
		t.Errorf("err = %v", err)
	}
}
