//go:build e2e && (linux || darwin)

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func jsonInto(b []byte, v any) error { return json.Unmarshal(b, v) }
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func have(name string) bool { _, err := exec.LookPath(name); return err == nil }
func mode(path string) os.FileMode {
	i, err := os.Lstat(path)
	if err != nil {
		return 0
	}
	return i.Mode().Perm()
}

// golden compares human text against e2e/testdata; timestamps are normalised by scrub.
func (t *T) golden(name, got string) {
	want, err := os.ReadFile(filepath.Join(repo, "e2e/testdata", name))
	if err != nil {
		t.errorf("missing golden %s; actual output:\n%s", name, scrub(got))
		return
	}
	t.check(scrub(got) == string(want), "text differs from e2e/testdata/%s; got:\n%s", name, scrub(got))
}

// Fake credentials are assembled at run time so no scanner-shaped literal is committed.
func fakeSecrets() map[string]string {
	return map[string]string{
		"aws":     "AK" + "IA" + strings.Repeat("Z9", 8),
		"github":  "gh" + "p_" + strings.Repeat("aB3", 12),
		"pat":     "github" + "_pat_" + strings.Repeat("x1", 15),
		"key":     "-----BEGIN RSA PRIVATE" + " KEY-----\nTUlJRkFLRQ==\n-----END RSA PRIVATE" + " KEY-----",
		"bearer":  "Bearer " + strings.Repeat("tok7", 6),
		"assign":  "password=" + "hunter2-" + "fake",
		"cut-key": "-----BEGIN PRIVATE" + " KEY-----\nQUJDREVGRw",
	}
}
