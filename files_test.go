package main

import (
	"os"
	"path/filepath"
	"testing"
)

func sampleIn(t *testing.T, name string, mode os.FileMode) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "sample.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func onlyFiles(t *testing.T, dir string, want int) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != want {
		t.Errorf("%d files in folder, want %d: %v", len(ents), want, ents)
	}
}

// A failed encrypt must not destroy a good _locked copy from an earlier run.
func TestFailedEncryptKeepsExistingLockedCopy(t *testing.T) {
	src := filepath.Join(t.TempDir(), "a.pdf")
	os.WriteFile(src, []byte("not a pdf"), 0o644)
	dst := filepath.Join(filepath.Dir(src), "a_locked.pdf")
	os.WriteFile(dst, []byte("earlier good copy"), 0o644)
	if err := encryptFile(src, "pw"); err == nil {
		t.Fatal("expected an error")
	}
	if got, _ := os.ReadFile(dst); string(got) != "earlier good copy" {
		t.Fatalf("earlier locked copy damaged: %q", got)
	}
	onlyFiles(t, filepath.Dir(src), 2)
}

// Unlocking a private file must not make it readable by others.
func TestDecryptKeepsPermissions(t *testing.T) {
	src := sampleIn(t, "a.pdf", 0o600)
	if err := encryptFile(src, "pw"); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(filepath.Dir(src), "a_locked.pdf")
	if err := os.Chmod(locked, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := decryptFile(locked, "pw"); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(locked)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode is now %v", st.Mode().Perm())
	}
	onlyFiles(t, filepath.Dir(src), 2)
}

// Unlocking through a symlink must unlock the real file, not replace the
// link with an unlocked copy.
func TestDecryptThroughSymlink(t *testing.T) {
	src := sampleIn(t, "a.pdf", 0o644)
	if err := encryptFile(src, "pw"); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link.pdf")
	if err := os.Symlink(filepath.Join(filepath.Dir(src), "a_locked.pdf"), link); err != nil {
		t.Fatal(err)
	}
	if _, err := decryptFile(link, "pw"); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link was replaced (%v, %v)", st, err)
	}
}
