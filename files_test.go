package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"breadbuns/internal/pdf"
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

// A batch mixing a restriction-only file with one that needs a password: the
// first unlocks by itself, the second still depends on the password given.
func TestRestrictionOnlyFileNeedsNoPassword(t *testing.T) {
	qpdfPath, err := exec.LookPath("qpdf")
	if err != nil {
		t.Skip("qpdf not installed; the fixtures are generated with it")
	}
	for _, bits := range []string{"128", "256"} {
		dir := t.TempDir()
		noPassword := map[string]bool{}
		for name, userPw := range map[string]string{"free.pdf": "", "locked.pdf": "upw"} {
			p := filepath.Join(dir, name)
			if out, err := exec.Command(qpdfPath, "--allow-weak-crypto", "--encrypt", userPw, "opw", bits, "--print=none", "--",
				filepath.Join("testdata", "sample.pdf"), p).CombinedOutput(); err != nil {
				t.Fatalf("qpdf encrypt: %v\n%s", err, out)
			}
			doc, err := pdf.Load(p)
			if err != nil {
				t.Fatal(err)
			}
			noPassword[name] = opensWithoutPassword(doc)
		}
		if !noPassword["free.pdf"] || noPassword["locked.pdf"] {
			t.Fatalf("%s: wrong detection: %v", bits, noPassword)
		}
		encrypted := func(name string) bool {
			doc, err := pdf.Load(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			return doc.IsEncrypted()
		}
		process := func(name, password string) result {
			p := filepath.Join(dir, name)
			return processFile(dir, unlock, file{name: name, status: fileStatus(p)}, password)
		}
		free, locked := process("free.pdf", "wrong"), process("locked.pdf", "wrong")
		if free.err != nil || !free.unrestricted || locked.err == nil {
			t.Fatalf("%s: got %+v and %+v", bits, free, locked)
		}
		// Any failure in the batch must be reported to main for the exit status.
		if err := printSummary(io.Discard, dir, unlock, []result{free, locked}); err != errFilesFailed {
			t.Fatalf("%s: got %v, want errFilesFailed", bits, err)
		}
		if encrypted("free.pdf") || !encrypted("locked.pdf") {
			t.Fatalf("%s: want only free.pdf unlocked", bits)
		}
		if r := process("locked.pdf", "upw"); r.err != nil {
			t.Fatalf("%s: %v", bits, r.err)
		}
		if encrypted("locked.pdf") {
			t.Fatalf("%s: locked.pdf not unlocked with its password", bits)
		}
	}
}
