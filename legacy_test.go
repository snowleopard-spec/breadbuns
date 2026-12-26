package main

import (
	"crypto/sha256"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"

	"breadbuns/internal/pdf"
)

// TestDecryptLegacyEncryption has qpdf encrypt testdata/sample.pdf with each
// pre-AES-256 revision of the Standard handler, unlocks the result with
// breadbuns using the user password and (separately) the owner password,
// and checks every stream matches qpdf's own decryption byte for byte.
func TestDecryptLegacyEncryption(t *testing.T) {
	qpdfPath, err := exec.LookPath("qpdf")
	if err != nil {
		t.Skip("qpdf not installed; legacy fixtures are generated with it")
	}
	sample := filepath.Join("testdata", "sample.pdf")

	cases := []struct {
		name string
		args []string // qpdf --encrypt arguments after the passwords
		r    int64
	}{
		{"rc4-40-R2", []string{"40"}, 2},
		{"rc4-128-R3", []string{"128", "--use-aes=n"}, 3},
		{"rc4-128-R4", []string{"128", "--use-aes=n", "--force-V4"}, 4},
		{"aes-128-R4", []string{"128", "--use-aes=y"}, 4},
		{"aes-128-R4-objstm-clearmeta", []string{"128", "--use-aes=y", "--cleartext-metadata"}, 4},
	}
	for _, tc := range cases {
		for _, who := range []string{"user", "owner"} {
			t.Run(tc.name+"/"+who, func(t *testing.T) {
				dir := t.TempDir()
				enc := filepath.Join(dir, "enc.pdf")
				args := append([]string{"--allow-weak-crypto", "--encrypt", "upw", "opw"}, tc.args...)
				args = append(args, "--", sample, enc)
				if tc.name == "aes-128-R4-objstm-clearmeta" {
					args = append([]string{"--object-streams=generate"}, args...)
				}
				if out, err := exec.Command(qpdfPath, args...).CombinedOutput(); err != nil {
					t.Fatalf("qpdf encrypt: %v\n%s", err, out)
				}
				encDoc, err := pdf.Load(enc)
				if err != nil {
					t.Fatal(err)
				}
				ed, _ := encDoc.EncryptDict()
				if r, _ := ed["R"].(int64); r != tc.r {
					t.Fatalf("fixture has R=%d, want %d", r, tc.r)
				}

				ref := filepath.Join(dir, "ref.pdf")
				if out, err := exec.Command(qpdfPath, "--password=upw", "--decrypt",
					"--object-streams=disable", "--stream-data=preserve", enc, ref).CombinedOutput(); err != nil {
					t.Fatalf("qpdf decrypt: %v\n%s", err, out)
				}

				if _, err := decryptFile(enc, "wrong"); err == nil {
					t.Fatalf("wrong password accepted")
				}
				pw := "upw"
				if who == "owner" {
					pw = "opw"
				}
				if _, err := decryptFile(enc, pw); err != nil {
					t.Fatalf("decryptFile: %v", err)
				}
				if out, err := exec.Command(qpdfPath, "--check", enc).CombinedOutput(); err != nil {
					t.Fatalf("qpdf --check on unlocked file: %v\n%s", err, out)
				}
				got, want := streamHashes(t, enc), streamHashes(t, ref)
				if len(got) != len(want) {
					t.Fatalf("%d streams, want %d", len(got), len(want))
				}
				for i := range got {
					if got[i] != want[i] {
						t.Fatalf("stream contents differ from qpdf's decryption")
					}
				}
			})
		}
	}
}

// streamHashes returns the sorted SHA-256 of every non-structural stream's
// raw data in a PDF.
func streamHashes(t *testing.T, path string) []string {
	t.Helper()
	doc, err := pdf.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if doc.IsEncrypted() {
		t.Fatalf("%s is still encrypted", filepath.Base(path))
	}
	var out []string
	for _, n := range doc.AllObjects() {
		if s, ok := doc.Resolve(pdf.Ref{Num: n}).(*pdf.Stream); ok {
			h := sha256.Sum256(s.Data)
			out = append(out, string(h[:]))
		}
	}
	sort.Strings(out)
	return out
}

// V5/R5 (Acrobat 9, Extension Level 3) hashes passwords with plain SHA-256.
func TestDecryptR5(t *testing.T) {
	qpdfPath, err := exec.LookPath("qpdf")
	if err != nil {
		t.Skip("qpdf not installed; the R5 fixture is generated with it")
	}
	for _, pw := range []string{"upw", "opw"} {
		enc := filepath.Join(t.TempDir(), "r5.pdf")
		if out, err := exec.Command(qpdfPath, "--allow-weak-crypto", "--encrypt", "upw", "opw", "256", "--force-R5", "--",
			filepath.Join("testdata", "sample.pdf"), enc).CombinedOutput(); err != nil {
			t.Fatalf("qpdf encrypt: %v\n%s", err, out)
		}
		if _, err := decryptFile(enc, "wrong"); err == nil {
			t.Fatal("wrong password accepted")
		}
		if warn, err := decryptFile(enc, pw); err != nil || warn != "" {
			t.Fatalf("%s: %q %v", pw, warn, err)
		}
		if out, err := exec.Command(qpdfPath, "--check", enc).CombinedOutput(); err != nil {
			t.Fatalf("qpdf --check: %v\n%s", err, out)
		}
	}
}
