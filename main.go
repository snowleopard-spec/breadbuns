// Command breadbuns encrypts or decrypts PDF files in a folder using
// Adobe's native, standards-based password protection (ISO 32000-2 AES-256
// Standard Security Handler) — so opening a locked file shows Acrobat's
// usual password prompt, no Adobe software involved in producing it.
package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"breadbuns/internal/pdf"
	"breadbuns/internal/pdfcrypt"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

const version = "1.3"

func main() {
	if err := run(); err != nil {
		if err != errFilesFailed { // already listed in the results
			fmt.Fprintln(os.Stderr, "breadbuns:", err)
		}
		os.Exit(1)
	}
}

// errFilesFailed makes the exit status 1 after a batch in which any file
// failed or was not started.
var errFilesFailed = errors.New("some files failed")

func run() error {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("needs an interactive terminal")
	}
	start, err := os.Getwd()
	if err != nil {
		if start, err = os.UserHomeDir(); err != nil {
			return err
		}
	}

	m := newModel(start)
	p := tea.NewProgram(m, tea.WithAltScreen())
	restoreTerminal = func() { p.ReleaseTerminal() }
	_, err = p.Run()
	// If a signal ended the interface mid-file, let that file finish.
	fileMu.Lock()
	defer fileMu.Unlock()
	if err != nil && !errors.Is(err, tea.ErrInterrupted) {
		return err
	}
	if len(m.results) == 0 {
		fmt.Println("Cancelled. Nothing was changed.")
		return nil
	}
	return printSummary(os.Stdout, m.cwd, m.mode, m.results)
}

// result is what happened to one file.
type result struct {
	name         string // the resulting file, or the source if it failed
	unrestricted bool   // unlocked without needing the password
	warning      string // unlocked, but an integrity check failed
	err          error
	skipped      bool // the batch was stopped before this file
}

func (r result) mark() (string, lipgloss.TerminalColor) {
	switch {
	case r.skipped:
		return "–", crumb
	case r.err != nil:
		return "✗", jam
	case r.warning != "":
		return "!", amber
	}
	return "✓", herb
}

func (r result) detail() string {
	switch {
	case r.skipped:
		return "not started"
	case r.err != nil:
		return r.err.Error()
	case r.warning != "":
		return "unlocked, but " + r.warning
	case r.unrestricted:
		return "restrictions removed, no password needed"
	}
	return ""
}

func tally(results []result) (ok, failed, skipped int) {
	for _, r := range results {
		switch {
		case r.skipped:
			skipped++
		case r.err != nil:
			failed++
		default:
			ok++
		}
	}
	return
}

// processFile locks or unlocks one file. A restriction-only file is unlocked
// with the empty password, whatever password was typed for the others.
func processFile(folder string, md mode, f file, password string) result {
	src := filepath.Join(folder, f.name)
	r := result{name: f.name}
	if md == lock {
		if r.err = encryptFile(src, password); r.err == nil {
			r.name = lockedName(f.name)
		}
		return r
	}
	if f.status == statusRestricted {
		password = ""
	}
	r.warning, r.err = decryptFile(src, password)
	r.unrestricted = r.err == nil && f.status == statusRestricted
	return r
}

// printSummary leaves a record in the terminal after the interface closes.
func printSummary(w io.Writer, folder string, md mode, results []result) error {
	did := "Locked"
	if md == unlock {
		did = "Unlocked"
	}
	ok, failed, skipped := tally(results)
	fmt.Fprintf(w, "%s %s\n", bold(cream, fmt.Sprintf("🍞 %s %d of %s", did, ok, plural(len(results), "PDF"))),
		paint(crumb, "in "+printable(folder)))
	for _, r := range results {
		mark, c := r.mark()
		line := "  " + paint(c, mark) + " " + printable(r.name)
		if d := r.detail(); d != "" {
			line += paint(c, "  "+printable(d))
		}
		fmt.Fprintln(w, line)
	}
	if failed+skipped > 0 {
		return errFilesFailed
	}
	return nil
}

// opensWithoutPassword reports whether an encrypted document accepts the
// empty password, as readers try before prompting.
func opensWithoutPassword(doc *pdf.Document) bool {
	encDict, ok := doc.EncryptDict()
	if !ok {
		return false
	}
	_, _, err := pdfcrypt.Unlock(encDict, trailerID(doc), "")
	return err == nil
}

func isLockedName(name string) bool {
	base := strings.TrimSuffix(name, filepath.Ext(name))
	return strings.HasSuffix(strings.ToLower(base), "_locked")
}

// lockedName is the name of the copy that locking name creates.
func lockedName(name string) string {
	ext := filepath.Ext(name)
	return strings.TrimSuffix(name, ext) + "_locked" + ext
}

func encryptFile(src, password string) error {
	dst := lockedName(src)

	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("reading original: %w", err)
	}

	doc, err := pdf.Parse(data)
	if err != nil {
		return fmt.Errorf("parsing PDF: %w", err)
	}

	fileKey, err := pdfcrypt.GenerateFileKey()
	if err != nil {
		return err
	}
	encDict := pdfcrypt.BuildEncryptDict(password, fileKey)

	out, err := pdf.Write(doc, pdf.WriteOptions{
		Transform:   func(_ pdf.Ref, _ bool, b []byte) ([]byte, error) { return pdfcrypt.EncryptData(fileKey, b) },
		EncryptDict: encDict,
	})
	if err != nil {
		return fmt.Errorf("encrypting: %w", err)
	}
	if err := replaceFile(dst, out); err != nil {
		return fmt.Errorf("writing encrypted copy: %w", err)
	}
	return nil
}

// decryptFile unlocks src in place. A non-empty warning means the file was
// decrypted but its /Perms integrity block did not verify (see
// pdfcrypt.VerifyPerms); err means nothing was changed on disk.
func decryptFile(src, password string) (warning string, err error) {
	doc, err := pdf.Load(src)
	if err != nil {
		return "", fmt.Errorf("parsing PDF: %w", err)
	}

	encDict, ok := doc.EncryptDict()
	if !ok {
		return "", errors.New("file is not encrypted")
	}

	decrypt, warning, err := pdfcrypt.Unlock(encDict, trailerID(doc), password)
	if err != nil {
		return "", err
	}
	// Object streams (used by Acrobat and most modern writers) are
	// encrypted as a whole; the parser needs the key to read their members.
	doc.SetStreamDecryptor(decrypt)

	out, err := pdf.Write(doc, pdf.WriteOptions{Transform: decrypt})
	if err != nil {
		return "", fmt.Errorf("decrypting: %w", err)
	}

	if err := replaceFile(src, out); err != nil {
		return "", fmt.Errorf("writing: %w", err)
	}
	return warning, nil
}

// replaceFile atomically creates or replaces path with data: the bytes go to
// a temporary file in the same folder, are flushed to disk, and only then
// renamed into place, so a failure or interrupt at any point leaves whatever
// was at path intact. An existing file's permissions are kept, and a symlink
// is followed rather than replaced.
func replaceFile(path string, data []byte) (err error) {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	tmp := filepath.Join(filepath.Dir(path), ".breadbuns-"+rand.Text()+".tmp")
	stop := onInterrupt(func() { os.Remove(tmp) })
	defer stop()
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if st, serr := os.Stat(path); serr == nil {
		if err = f.Chmod(st.Mode().Perm()); err != nil {
			return err
		}
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// restoreTerminal undoes the full-screen interface when a signal ends the
// program from onInterrupt.
var restoreTerminal = func() {}

// onInterrupt arranges for cleanup to run if the process is interrupted or
// terminated before stop is called; the process then exits as it would have.
func onInterrupt(cleanup func()) (stop func()) {
	ch := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		var sig os.Signal
		select {
		case sig = <-ch:
		case <-done:
			// A signal that raced with stop must still end the program.
			select {
			case sig = <-ch:
			default:
				return
			}
		}
		cleanup()
		restoreTerminal()
		code := 1
		if n, ok := sig.(syscall.Signal); ok {
			code = 128 + int(n)
		}
		os.Exit(code)
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

// trailerID returns the first element of the trailer's /ID array, which the
// RC4 and AES-128 key derivation mixes in (nil if absent).
func trailerID(doc *pdf.Document) []byte {
	arr, _ := doc.Resolve(doc.Trailer()["ID"]).(pdf.Array)
	if len(arr) == 0 {
		return nil
	}
	s, _ := doc.Resolve(arr[0]).(pdf.String)
	return s.Bytes
}
