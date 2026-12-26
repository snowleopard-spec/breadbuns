// Command breadbuns encrypts or decrypts PDF files in a folder using
// Adobe's native, standards-based password protection (ISO 32000-2 AES-256
// Standard Security Handler) — so opening a locked file shows Acrobat's
// usual password prompt, no Adobe software involved in producing it.
package main

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"breadbuns/internal/browse"
	"breadbuns/internal/pdf"
	"breadbuns/internal/pdfcrypt"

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
// failed.
var errFilesFailed = errors.New("some files failed")

func run() error {
	reader := bufio.NewReader(os.Stdin)

	fmt.Printf("breadbuns %s — PDF locker\n", version)
	fmt.Println()

	start, err := os.Getwd()
	if err != nil {
		start = "."
	}

	var folder string
	for {
		picked, err := browse.Pick(start)
		if err != nil {
			if errors.Is(err, browse.ErrCancelled) {
				fmt.Println("Cancelled.")
				return nil
			}
			return err
		}
		fmt.Printf("Selected folder: %s\n", picked)
		if confirmYesNo(reader, "Use this folder?", true) {
			folder = picked
			break
		}
		start = picked
	}

	mode, err := askMode(reader)
	if err != nil {
		return err
	}
	if mode == "" {
		fmt.Println("Cancelled.")
		return nil
	}

	entries, err := os.ReadDir(folder)
	if err != nil {
		return fmt.Errorf("reading folder: %w", err)
	}

	var candidates []string
	// noPassword marks encrypted files that open without a password and only
	// restrict things like printing; those can be unlocked without asking.
	noPassword := map[string]bool{}
	var unreadable []string
	for _, f := range entries {
		if f.IsDir() || !strings.EqualFold(filepath.Ext(f.Name()), ".pdf") {
			continue
		}
		path := filepath.Join(folder, f.Name())
		doc, err := pdf.Load(path)
		if err != nil {
			unreadable = append(unreadable, f.Name())
			continue
		}
		encrypted := doc.IsEncrypted()
		switch mode {
		case "encrypt":
			if encrypted || isLockedName(f.Name()) {
				continue
			}
			candidates = append(candidates, f.Name())
		case "decrypt":
			if !encrypted {
				continue
			}
			noPassword[f.Name()] = opensWithoutPassword(doc)
			candidates = append(candidates, f.Name())
		}
	}
	sort.Strings(candidates)

	fmt.Println()
	if len(candidates) == 0 {
		fmt.Printf("No files to %s in %s.\n", mode, folder)
		reportUnreadable(unreadable)
		return nil
	}

	fmt.Printf("Found %d file(s) to %s:\n", len(candidates), mode)
	for _, name := range candidates {
		fmt.Println("  -", name)
	}
	reportUnreadable(unreadable)
	fmt.Println()

	if !confirmYesNo(reader, fmt.Sprintf("Proceed with %sing these %d file(s)?", mode, len(candidates)), true) {
		fmt.Println("Cancelled.")
		return nil
	}

	needPassword := false
	for _, name := range candidates {
		needPassword = needPassword || !noPassword[name]
	}
	var password string
	if needPassword {
		password, err = askPassword(mode == "encrypt")
		if err != nil {
			return err
		}
		if password == "" {
			fmt.Println("Cancelled.")
			return nil
		}
	}

	return processFiles(folder, mode, candidates, password, noPassword)
}

// processFiles encrypts or decrypts the named files and prints the results.
// Files marked in noPassword are decrypted with the empty password.
func processFiles(folder, mode string, candidates []string, password string, noPassword map[string]bool) error {
	var succeeded, unrestricted, failed, warnings []string
	for _, name := range candidates {
		src := filepath.Join(folder, name)
		var procErr error
		if mode == "encrypt" {
			procErr = encryptFile(src, password)
		} else {
			var warn string
			pw := password
			if noPassword[name] {
				pw = ""
			}
			warn, procErr = decryptFile(src, pw)
			if procErr == nil && noPassword[name] {
				unrestricted = append(unrestricted, name)
			}
			if warn != "" {
				warnings = append(warnings, fmt.Sprintf("%s (%s)", name, warn))
			}
		}
		if procErr != nil {
			failed = append(failed, fmt.Sprintf("%s (%v)", name, procErr))
		} else {
			succeeded = append(succeeded, resultName(name, mode))
		}
	}

	fmt.Println()
	fmt.Printf("Done: %d succeeded, %d failed.\n", len(succeeded), len(failed))
	if len(succeeded) > 0 {
		fmt.Println("\nSucceeded:")
		for _, n := range succeeded {
			fmt.Println("  -", n)
		}
	}
	if len(unrestricted) > 0 {
		fmt.Println("\nUnlocked without a password (these already opened without one; their restrictions were removed):")
		for _, n := range unrestricted {
			fmt.Println("  -", n)
		}
	}
	if len(failed) > 0 {
		fmt.Println("\nFailed:")
		for _, n := range failed {
			fmt.Println("  -", n)
		}
	}
	if len(warnings) > 0 {
		fmt.Println("\nWarnings (file decrypted, but its encryption dictionary did not pass the integrity check):")
		for _, n := range warnings {
			fmt.Println("  -", n)
		}
	}
	if len(failed) > 0 {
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

func resultName(original, mode string) string {
	if mode != "encrypt" {
		return original
	}
	ext := filepath.Ext(original)
	base := strings.TrimSuffix(original, ext)
	return base + "_locked" + ext
}

func reportUnreadable(unreadable []string) {
	if len(unreadable) == 0 {
		return
	}
	fmt.Printf("(%d PDF file(s) could not be read and were skipped: %s)\n", len(unreadable), strings.Join(unreadable, ", "))
}

func askMode(reader *bufio.Reader) (string, error) {
	for {
		fmt.Println("What would you like to do?")
		fmt.Println("  1) Encrypt PDFs (lock with a password)")
		fmt.Println("  2) Decrypt PDFs (remove a password)")
		fmt.Println("  q) Quit")
		fmt.Print("> ")
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		switch strings.TrimSpace(line) {
		case "1":
			return "encrypt", nil
		case "2":
			return "decrypt", nil
		case "q", "Q":
			return "", nil
		}
		fmt.Println("Please enter 1, 2, or q.")
	}
}

func confirmYesNo(reader *bufio.Reader, prompt string, def bool) bool {
	suffix := "[Y/n]"
	if !def {
		suffix = "[y/N]"
	}
	for {
		fmt.Printf("%s %s ", prompt, suffix)
		line, err := reader.ReadString('\n')
		if err != nil {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "":
			return def
		case "y", "yes":
			return true
		case "n", "no":
			return false
		}
		fmt.Println("Please answer y or n.")
	}
}

func askPassword(confirm bool) (string, error) {
	fmt.Print("Password: ")
	pw1, err := readPassword()
	if err != nil {
		return "", err
	}
	fmt.Println()
	if pw1 == "" {
		return "", nil
	}
	if confirm {
		fmt.Print("Confirm password: ")
		pw2, err := readPassword()
		if err != nil {
			return "", err
		}
		fmt.Println()
		if pw1 != pw2 {
			return "", errors.New("passwords did not match; please run again")
		}
	}
	return pw1, nil
}

func readPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	// ReadPassword turns echo off; Ctrl-C at the prompt would otherwise exit
	// with the terminal still in that state.
	if state, err := term.GetState(fd); err == nil {
		defer onInterrupt(func() { term.Restore(fd, state) })()
	}
	b, err := term.ReadPassword(fd)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func encryptFile(src, password string) error {
	ext := filepath.Ext(src)
	base := strings.TrimSuffix(src, ext)
	dst := base + "_locked" + ext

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
