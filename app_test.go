package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"breadbuns/internal/pdf"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// send delivers msg and then everything it sets off, except animation ticks.
func send(m *model, msg tea.Msg) {
	_, cmd := m.Update(msg)
	runCmd(m, cmd)
}

func runCmd(m *model, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch msg := cmd().(type) {
	case tea.BatchMsg:
		for _, c := range msg {
			runCmd(m, c)
		}
	case tickMsg, tea.QuitMsg, nil:
	default:
		send(m, msg)
	}
}

func press(m *model, keys ...string) {
	special := map[string]tea.KeyType{"enter": tea.KeyEnter, "esc": tea.KeyEsc, "tab": tea.KeyTab,
		"down": tea.KeyDown, "backspace": tea.KeyBackspace, "ctrl+c": tea.KeyCtrlC}
	for _, k := range keys {
		if t, ok := special[k]; ok {
			send(m, tea.KeyMsg{Type: t})
		} else {
			send(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)})
		}
	}
}

func folderWith(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, fixture := range files {
		data := []byte("not a pdf")
		if fixture != "" {
			var err error
			if data, err = os.ReadFile(filepath.Join("testdata", fixture)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func isEncrypted(t *testing.T, path string) bool {
	t.Helper()
	doc, err := pdf.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return doc.IsEncrypted()
}

func TestLockOnlyTickedFiles(t *testing.T) {
	dir := folderWith(t, map[string]string{"a.pdf": "sample.pdf", "b.pdf": "sample.pdf",
		"c.pdf": "acrobat_aes256.pdf", "d.pdf": "", "e_locked.pdf": "sample.pdf"})
	m := newModel(dir)
	press(m, "enter") // use this folder
	want := []status{statusOpen, statusOpen, statusLocked, statusUnreadable, statusNamed}
	for i, f := range m.files {
		if f.status != want[i] {
			t.Errorf("%s: status %v, want %v", f.name, f.status, want[i])
		}
	}
	press(m, "down", " ", "enter") // untick b.pdf
	press(m, "pw", "enter", "different", "enter")
	if m.screen != screenPassword || !strings.Contains(m.View(), "did not match") {
		t.Fatalf("a mismatch must ask again:\n%s", m.View())
	}
	press(m, "q w,", "enter", "q w,")
	if strings.Contains(m.View(), "q w,") {
		t.Fatal("the password is visible")
	}
	press(m, "enter")
	if m.running || len(m.results) != 1 || m.results[0].err != nil {
		t.Fatalf("results: %+v", m.results)
	}
	if len(m.fields[0]) != 0 {
		t.Error("password kept after the batch")
	}
	if _, err := os.Stat(filepath.Join(dir, "b_locked.pdf")); err == nil {
		t.Error("b.pdf was locked although it was unticked")
	}
	if _, err := decryptFile(filepath.Join(dir, "a_locked.pdf"), "q w,"); err != nil {
		t.Errorf("the typed password does not open the file: %v", err)
	}
}

func TestUnlockStartsWhenNothingToLock(t *testing.T) {
	dir := folderWith(t, map[string]string{"c.pdf": "acrobat_aes256.pdf"})
	m := newModel(dir)
	press(m, "enter")
	if m.mode != unlock {
		t.Fatal("want unlock mode")
	}
	press(m, "enter", "enter")
	if m.screen != screenPassword {
		t.Fatal("an empty password must not start the batch")
	}
	press(m, "wrong", "enter")
	if m.results[0].err == nil || !isEncrypted(t, filepath.Join(dir, "c.pdf")) {
		t.Fatal("a wrong password must fail and leave the file alone")
	}
	m = newModel(dir)
	press(m, "enter", "enter", "claude\n", "enter") // as pasted with a newline
	if m.results[0].err != nil || isEncrypted(t, filepath.Join(dir, "c.pdf")) {
		t.Fatalf("not unlocked: %+v", m.results)
	}
}

// Unlocking has no undo, so leaning on enter must not unlock files that need
// no password.
func TestRestrictedFilesNeedDeliberateKey(t *testing.T) {
	dir := folderWith(t, map[string]string{"a.pdf": "sample.pdf"})
	if err := encryptFile(filepath.Join(dir, "a.pdf"), ""); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, "a.pdf"))
	m := newModel(dir)
	press(m, "enter", "enter", "enter", "enter")
	if m.screen != screenPassword || m.files[0].status != statusRestricted {
		t.Fatalf("screen %v, files %+v", m.screen, m.files)
	}
	press(m, "y")
	if len(m.results) != 1 || !m.results[0].unrestricted {
		t.Fatalf("results: %+v", m.results)
	}
}

func TestCtrlCFinishesCurrentFileThenStops(t *testing.T) {
	dir := folderWith(t, map[string]string{"a.pdf": "sample.pdf", "b.pdf": "sample.pdf"})
	m := newModel(dir)
	press(m, "enter", "enter")
	cmd := m.start("pw")
	press(m, "ctrl+c")
	if !m.running {
		t.Fatal("stopped before the current file finished")
	}
	runCmd(m, cmd)
	if m.running || len(m.results) != 2 || m.results[0].err != nil || !m.results[1].skipped {
		t.Fatalf("results: %+v", m.results)
	}
	if printSummary(&strings.Builder{}, dir, lock, m.results) != errFilesFailed {
		t.Error("files not started must be reported in the exit status")
	}
}

// A reply from a scan of the folder just left must not touch the new list.
func TestStaleScanIgnored(t *testing.T) {
	m := newModel(folderWith(t, map[string]string{"a.pdf": "sample.pdf"}))
	m.openFiles()
	old := m.scanID
	press(m, "esc")
	m.openFiles()
	send(m, scannedMsg{old, 0, statusUnreadable})
	if m.scanned != 0 || m.files[0].status != statusPending {
		t.Fatal("stale scan result was used")
	}
}

func TestGoingUpHighlightsFolderLeft(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"a", "b", "c"} {
		os.Mkdir(filepath.Join(dir, d), 0o755)
	}
	m := newModel(filepath.Join(dir, "b"))
	press(m, "backspace")
	if m.cwd != dir || !strings.Contains(m.View(), "▸   b/") {
		t.Fatalf("want b highlighted:\n%s", m.View())
	}
}

// Whatever the terminal size and cursor, every screen must fit (bubbletea
// cuts lines off the top otherwise), stay aligned and show the highlighted
// row. Names are hostile: long, wide, accented, with escape codes.
func TestScreensFit(t *testing.T) {
	names := []string{strings.Repeat("long name ", 20), "発票二〇二六年十二月.pdf", "cafe\u0301.pdf", "evil\x1b[2J\nname\u202e.pdf"}
	m := &model{cwd: "/x/" + strings.Repeat("deep/", 40) + "end", hasParent: true, pdfCount: 3}
	m.off = [2]map[int]bool{{}, {}}
	for i := 0; i < 60; i++ {
		n := fmt.Sprintf("%02d %s", i, names[i%len(names)])
		m.dirs = append(m.dirs, n)
		m.files = append(m.files, file{name: n, size: 123456, status: status(i % 6), replaces: true})
		m.queue = append(m.queue, i)
		r := result{name: n}
		if i%2 == 0 {
			r.err = fmt.Errorf("something %s", strings.Repeat("bad ", 40))
		}
		m.results = append(m.results, r)
	}
	m.scanned = len(m.files)
	m.fields[0] = []rune(strings.Repeat("p", 200))
	for _, size := range [][2]int{{30, 12}, {80, 14}, {80, 24}, {200, 50}} {
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		for _, m.screen = range []screen{screenFolder, screenFiles, screenPassword, screenRun} {
			for _, m.mode = range []mode{lock, unlock} {
				for i := 0; i < 60; i++ {
					m.cursor, m.dirCursor = i, i
					lines := strings.Split(m.View(), "\n")
					where := fmt.Sprintf("size %v screen %v mode %v row %d", size, m.screen, m.mode, i)
					if len(lines) > size[1] {
						t.Fatalf("%s: %d lines\n%s", where, len(lines), m.View())
					}
					marks := 0
					for j, l := range lines {
						w := ansi.StringWidth(l)
						if w > size[0] || j < len(lines)-1 && w != m.frameWidth() {
							t.Fatalf("%s: line %d is %d wide\n%s", where, j, w, m.View())
						}
						marks += strings.Count(l, "▸")
					}
					if marks != 1 {
						t.Fatalf("%s: %d highlighted rows\n%s", where, marks, m.View())
					}
				}
			}
		}
	}
}
