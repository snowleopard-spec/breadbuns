package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"breadbuns/internal/pdf"

	tea "github.com/charmbracelet/bubbletea"
)

// The interface is one bubbletea program with four screens, in this order.
type screen int

const (
	screenFolder screen = iota
	screenFiles
	screenPassword
	screenRun // files being processed, then the results
)

type mode int

const (
	lock mode = iota
	unlock
)

type status int

const (
	statusPending    status = iota // not read yet
	statusOpen                     // no encryption
	statusNamed                    // no encryption, but already named _locked
	statusLocked                   // needs a password
	statusRestricted               // encrypted, but opens without a password
	statusUnreadable
)

type file struct {
	name     string
	size     int64
	status   status
	replaces bool // locking it overwrites an earlier _locked copy
}

func (f file) eligible(m mode) bool {
	if m == lock {
		return f.status == statusOpen
	}
	return f.status == statusLocked || f.status == statusRestricted
}

type model struct {
	screen        screen
	width, height int // terminal size; 0 until known
	ticks         int // animation frame
	ticking       bool

	// Folder screen. Row 0 is "use this folder", then the parent, then dirs.
	cwd       string
	dirs      []string
	hasParent bool
	dirErr    error
	pdfCount  int
	dirCursor int

	// Files screen, for the folder cwd.
	files   []file
	scanned int
	scanID  int // tells a reply for the current scan from a stale one
	cursor  int
	mode    mode
	off     [2]map[int]bool // files unticked, per mode
	note    string

	// Password screen.
	fields [2][]rune // password, and again when locking
	field  int

	// Run screen.
	queue    []int // indexes into files
	results  []result
	running  bool
	stopping bool
}

type tickMsg struct{}

type scannedMsg struct {
	scanID, index int
	status        status
}

type processedMsg struct{ result result }

func newModel(start string) *model {
	m := &model{}
	m.openDir(start, "")
	return m
}

func (m *model) Init() tea.Cmd { return nil }

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tickMsg:
		m.ticks++
		m.ticking = false
		return m, m.tick()
	case scannedMsg:
		if msg.scanID != m.scanID {
			return m, nil
		}
		m.files[msg.index].status = msg.status
		m.scanned++
		return m, m.scanNext()
	case processedMsg:
		m.results = append(m.results, msg.result)
		return m, m.processNext()
	case tea.KeyMsg:
		if msg.Type == tea.KeyCtrlC {
			if m.running {
				m.stopping = true // the file being written is finished first
				return m, nil
			}
			return m, tea.Quit
		}
		switch m.screen {
		case screenFolder:
			return m, m.folderKey(msg.String())
		case screenFiles:
			return m, m.filesKey(msg.String())
		case screenPassword:
			return m, m.passwordKey(msg)
		case screenRun:
			return m, m.runKey(msg.String())
		}
	}
	return m, nil
}

// tick keeps the spinner moving while there is something to wait for.
func (m *model) tick() tea.Cmd {
	if m.ticking || !(m.running || m.scanning()) {
		return nil
	}
	m.ticking = true
	return tea.Tick(100*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
}

// ---------- folder ----------

// openDir shows dir, highlighting the subfolder named highlight if there is
// one (the folder just left when going up).
func (m *model) openDir(dir, highlight string) {
	m.cwd, m.dirs, m.pdfCount, m.dirCursor = dir, nil, 0, 0
	m.hasParent = filepath.Dir(dir) != dir
	entries, err := os.ReadDir(dir)
	m.dirErr = err
	for _, e := range entries {
		switch {
		case e.IsDir() && !strings.HasPrefix(e.Name(), "."):
			m.dirs = append(m.dirs, e.Name())
		case isPDF(e):
			m.pdfCount++
		}
	}
	sort.Strings(m.dirs)
	for i, d := range m.dirs {
		if d == highlight {
			m.dirCursor = m.dirRows() - len(m.dirs) + i
		}
	}
}

func isPDF(e os.DirEntry) bool {
	return !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ".pdf")
}

func (m *model) dirRows() int {
	n := 1 + len(m.dirs)
	if m.hasParent {
		n++
	}
	return n
}

func (m *model) goUp() {
	if m.hasParent {
		m.openDir(filepath.Dir(m.cwd), filepath.Base(m.cwd))
	}
}

func (m *model) folderKey(key string) tea.Cmd {
	switch key {
	case "q", "esc":
		return tea.Quit
	case "~":
		if home, err := os.UserHomeDir(); err == nil {
			m.openDir(home, "")
		}
	case "backspace", "left", "u":
		m.goUp()
	case "enter", " ", "right":
		first := m.dirRows() - len(m.dirs)
		switch {
		case m.dirCursor == 0:
			if m.dirErr == nil {
				return m.openFiles()
			}
		case m.dirCursor < first:
			m.goUp()
		default:
			m.openDir(filepath.Join(m.cwd, m.dirs[m.dirCursor-first]), "")
		}
	default:
		m.dirCursor = moveCursor(key, m.dirCursor, m.dirRows())
	}
	return nil
}

func moveCursor(key string, cursor, n int) int {
	switch key {
	case "up", "k":
		cursor--
	case "down", "j":
		cursor++
	case "pgup":
		cursor -= 10
	case "pgdown":
		cursor += 10
	case "home", "g":
		cursor = 0
	case "end", "G":
		cursor = n - 1
	}
	return max(min(cursor, n-1), 0)
}

// ---------- files ----------

// openFiles lists the PDFs in cwd and starts reading them one by one.
func (m *model) openFiles() tea.Cmd {
	entries, err := os.ReadDir(m.cwd)
	if err != nil {
		m.dirErr = err
		return nil
	}
	m.files, m.scanned, m.cursor, m.mode, m.note = nil, 0, 0, lock, ""
	m.off = [2]map[int]bool{{}, {}}
	m.scanID++
	names := map[string]bool{}
	for _, e := range entries {
		names[strings.ToLower(e.Name())] = true
	}
	for _, e := range entries {
		if !isPDF(e) {
			continue
		}
		f := file{name: e.Name(), replaces: names[strings.ToLower(lockedName(e.Name()))]}
		if info, err := e.Info(); err == nil {
			f.size = info.Size()
		}
		m.files = append(m.files, f)
	}
	m.screen = screenFiles
	return tea.Batch(m.scanNext(), m.tick())
}

func (m *model) scanning() bool {
	return m.screen == screenFiles && m.scanned < len(m.files)
}

func (m *model) scanNext() tea.Cmd {
	if m.scanned >= len(m.files) {
		if m.count(lock) == 0 && m.count(unlock) > 0 {
			m.mode = unlock // nothing to lock here, so start on the useful side
		}
		return nil
	}
	id, i := m.scanID, m.scanned
	path := filepath.Join(m.cwd, m.files[i].name)
	return func() tea.Msg { return scannedMsg{id, i, fileStatus(path)} }
}

func fileStatus(path string) status {
	doc, err := pdf.Load(path)
	switch {
	case err != nil:
		return statusUnreadable
	case doc.IsEncrypted() && opensWithoutPassword(doc):
		return statusRestricted
	case doc.IsEncrypted():
		return statusLocked
	case isLockedName(path):
		return statusNamed
	}
	return statusOpen
}

func (m *model) count(md mode) (n int) {
	for _, f := range m.files {
		if f.eligible(md) {
			n++
		}
	}
	return n
}

// selected returns the ticked files, as indexes into m.files.
func (m *model) selected() (out []int) {
	for i, f := range m.files {
		if f.eligible(m.mode) && !m.off[m.mode][i] {
			out = append(out, i)
		}
	}
	return out
}

func (m *model) needsPassword() bool {
	if m.mode == lock {
		return true
	}
	for _, i := range m.selected() {
		if m.files[i].status != statusRestricted {
			return true
		}
	}
	return false
}

func (m *model) filesKey(key string) tea.Cmd {
	m.note = ""
	switch key {
	case "q":
		return tea.Quit
	case "esc", "backspace":
		m.scanID++ // drop any scan still running
		m.screen = screenFolder
	case "tab", "shift+tab", "left", "right":
		if !m.scanning() {
			m.mode = 1 - m.mode
		}
	case " ", "x":
		if m.cursor < len(m.files) && m.files[m.cursor].eligible(m.mode) {
			m.off[m.mode][m.cursor] = !m.off[m.mode][m.cursor]
		}
	case "a":
		// Tick everything, or untick everything if it is all ticked already.
		all := len(m.selected()) == m.count(m.mode)
		for i := range m.files {
			m.off[m.mode][i] = all
		}
	case "enter":
		switch {
		case m.scanning():
			m.note = "Still reading the files"
		case len(m.selected()) == 0:
			m.note = "Tick at least one file first"
		default:
			m.clearPassword()
			m.screen = screenPassword
		}
	default:
		m.cursor = moveCursor(key, m.cursor, len(m.files))
	}
	return nil
}

// ---------- password ----------

func (m *model) clearPassword() {
	m.fields = [2][]rune{}
	m.field = 0
}

func (m *model) passwordKey(msg tea.KeyMsg) tea.Cmd {
	m.note = ""
	if msg.Type == tea.KeyEsc {
		m.clearPassword()
		m.screen = screenFiles
		return nil
	}
	if !m.needsPassword() {
		// Nothing to type, and unlocking has no undo: ask for a deliberate key.
		if msg.String() == "y" {
			return m.start("")
		}
		return nil
	}
	f := &m.fields[m.field]
	switch msg.Type {
	case tea.KeyRunes, tea.KeySpace:
		if msg.Alt {
			return nil
		}
		for _, r := range msg.Runes {
			if !unicode.IsControl(r) { // a pasted password may end in a newline
				*f = append(*f, r)
			}
		}
	case tea.KeyBackspace:
		if len(*f) > 0 {
			*f = (*f)[:len(*f)-1]
		}
	case tea.KeyCtrlU:
		*f = nil
	case tea.KeyTab, tea.KeyShiftTab, tea.KeyUp, tea.KeyDown:
		if m.mode == lock {
			m.field = 1 - m.field
		}
	case tea.KeyEnter:
		switch {
		case len(m.fields[0]) == 0:
			m.field = 0
			m.note = "Type a password, or press esc to go back"
		case m.mode == lock && m.field == 0:
			m.field = 1
		case m.mode == lock && string(m.fields[0]) != string(m.fields[1]):
			m.clearPassword()
			m.note = "Those did not match. Type the password again"
		default:
			return m.start(string(m.fields[0]))
		}
	}
	return nil
}

// ---------- run ----------

// fileMu is held while a file is processed, so that run() can wait for it if
// the program is told to quit in the middle.
var fileMu sync.Mutex

func (m *model) start(password string) tea.Cmd {
	m.queue = m.selected()
	m.results = nil
	m.running = true
	m.screen = screenRun
	m.cursor = 0
	m.clearPassword()
	m.fields[0] = []rune(password) // cleared again when the batch ends
	return tea.Batch(m.processNext(), m.tick())
}

func (m *model) processNext() tea.Cmd {
	n := len(m.results)
	if n >= len(m.queue) || m.stopping {
		for _, i := range m.queue[n:] {
			m.results = append(m.results, result{name: m.files[i].name, skipped: true})
		}
		m.running = false
		m.clearPassword()
		return nil
	}
	m.cursor = n
	f := m.files[m.queue[n]]
	folder, md, password := m.cwd, m.mode, string(m.fields[0])
	return func() tea.Msg {
		fileMu.Lock()
		defer fileMu.Unlock()
		return processedMsg{processFile(folder, md, f, password)}
	}
}

func (m *model) runKey(key string) tea.Cmd {
	if m.running {
		return nil
	}
	switch key {
	case "q", "esc", "enter":
		return tea.Quit
	}
	m.cursor = moveCursor(key, m.cursor, len(m.queue))
	return nil
}
