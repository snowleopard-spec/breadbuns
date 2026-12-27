package main

import (
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// The palette: toast and butter, with a darker set for light terminals.
// Colour never carries meaning alone; every state also has a word or symbol.
var (
	crust  = lipgloss.AdaptiveColor{Dark: "#b5793a", Light: "#9a5f24"}
	cream  = lipgloss.AdaptiveColor{Dark: "#f5deb3", Light: "#5a3410"}
	butter = lipgloss.AdaptiveColor{Dark: "#f2c14e", Light: "#8a5a00"}
	herb   = lipgloss.AdaptiveColor{Dark: "#8fce6b", Light: "#2e7d32"}
	amber  = lipgloss.AdaptiveColor{Dark: "#ff9d42", Light: "#b4540a"}
	jam    = lipgloss.AdaptiveColor{Dark: "#ff6b5e", Light: "#c62828"}
	crumb  = lipgloss.AdaptiveColor{Dark: "#9c8f7d", Light: "#7d7164"}
	toast  = lipgloss.AdaptiveColor{Dark: "#4a3220", Light: "#f3e3c8"} // highlighted row
)

func paint(c lipgloss.TerminalColor, s string) string {
	return lipgloss.NewStyle().Foreground(c).Render(s)
}

func bold(c lipgloss.TerminalColor, s string) string {
	return lipgloss.NewStyle().Foreground(c).Bold(true).Render(s)
}

const maxWidth = 100

// printable makes a file or folder name safe to draw: a name can contain
// newlines or terminal escape codes.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '�'
		}
		return r
	}, s)
}

// fit cuts or pads s to exactly w columns.
func fit(s string, w int) string {
	w = max(w, 0)
	s = ansi.Truncate(s, w, "…")
	return s + strings.Repeat(" ", max(w-ansi.StringWidth(s), 0))
}

// fitLeft cuts from the left instead, keeping the end of a path.
func fitLeft(s string, w int) string {
	if n := ansi.StringWidth(s); n > w {
		return ansi.TruncateLeft(s, n-w+1, "…")
	}
	return s
}

func (m *model) frameWidth() int {
	if m.width == 0 {
		return 80
	}
	return max(min(m.width, maxWidth), 24)
}

func (m *model) inner() int { return m.frameWidth() - 4 }

// frame draws the box: the title and folder in the top border, body, a
// divider, foot, and the key help below. Blank lines go first if the terminal
// is too short to hold it all.
func (m *model) frame(border lipgloss.TerminalColor, body, foot, keys []string) string {
	if m.height > 0 {
		extra := len(body) + len(foot) + 4 - m.height
		kept := body[:0:0]
		for _, l := range body {
			if l == "" && extra > 0 {
				extra--
				continue
			}
			kept = append(kept, l)
		}
		body = kept
	}
	w := m.frameWidth()
	path := printable(m.cwd)
	if home, err := os.UserHomeDir(); err == nil && (path == home || strings.HasPrefix(path, home+"/")) {
		path = "~" + strings.TrimPrefix(path, home)
	}
	title := " 🍞 breadbuns " + version + " "
	room := w - 7 - ansi.StringWidth(title)
	path = fitLeft(path, room-2)
	fill := max(room-ansi.StringWidth(path), 0)
	edge := func(s string) string { return paint(border, s) }

	var b strings.Builder
	b.WriteString(edge("╭─") + bold(cream, title) + edge(strings.Repeat("─", fill+1)) + " " + paint(crumb, path) + " " + edge("─╮") + "\n")
	line := func(s string) { b.WriteString(edge("│") + " " + fit(s, w-4) + " " + edge("│") + "\n") }
	for _, l := range body {
		line(l)
	}
	b.WriteString(edge("├"+strings.Repeat("─", w-2)+"┤") + "\n")
	for _, l := range foot {
		line(l)
	}
	b.WriteString(edge("╰"+strings.Repeat("─", w-2)+"╯") + "\n")

	var help []string
	for i := 0; i+1 < len(keys); i += 2 {
		help = append(help, bold(butter, keys[i])+" "+paint(crumb, keys[i+1]))
	}
	b.WriteString(ansi.Truncate(" "+strings.Join(help, "   "), w, "…"))
	return b.String()
}

// list returns the rows to draw for n items: all of them if they fit in the
// space left beside other lines, otherwise a window around the cursor. Short
// lists are padded, so the box keeps its size while moving between folders.
func (m *model) list(n, cursor, other int, row func(i int) string) []string {
	rows := max(n, 8)
	if m.height > 0 {
		rows = min(rows, max(m.height-other-4, 1))
	}
	from := 0
	if n > rows {
		from = min(max(cursor-rows/2, 0), n-rows)
	}
	out := make([]string, 0, rows)
	for i := from; i < from+rows; i++ {
		if i < n {
			out = append(out, row(i))
		} else {
			out = append(out, " ")
		}
	}
	return out
}

// cells joins coloured pieces into a full-width row, on the toast background
// when it is the highlighted one.
type cell struct {
	color lipgloss.TerminalColor
	text  string
}

func (m *model) cells(highlight bool, cs ...cell) string {
	mark := "  "
	if highlight {
		mark = "▸ "
	}
	cs = append([]cell{{butter, mark}}, cs...)
	var b strings.Builder
	left := m.inner()
	for i, c := range cs {
		st := lipgloss.NewStyle().Foreground(c.color)
		if highlight {
			st = st.Background(toast).Bold(true)
		}
		text := ansi.Truncate(c.text, left, "…")
		if i == len(cs)-1 {
			text = fit(c.text, left)
		}
		left -= ansi.StringWidth(text)
		b.WriteString(st.Render(text))
	}
	return b.String()
}

func (m *model) spinner() string {
	return string([]rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")[m.ticks%10])
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func humanSize(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.0f KB", float64(n)/1e3)
	}
	return fmt.Sprintf("%d B", n)
}

func (m *model) View() string {
	switch m.screen {
	case screenFiles:
		return m.filesView()
	case screenPassword:
		return m.passwordView()
	case screenRun:
		return m.runView()
	}
	return m.folderView()
}

func (m *model) folderView() string {
	body := []string{"", bold(cream, "Choose a folder"), ""}
	first := m.dirRows() - len(m.dirs)
	body = append(body, m.list(m.dirRows(), m.dirCursor, len(body)+1, func(i int) string {
		hl := i == m.dirCursor
		switch {
		case i == 0:
			return m.cells(hl, cell{herb, "● Use this folder"})
		case i < first:
			return m.cells(hl, cell{crumb, "↑ Parent folder"})
		}
		return m.cells(hl, cell{cream, "  " + printable(m.dirs[i-first]) + "/"})
	})...)

	foot := paint(crumb, "No PDFs in this folder")
	if m.dirErr != nil {
		foot = paint(jam, "! Cannot read this folder: "+printable(m.dirErr.Error()))
	} else if m.pdfCount > 0 {
		foot = bold(butter, plural(m.pdfCount, "PDF")) + paint(crumb, " in this folder")
	}
	return m.frame(crust, body, []string{foot},
		[]string{"↑↓", "move", "enter", "open", "backspace", "up", "~", "home", "q", "quit"})
}

func (m *model) modeColor() lipgloss.TerminalColor {
	if m.mode == unlock {
		return amber
	}
	return crust
}

func (m *model) filesView() string {
	tab := func(md mode, name string) string {
		label := fmt.Sprintf("%s (%d)", name, m.count(md))
		if m.mode == md {
			return bold(butter, "● "+label)
		}
		return paint(crumb, "○ "+label)
	}
	body := []string{"", tab(lock, "Lock") + "     " + tab(unlock, "Unlock"), ""}

	const sizeW, statusW = 9, 15
	nameW := m.inner() - 2 - 4 - sizeW - statusW
	showSize := nameW >= 20
	if !showSize {
		nameW += sizeW
	}
	if len(m.files) == 0 {
		body = append(body, m.list(1, 0, len(body)+2, func(int) string {
			return paint(crumb, "No PDFs in this folder.")
		})...)
	} else {
		body = append(body, m.list(len(m.files), m.cursor, len(body)+2, func(i int) string {
			f := m.files[i]
			box, boxC := " –  ", lipgloss.TerminalColor(crumb)
			nameC := lipgloss.TerminalColor(crumb)
			if f.eligible(m.mode) {
				box, nameC = "[ ] ", cream
				if !m.off[m.mode][i] {
					box, boxC = "[✓] ", butter
				}
			} else if f.status == statusUnreadable {
				box, boxC = " !  ", jam
			}
			word, wordC := statusLabel(f.status)
			cs := []cell{{boxC, box}, {nameC, fit(printable(f.name), nameW-1) + " "}}
			if showSize {
				cs = append(cs, cell{crumb, fmt.Sprintf("%*s  ", sizeW-2, humanSize(f.size))})
			}
			return m.cells(i == m.cursor, append(cs, cell{wordC, word})...)
		})...)
	}

	sel := m.selected()
	var size int64
	replaced := 0
	for _, i := range sel {
		size += m.files[i].size
		if m.files[i].replaces {
			replaced++
		}
	}
	sum := bold(butter, fmt.Sprintf("%d of %d", len(sel), m.count(m.mode))) + paint(crumb, " selected · "+humanSize(size))
	how := paint(crumb, "Saves a copy as *_locked.pdf")
	switch {
	case m.scanning():
		sum = paint(butter, m.spinner()) + paint(crumb, fmt.Sprintf(" Reading %d of %d", m.scanned+1, len(m.files)))
	case m.note != "":
		sum = paint(amber, "! "+m.note)
	}
	if m.mode == unlock {
		how = paint(amber, "! Unlocking replaces the original files. There is no undo.")
	} else if replaced > 0 {
		how += paint(amber, " · replaces "+plural(replaced, "earlier locked file"))
	}
	return m.frame(m.modeColor(), body, []string{sum, how},
		[]string{"space", "tick", "a", "all", "tab", "lock/unlock", "enter", "continue", "esc", "back", "q", "quit"})
}

func statusLabel(s status) (string, lipgloss.TerminalColor) {
	switch s {
	case statusOpen:
		return "open", herb
	case statusNamed:
		return "named _locked", crumb
	case statusLocked:
		return "locked", amber
	case statusRestricted:
		return "restricted", butter
	case statusUnreadable:
		return "unreadable", jam
	}
	return "…", crumb
}

func (m *model) passwordView() string {
	n := plural(len(m.selected()), "PDF")
	verb := "Lock "
	if m.mode == unlock {
		verb = "Unlock "
	}
	body := []string{"", bold(cream, verb+n), ""}

	keys := []string{"enter", "continue", "ctrl+u", "clear", "esc", "back"}
	if m.needsPassword() {
		field := func(i int, label string) string {
			// The end of a long password stays in view.
			dots := fitLeft(strings.Repeat("•", len(m.fields[i])), m.inner()-14)
			if m.field != i {
				return paint(crumb, "  "+fit(label, 10)+dots)
			}
			return bold(butter, "▸ "+fit(label, 10)) + bold(cream, dots) + paint(butter, "█")
		}
		body = append(body, field(0, "Password"))
		if m.mode == lock {
			body = append(body, "", field(1, "Again"))
			keys = append([]string{"tab", "switch field"}, keys...)
		}
	} else {
		body = append(body, "These open without a password.", "Unlocking removes their limits on printing, copying and so on.")
		keys = []string{"y", "unlock", "esc", "back"}
	}
	body = append(body, "")

	foot := paint(crumb, "A forgotten password cannot be recovered.")
	if m.mode == unlock {
		foot = paint(amber, "! Replaces the original files. There is no undo.")
	}
	if m.note != "" {
		foot = paint(jam, "! "+m.note)
	}
	return m.frame(m.modeColor(), body, []string{foot}, keys)
}

func (m *model) runView() string {
	done, total := len(m.results), len(m.queue)
	doing, did := "Locking", "Locked"
	if m.mode == unlock {
		doing, did = "Unlocking", "Unlocked"
	}
	ok, failed, skipped := tally(m.results)
	var head string
	if m.running {
		const w = 20
		full := done * w / total
		head = bold(cream, fmt.Sprintf("%s %d of %d  ", doing, done+1, total)) +
			paint(butter, strings.Repeat("█", full)) + paint(crumb, strings.Repeat("░", w-full))
	} else {
		head = bold(cream, fmt.Sprintf("%s %d of %d", did, ok, total))
	}

	body := []string{"", head, ""}
	body = append(body, m.list(total, m.cursor, len(body)+1, func(i int) string {
		hl := i == m.cursor
		name := printable(m.files[m.queue[i]].name)
		switch {
		case i < done:
			r := m.results[i]
			mark, c := r.mark()
			cs := []cell{{c, mark + " "}, {cream, printable(r.name)}}
			if d := r.detail(); d != "" {
				cs = append(cs, cell{c, "  " + printable(d)})
			}
			return m.cells(hl, cs...)
		case i == done && m.running:
			return m.cells(hl, cell{butter, m.spinner() + " "}, cell{cream, name})
		}
		return m.cells(hl, cell{crumb, "· " + name})
	})...)

	var foot string
	keys := []string{"↑↓", "scroll", "enter", "finish"}
	switch {
	case m.stopping && m.running:
		foot = paint(amber, "Stopping after this file")
	case m.running:
		foot = paint(crumb, "Files already done stay done if you stop.")
	default:
		foot = paint(herb, fmt.Sprintf("✓ %d done", ok))
		if failed > 0 {
			foot += paint(jam, fmt.Sprintf("   ✗ %d failed", failed))
		}
		if skipped > 0 {
			foot += paint(crumb, fmt.Sprintf("   – %d not started", skipped))
		}
	}
	if m.running {
		keys = []string{"ctrl+c", "stop after this file"}
	}
	return m.frame(m.modeColor(), body, []string{foot}, keys)
}
