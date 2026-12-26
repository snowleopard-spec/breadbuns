package browse

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// Whatever the cursor position, the view must fit the terminal (bubbletea
// cuts lines off the top otherwise) and show the highlighted line.
func TestLongListScrolls(t *testing.T) {
	m := &model{cwd: "/x", hasParent: true}
	for i := 0; i < 60; i++ {
		m.dirs = append(m.dirs, fmt.Sprintf("dir%02d", i))
	}
	full := m.View()
	if strings.Count(full, "\n") != 68 {
		t.Fatalf("size not known yet: want the whole list, got\n%s", full)
	}
	for _, height := range []int{10, 24} {
		for _, m.err = range []error{nil, fmt.Errorf("denied")} {
			m.Update(tea.WindowSizeMsg{Width: 80, Height: height})
			for m.cursor = 0; m.cursor < m.itemCount(); m.cursor++ {
				v := m.View()
				if n := len(strings.Split(v, "\n")); n > height {
					t.Fatalf("cursor %d: %d lines in %d rows", m.cursor, n, height)
				}
				if strings.Count(v, "\n> ") != 1 || !strings.Contains(v, "/x") {
					t.Fatalf("cursor %d: highlighted line or path not visible:\n%s", m.cursor, v)
				}
			}
		}
	}
	m.err = nil
	m.cursor = 0
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 200})
	if m.View() != full {
		t.Fatal("a list that fits must be drawn in full")
	}
}
