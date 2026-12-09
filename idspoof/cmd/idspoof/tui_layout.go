package main

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// columns is fmt.Sprintf for coloured text: %-20s counts what is visible and
// not the colour codes.
func columns(format string, args ...any) string {
	for i, a := range args {
		if s, ok := a.(string); ok {
			args[i] = cell(s)
		}
	}
	return fmt.Sprintf(format, args...)
}

type cell string

func (c cell) Format(f fmt.State, _ rune) {
	w, _ := f.Width()
	pad := strings.Repeat(" ", max(w-lipgloss.Width(string(c)), 0))
	if f.Flag('-') {
		fmt.Fprint(f, string(c)+pad)
	} else {
		fmt.Fprint(f, pad+string(c))
	}
}

// window cuts a page to the lines that fit and says what is above and below.
// It returns the first line it really shows.
func window(page string, height, from int) (string, int) {
	lines := strings.Split(strings.TrimRight(page, "\n"), "\n")
	if height < 4 || len(lines) <= height {
		return strings.Join(lines, "\n"), 0
	}
	room := height - 1 // the last line is the note
	from = min(max(from, 0), len(lines)-room)
	note := fmt.Sprintf("  lines %d-%d of %d   PgUp/PgDn to scroll", from+1, from+room, len(lines))
	return strings.Join(lines[from:from+room], "\n") + "\n" + sWarn.Render(note), from
}

// wrapParts puts short pieces on as few lines as fit.
func wrapParts(parts []string, width int) string {
	var lines []string
	cur := ""
	for _, p := range parts {
		if cur != "" && lipgloss.Width(cur)+2+lipgloss.Width(p) > width-2 {
			lines = append(lines, "  "+cur)
			cur = ""
		}
		if cur != "" {
			cur += "  "
		}
		cur += p
	}
	return strings.Join(append(lines, "  "+cur), "\n")
}
