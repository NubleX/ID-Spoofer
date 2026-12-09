package main

import (
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/tunnel"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

// The connection log, as with tail -f: it follows new lines until you scroll
// back, and End or G follows again.

type logTickMsg struct{}

const logLines = 500

func logTick() tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return logTickMsg{} })
}

func (m mainModel) openLog() (mainModel, tea.Cmd) {
	m.flow.kind = ovLog
	m.flow.lines = tunnel.LogTail(m.tunnel.live.status.Protocol, logLines)
	m.flow.follow = true
	m.scroll = 1 << 30 // the end
	return m, logTick()
}

func (m mainModel) refreshLog() (mainModel, tea.Cmd) {
	if m.flow.kind != ovLog {
		return m, nil
	}
	m.flow.lines = tunnel.LogTail(m.tunnel.live.status.Protocol, logLines)
	if m.flow.follow {
		m.scroll = 1 << 30
	}
	return m, logTick()
}

func (m mainModel) updateLog(k string) (tea.Model, tea.Cmd) {
	switch k {
	case "esc", "q", "V", "enter":
		m.flow.kind = ovNone
		m.scroll = 0
		return m, nil
	case "up", "k":
		m = m.atLine(-1)
	case "down", "j":
		m = m.atLine(1)
	case "home", "g":
		m.scroll, m.flow.follow = 0, false
	case "end", "G":
		m.scroll, m.flow.follow = 1<<30, true
	}
	return m, nil
}

// atLine scrolls by n lines; reaching the end follows again.
func (m mainModel) atLine(n int) mainModel {
	top, page, bottom := m.parts()
	_, at := window(page, m.room(top, bottom), m.scroll)
	_, m.scroll = window(page, m.room(top, bottom), at+n)
	_, last := window(page, m.room(top, bottom), 1<<30)
	m.flow.follow = m.scroll >= last
	return m
}

// logHead stays above the lines that scroll.
func (m mainModel) logHead(w int) string {
	var b strings.Builder
	// A long path is cut, the state is not.
	state := ""
	if m.flow.follow {
		state = "   following"
	}
	head := "  CONNECTION LOG  "
	path := vpn.LogPath(tunnel.StateDir)
	if room := w - 2 - len(head) - len(state); room > 8 {
		head += truncate(path, room)
	}
	b.WriteString(sTableHeader.Render(head+state) + "\n")
	b.WriteString(sTableDim.Render("  [\u2191\u2193/jk] scroll  [g/G] top/end  [PgUp/PgDn]  [Esc] close") + "\n\n")
	return b.String()
}

func (m mainModel) viewLog(w int) string {
	var b strings.Builder
	if len(m.flow.lines) == 0 {
		b.WriteString(sTableDim.Render("  nothing yet: the log starts with the next connection") + "\n")
	}
	for _, l := range m.flow.lines {
		st := sTableRow
		switch {
		case strings.Contains(l, "failed") || strings.Contains(l, "lost") || strings.Contains(l, "error") || strings.Contains(l, "deadline"):
			st = sFail
		case strings.Contains(l, "connected:"):
			st = sOK
		}
		b.WriteString(st.Render("  "+truncate(l, w-4)) + "\n")
	}
	return b.String()
}
