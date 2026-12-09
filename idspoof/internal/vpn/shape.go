package vpn

import (
	"sync/atomic"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/netident"
)

// shaper gives packets the look of a persona that can change while connected.
// Only the first packet of a connection carries options, so open connections
// do not notice.
type shaper struct {
	now atomic.Pointer[netident.Rewriter]
}

func (s *shaper) Outgoing(b []byte) []byte {
	if r := s.now.Load(); r != nil {
		return r.Outgoing(b)
	}
	return b
}

// set changes the persona; an empty name leaves packets as they are.
func (s *shaper) set(persona string) error {
	if persona == "" {
		s.now.Store(nil)
		return nil
	}
	r, err := netident.NewRewriter(netident.PersonaType(persona))
	if err == nil {
		s.now.Store(r)
	}
	return err
}

// SetPersona changes how the packets of a full tunnel look from now on.
func (r *Runner) SetPersona(persona string) error {
	if r.shape == nil {
		return nil // proxy mode has no packets
	}
	if err := r.shape.set(persona); err != nil {
		return err
	}
	r.mu.Lock()
	r.st.Persona = persona
	r.mu.Unlock()
	r.env.Logf("persona: %s", map[bool]string{true: "none", false: persona}[persona == ""])
	return nil
}

// Reshape tells the running session, if there is one, about a new persona.
func Reshape(dir, persona string) {
	if _, ok := Current(dir); ok {
		send(dir, request{Cmd: "persona", Arg: persona})
	}
}
