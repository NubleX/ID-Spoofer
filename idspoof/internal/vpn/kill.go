package vpn

import (
	"context"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// The kill switch blocks everything that does not use the tunnel: programs
// tied to another network card, and, on Linux and macOS, all traffic when this
// process dies. It lives in memory, so a reboot always removes it. The local
// network stays reachable.
//
// A block can cut a person off from the machine they are configuring, so it
// starts on trial and goes away after KillTrial unless it is confirmed.

// KillTrial is how long the kill switch waits for a confirmation.
const KillTrial = 30 * time.Second

// States of the kill switch.
const (
	KillOnTrial = "trial"
	KillOn      = "on"
)

// blocker is the operating system's side of the kill switch.
type blocker struct {
	on func(tun.Device) (off func(), err error)
	// undo removes the block from any process; empty where the system does
	// that by itself.
	undo []command
}

// Unblock removes a kill switch that outlived its session.
func Unblock() { runAll(systemBlocker().undo) }

// armKill switches the block on and, unless the job says it was confirmed
// before, waits for the confirmation. It returns what switches it off.
func (r *Runner) armKill(ctx context.Context, dev tun.Device) (func(), error) {
	b := r.block
	var trial *guard
	if !r.job.Confirmed && len(b.undo) > 0 {
		// A crash during the trial must not leave the block behind either.
		var err error
		if trial, err = startGuard(b.undo); err != nil {
			return nil, err
		}
	}
	off, err := b.on(dev)
	if err != nil {
		if trial != nil {
			trial.release()
		}
		return nil, err
	}
	if r.job.Confirmed {
		r.set(func(s *Status) { s.Kill = KillOn })
		r.env.Logf("kill switch on")
		return off, nil
	}
	r.set(func(s *Status) { s.Kill = KillOnTrial })
	r.env.Logf("kill switch on trial for %s", r.trial)
	over := make(chan struct{}) // closed when nothing can change any more
	go func() {
		defer close(over)
		t := time.NewTimer(r.trial)
		defer t.Stop()
		select {
		case <-r.confirm:
			r.set(func(s *Status) { s.Kill = KillOn })
			r.env.Logf("kill switch confirmed")
			if trial != nil {
				trial.disarm()
			}
			return
		case <-t.C:
			r.env.Logf("kill switch not confirmed, switched off again")
		case <-ctx.Done():
		}
		off()
		if trial != nil {
			trial.release()
		}
		r.set(func(s *Status) { s.Kill = "" })
	}()
	return func() { <-over; off() }, nil
}

// Confirm keeps the kill switch on.
func (r *Runner) Confirm() {
	select {
	case r.confirm <- struct{}{}:
	default:
	}
}
