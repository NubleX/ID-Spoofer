package vpn

import (
	"context"
	"fmt"
)

// A chain opens one connection inside another: the phone first, then a
// WireGuard server through it. The last server sees the first one's address,
// and only the last one unpacks the packets, so a persona reaches websites
// even when the first hop is a phone without root, Tor or SSH.

// openChain opens hops in order, each through the one before, and p through
// the last of them.
func openChain(ctx context.Context, hops []Profile, p Profile, e Env) (Link, error) {
	var under Link
	fail := func(err error) (Link, error) {
		if under != nil {
			under.Close()
		}
		return nil, err
	}
	inner := func(base Env) Env {
		base.Packets, base.persona, base.Via = false, nil, nil
		if under != nil {
			base.Out = Outbound{through: under.DialContext, throughUDP: under.UDP()}
		}
		return base
	}
	for _, h := range hops {
		if h.Name == p.Name {
			return fail(fmt.Errorf("%s cannot run through itself", p.Name))
		}
		l, err := Open(ctx, h, inner(e))
		if err != nil {
			return fail(fmt.Errorf("through %s: %w", h.Name, err))
		}
		e.Logf("connected: %s, the way to %s", h.Name, p.Name)
		if under == nil {
			under = l
		} else {
			under = &stacked{l, under}
		}
	}
	fe := inner(e)
	fe.Packets, fe.persona = e.Packets, e.persona // only the last hop unpacks them
	l, err := Open(ctx, p, fe)
	if err != nil {
		return fail(err)
	}
	return &stacked{l, under}, nil
}
