package vpn

import (
	"errors"
	"fmt"
	"net/netip"
	"os"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
)

// systemBlocker uses a dynamic session of the Windows Filtering Platform: the
// rules are Windows' own, above those of any firewall, and disappear together
// with this process.
func systemBlocker() blocker { return blocker{on: blockWindows} }

// Blocked is always false without a session: see systemBlocker.
func Blocked() bool { return false }

func blockWindows(dev tun.Device) (func(), error) {
	nt, ok := dev.(*tun.NativeTun)
	if !ok {
		return nil, errors.New("unexpected network device")
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	app, err := wf.AppID(self)
	if err != nil {
		return nil, fmt.Errorf("identifying this program: %w", err)
	}
	s, err := wf.New(&wf.Options{Name: "ID-Spoofer kill switch", Dynamic: true})
	if err != nil {
		return nil, fmt.Errorf("opening the Windows Filtering Platform: %w", err)
	}
	guid, err := windows.GenerateGUID()
	if err != nil {
		s.Close()
		return nil, err
	}
	sub := wf.SublayerID(guid)
	if err := s.AddSublayer(&wf.Sublayer{ID: sub, Name: "ID-Spoofer kill switch", Weight: 0xffff}); err != nil {
		s.Close()
		return nil, err
	}
	equal := func(f wf.FieldID, v any) *wf.Match { return &wf.Match{Field: f, Op: wf.MatchTypeEqual, Value: v} }
	v4, v6 := wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6
	type rule struct {
		name   string
		layers []wf.LayerID
		match  []*wf.Match
		weight uint64
		action wf.Action
	}
	both := []wf.LayerID{v4, v6}
	rules := []rule{
		{"this program", both, []*wf.Match{equal(wf.FieldALEAppID, app)}, 10, wf.ActionPermit},
		{"tunnel", both, []*wf.Match{equal(wf.FieldIPLocalInterface, nt.LUID())}, 10, wf.ActionPermit},
		{"loopback", both, []*wf.Match{{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback}}, 10, wf.ActionPermit},
		{"DHCP", []wf.LayerID{v4}, []*wf.Match{equal(wf.FieldIPProtocol, wf.IPProtoUDP), equal(wf.FieldIPRemotePort, uint16(67))}, 10, wf.ActionPermit},
		{"DHCPv6", []wf.LayerID{v6}, []*wf.Match{equal(wf.FieldIPProtocol, wf.IPProtoUDP), equal(wf.FieldIPRemotePort, uint16(547))}, 10, wf.ActionPermit},
		{"DNS", both, []*wf.Match{equal(wf.FieldIPRemotePort, uint16(53))}, 8, wf.ActionBlock},
		{"everything else", both, nil, 1, wf.ActionBlock},
	}
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fe80::/10", "fc00::/7", "ff00::/8"} {
		pre := netip.MustParsePrefix(p)
		l := v4
		if pre.Addr().Is6() {
			l = v6
		}
		rules = append(rules, rule{"local network", []wf.LayerID{l}, []*wf.Match{equal(wf.FieldIPRemoteAddress, pre)}, 5, wf.ActionPermit})
	}
	for _, r := range rules {
		for _, l := range r.layers {
			id, err := windows.GenerateGUID()
			if err == nil {
				err = s.AddRule(&wf.Rule{ID: wf.RuleID(id), Name: "ID-Spoofer: " + r.name, Layer: l, Sublayer: sub, Weight: r.weight, Conditions: r.match, Action: r.action})
			}
			if err != nil {
				s.Close()
				return nil, fmt.Errorf("adding the rule for %s: %w", r.name, err)
			}
		}
	}
	return func() { s.Close() }, nil
}
