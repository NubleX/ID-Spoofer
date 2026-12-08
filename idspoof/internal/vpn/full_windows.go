package vpn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/tun"
)

const tunName = "idspoof"

// The name Windows shows for the adapter's type.
func init() { tun.WintunTunnelType = "ID-Spoofer" }

func tunHint(err error) error {
	if errors.Is(err, windows.ERROR_MOD_NOT_FOUND) || strings.Contains(err.Error(), "wintun.dll") {
		return fmt.Errorf("wintun.dll is missing: it must be in the same folder as idspoof.exe (%w)", err)
	}
	return err
}

const unicastIF = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF

func tieTo(fd uintptr, index int, six bool) error {
	if six {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, unicastIF, index)
	}
	i := uint32(index) // IPv4 wants network byte order
	i = i<<24 | i>>24 | (i&0xff00)<<8 | (i>>8)&0xff00
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, unicastIF, int(int32(i)))
}

func findUplink() (name string, i4, i6 int) {
	size := uint32(32 << 10)
	for range 4 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return "", 0, 0
		}
		best := uint32(0xffffffff)
		for a := first; a != nil; a = a.Next {
			n := windows.UTF16PtrToString(a.FriendlyName)
			if a.OperStatus != windows.IfOperStatusUp || n == tunName {
				continue
			}
			for g := a.FirstGatewayAddress; g != nil; g = g.Next {
				if g.Address.IP().To4() != nil && a.Ipv4Metric < best {
					best, name, i4, i6 = a.Ipv4Metric, n, int(a.IfIndex), int(a.Ipv6IfIndex)
				}
			}
		}
		return name, i4, i6
	}
	return "", 0, 0
}

func systemSetup(dev string, mtu int) (setup, error) {
	if _, err := net.InterfaceByName(dev); err != nil {
		return setup{}, fmt.Errorf("the network device %s did not appear: %w", dev, err)
	}
	self, err := os.Executable()
	if err != nil {
		return setup{}, err
	}
	var s setup
	up := func(may bool, line string) {
		s.up = append(s.up, command{Args: strings.Fields(line), MayFail: may})
	}
	down := func(line string) { s.down = append(s.down, command{Args: strings.Fields(line)}) }
	up(false, fmt.Sprintf("netsh interface ipv4 set address name=%s source=static address=%s mask=255.255.255.255 store=active", dev, tunAddr4))
	up(false, fmt.Sprintf("netsh interface ipv4 set interface interface=%s metric=1 mtu=%d dadtransmits=0 store=active", dev, mtu))
	up(true, fmt.Sprintf("netsh interface ipv6 set interface interface=%s metric=1 mtu=%d dadtransmits=0 store=active", dev, mtu))
	up(true, fmt.Sprintf("netsh interface ipv6 set address interface=%s address=%s/128 store=active", dev, tunAddr6))
	up(true, fmt.Sprintf("netsh interface ipv4 set dnsservers name=%s source=static address=%s register=none validate=no", dev, tunDNS))
	// Two halves are more specific than the default route, which stays.
	for _, n := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		up(false, fmt.Sprintf("netsh interface ipv4 add route prefix=%s interface=%s nexthop=0.0.0.0 metric=0 store=active", n, dev))
		down(fmt.Sprintf("netsh interface ipv4 delete route prefix=%s interface=%s nexthop=0.0.0.0 store=active", n, dev))
	}
	for _, n := range []string{"::/1", "8000::/1"} {
		up(true, fmt.Sprintf("netsh interface ipv6 add route prefix=%s interface=%s nexthop=:: metric=0 store=active", n, dev))
		down(fmt.Sprintf("netsh interface ipv6 delete route prefix=%s interface=%s nexthop=:: store=active", n, dev))
	}
	// Windows asks the DNS servers of every network at once. This rule makes
	// it ask ours only.
	s.up = append(s.up, command{Args: []string{self, DNSRuleArg, "on"}})
	s.down = append(s.down, command{Args: []string{self, DNSRuleArg, "off"}})
	s.last = []command{{Args: []string{"ipconfig", "/flushdns"}}} // forgets names that failed meanwhile
	down("ipconfig /flushdns")
	return s, nil
}

const (
	dnsRules = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	dnsRule  = `{1D5F0012-7A0B-4E0F-9C55-69647370F0F1}`
)

var regCreateKeyEx = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

// SetDNSRule adds or removes the rule that sends every DNS query into the
// tunnel. The key is volatile: it exists in memory only, so a reboot after a
// crash cannot leave Windows without DNS.
func SetDNSRule(on bool) error {
	parent, _, err := registry.CreateKey(registry.LOCAL_MACHINE, dnsRules, registry.ALL_ACCESS)
	if err != nil {
		return err
	}
	defer parent.Close()
	if !on {
		if err := registry.DeleteKey(parent, dnsRule); err != nil && err != registry.ErrNotExist {
			return err
		}
		return nil
	}
	name, err := windows.UTF16PtrFromString(dnsRule)
	if err != nil {
		return err
	}
	const volatile = 1
	var h windows.Handle
	if rc, _, _ := regCreateKeyEx.Call(uintptr(parent), uintptr(unsafe.Pointer(name)), 0, 0, volatile, registry.ALL_ACCESS, 0, uintptr(unsafe.Pointer(&h)), 0); rc != 0 {
		return fmt.Errorf("adding the DNS rule: %w", windows.Errno(rc))
	}
	k := registry.Key(h)
	defer k.Close()
	return errors.Join(
		k.SetDWordValue("Version", 1),
		k.SetStringsValue("Name", []string{"."}),
		k.SetStringValue("GenericDNSServers", tunDNS.String()),
		k.SetDWordValue("ConfigOptions", 8), // use these servers for matching names
	)
}
