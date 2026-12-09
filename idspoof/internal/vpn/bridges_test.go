package vpn

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestBuiltinBridges(t *testing.T) {
	for _, kind := range []string{"snowflake", "obfs4"} {
		c := TorConf{Bridge: kind, programs: map[string]string{kind: "/usr/bin/x"}}
		rc, err := c.torrc("/data", 9050)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(rc, "UseBridges 1\n") || !strings.Contains(rc, "ClientTransportPlugin "+kind+" exec /usr/bin/x\n") ||
			strings.Count(rc, "\nBridge "+kind+" ") != len(builtinBridges[kind]) {
			t.Errorf("%s:\n%s", kind, rc)
		}
		if err := Check("tor", "bridge: "+kind+"\n"); err != nil {
			t.Errorf("check %s: %v", kind, err)
		}
	}
	if err := Check("tor", "bridge: meek\n"); err == nil {
		t.Error("an unknown kind is accepted")
	}
	// Own lines win over the built-in ones.
	own := filepath.Join(t.TempDir(), "lyrebird")
	c := TorConf{Bridge: "obfs4", Bridges: []string{"obfs4 192.0.2.1:443 AAAA cert=x iat-mode=0"}, Transport: own}
	rc, err := c.torrc("/data", 9050)
	if err != nil || strings.Count(rc, "\nBridge ") != 1 || !strings.Contains(rc, "exec "+own+"\n") {
		t.Errorf("%v\n%s", err, rc)
	}
	if _, err := (TorConf{Bridge: "snowflake"}).torrc("/d", 1); err == nil {
		t.Error("no program, no error")
	}
}

func TestFindTransports(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	c := TorConf{Bridge: "snowflake"}
	if err := c.findTransports(); err == nil || !strings.Contains(err.Error(), "apt install snowflake-client") {
		t.Errorf("%v", err)
	}
}

// A fake Tor SOCKS port that knows one name.
func TestTorResolve(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 300)
				io.ReadFull(c, b[:3])
				c.Write([]byte{5, 0})
				io.ReadFull(c, b[:5])
				name := make([]byte, b[4])
				io.ReadFull(c, name)
				io.ReadFull(c, b[:2])
				if string(name) == "example.org" || string(name) == "torproject.org" {
					c.Write([]byte{5, 0, 0, 1, 93, 184, 215, 14, 0, 0})
					return
				}
				c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if a, err := torResolve(ctx, l.Addr().String(), "example.org"); err != nil || a.String() != "93.184.215.14" {
		t.Errorf("%v %v", a, err)
	}
	if _, err := torResolve(ctx, l.Addr().String(), "nothing.invalid"); !errors.Is(err, errNoSuchName) {
		t.Errorf("%v", err)
	}
	r := newResolver(dnsSpec{url: DefaultDNS}, nil, nil, nil)
	r.byLink = func(ctx context.Context, n string) (netip.Addr, error) { return torResolve(ctx, l.Addr().String(), n) }
	for _, c := range []struct {
		name string
		typ  dnsmessage.Type
		code dnsmessage.RCode
		n    int
	}{{"example.org.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1}, {"nothing.invalid.", dnsmessage.TypeA, dnsmessage.RCodeNameError, 0}, {"example.org.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, 0}, {".", dnsmessage.TypeNS, dnsmessage.RCodeSuccess, 0}} {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(c.name), Type: c.typ, Class: dnsmessage.ClassINET})
		q, _ := b.Finish()
		var m dnsmessage.Message
		if err := m.Unpack(r.resolve(ctx, q)); err != nil || m.RCode != c.code || len(m.Answers) != c.n {
			t.Errorf("%s %v: %v %v %d", c.name, c.typ, err, m.RCode, len(m.Answers))
		}
	}
}
