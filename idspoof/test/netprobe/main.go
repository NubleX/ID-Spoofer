// Command netprobe is the far side of the namespace tests: a web server that
// reports the caller's address, a DNS server that logs its queries, and small
// clients for both. It has no dependencies and is never shipped.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: netprobe http|dns ADDR | get URL [SOCKS or IFACE] | lookup SERVER NAME [IFACE] | echo ADDR | ping-udp ADDR | dial ADDR | wait ADDR TIMEOUT")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(verb string, a []string) error {
	switch verb {
	case "http":
		return http.ListenAndServe(a[0], http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			fmt.Println("request from", host)
			io.WriteString(w, host)
		}))
	case "dns":
		return serveDNS(a[0])
	case "get":
		tr := &http.Transport{}
		if len(a) > 1 && !strings.Contains(a[1], ":") { // tied to an interface
			tr.DialContext = (&net.Dialer{Control: onlyInterface(a[1])}).DialContext
		} else if len(a) > 1 { // through a SOCKS5 port
			tr.Proxy = http.ProxyURL(&url.URL{Scheme: "socks5h", Host: a[1]})
		}
		c := http.Client{Timeout: 5 * time.Second, Transport: tr}
		resp, err := c.Get(a[0])
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, err = io.Copy(os.Stdout, resp.Body)
		return err
	case "lookup":
		iface := ""
		if len(a) > 2 {
			iface = a[2]
		}
		return lookup(a[0], a[1], iface)
	case "echo": // UDP: answers with the caller's address
		pc, err := net.ListenPacket("udp", a[0])
		if err != nil {
			return err
		}
		buf := make([]byte, 1500)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return err
			}
			host, _, _ := net.SplitHostPort(from.String())
			fmt.Println("datagram from", host)
			pc.WriteTo([]byte(host), from)
		}
	case "ping-udp":
		c, err := net.Dial("udp", a[0])
		if err != nil {
			return err
		}
		defer c.Close()
		c.Write([]byte("hi"))
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 100)
		n, err := c.Read(buf)
		if err != nil {
			return err
		}
		fmt.Println(string(buf[:n]))
		return nil
	case "dial":
		c, err := net.DialTimeout("tcp", a[0], 5*time.Second)
		if err != nil {
			return err
		}
		return c.Close()
	case "wait":
		d, err := time.ParseDuration(a[1])
		if err != nil {
			return err
		}
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if c, err := net.DialTimeout("tcp", a[0], time.Second); err == nil {
				return c.Close()
			}
		}
		return fmt.Errorf("%s did not answer within %s", a[0], a[1])
	}
	return fmt.Errorf("unknown verb %q", verb)
}

// serveDNS answers every A query with 203.0.113.80, over UDP and TCP.
func serveDNS(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var n uint16
				for binary.Read(c, binary.BigEndian, &n) == nil {
					q := make([]byte, n)
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					r := answer(q, c.RemoteAddr(), "tcp")
					binary.Write(c, binary.BigEndian, uint16(len(r)))
					c.Write(r)
				}
			}()
		}
	}()
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		pc.WriteTo(answer(append([]byte(nil), buf[:n]...), from, "udp"), from)
	}
}

func answer(q []byte, from net.Addr, proto string) []byte {
	if len(q) < 17 {
		return nil
	}
	var labels []string
	i := 12
	for i < len(q) && q[i] != 0 {
		l := int(q[i])
		if i+1+l > len(q) {
			return nil
		}
		labels = append(labels, string(q[i+1:i+1+l]))
		i += 1 + l
	}
	end := i + 5
	if end > len(q) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[i+1:])
	fmt.Println("query", strings.Join(labels, "."), "type", qtype, "from", from, proto)
	r := append([]byte(nil), q[:end]...)
	r[2], r[3] = 0x81, 0x80
	copy(r[6:12], []byte{0, 0, 0, 0, 0, 0})
	if qtype == 1 {
		r[7] = 1
		r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 203, 0, 113, 80)
	}
	return r
}

// lookup asks for an A record. With iface the query is tied to that interface
// the way systemd-resolved does it.
func lookup(server, name, iface string) error {
	d := net.Dialer{Timeout: 2 * time.Second}
	if iface != "" {
		d.Control = onInterface(iface)
	}
	c, err := d.Dial("udp", server)
	if err != nil {
		return err
	}
	defer c.Close()
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(append(q, byte(len(l))), l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	if _, err := c.Write(q); err != nil {
		return err
	}
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 || binary.BigEndian.Uint16(buf[6:]) == 0 {
		return fmt.Errorf("no address for %s", name)
	}
	fmt.Println(net.IP(buf[n-4 : n]))
	return nil
}
