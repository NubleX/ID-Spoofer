package vpn

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/proxy"
)

// In full mode an external program must not reach its server by itself: its
// traffic would go into the tunnel it is building. Exempting its account
// would exempt everything else that account runs. So the program talks to a
// relay in this process, and only this process goes around the tunnel.

// via returns how external programs must reach the internet, or nil when they
// may connect by themselves.
func (e Env) via() DialFunc {
	if e.Via != nil {
		return e.Via
	}
	if e.Out.Bypasses() {
		return e.Out.Dial
	}
	return nil
}

// relaySocks opens a SOCKS port for an external program, if it needs one.
func (e Env) relaySocks() (*SocksServer, error) {
	dial := e.via()
	if dial == nil {
		return nil, nil
	}
	return ServeSocks("127.0.0.1:0", dial)
}

// PipeArg is the hidden command that connects ssh to a relay.
const PipeArg = "__vpn-pipe"

// proxyCommand is the ssh option that sends its connection through a relay.
func proxyCommand(relay string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(self, "\"'$`%\n") {
		return "", fmt.Errorf("the path of this program has characters ssh cannot handle: %s", self)
	}
	return fmt.Sprintf("ProxyCommand=\"%s\" %s %s %%h %%p", self, PipeArg, relay), nil
}

// RunPipe connects standard input and output to host:port through a relay.
func RunPipe(relay, host, port string, in io.Reader, out io.Writer) error {
	d, err := proxy.SOCKS5("tcp", relay, nil, nil)
	if err != nil {
		return err
	}
	c, err := d.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	defer c.Close()
	go func() {
		io.Copy(c, in)
		if t, ok := c.(*net.TCPConn); ok {
			t.CloseWrite()
		}
	}()
	_, err = io.Copy(out, c)
	return err
}

// udpRelay forwards datagrams from one local program to one server.
type udpRelay struct {
	pc   net.PacketConn
	stop context.CancelFunc
}

func (r *udpRelay) Close() error { r.stop(); return r.pc.Close() }

func (r *udpRelay) addr() string { return r.pc.LocalAddr().String() }

func relayDatagrams(server string, dial DialFunc) (*udpRelay, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	roomy(pc)
	ctx, stop := context.WithCancel(context.Background())
	go func() {
		var mu sync.Mutex
		peers := map[string]net.Conn{}
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			key := from.String()
			mu.Lock()
			far := peers[key]
			mu.Unlock()
			if far == nil {
				if far, err = dial(ctx, "udp", server); err != nil {
					continue
				}
				mu.Lock()
				peers[key] = far
				mu.Unlock()
				end := context.AfterFunc(ctx, func() { far.Close() })
				go func() {
					defer end()
					defer far.Close()
					b := make([]byte, 65535)
					for {
						n, err := far.Read(b)
						if err != nil {
							mu.Lock()
							delete(peers, key)
							mu.Unlock()
							return
						}
						pc.WriteTo(b[:n], from)
					}
				}()
			}
			far.Write(buf[:n])
		}
	}()
	return &udpRelay{pc, stop}, nil
}

// roomy gives a local UDP socket buffers for bursts. macOS starts with small
// ones, and every datagram dropped here makes TCP inside the tunnel wait.
func roomy(c any) {
	if u, ok := c.(interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	}); ok {
		u.SetReadBuffer(4 << 20)
		u.SetWriteBuffer(4 << 20)
	}
}

// firstPort reads a Hysteria server address, which may list several ports.
func firstPort(server string) (host, port string, err error) {
	if strings.Contains(server, "://") {
		return "", "", fmt.Errorf("write the Hysteria server as host:port, with auth and tls as separate settings")
	}
	host, port, err = net.SplitHostPort(server)
	if err != nil {
		host, port = strings.Trim(server, "[]"), "443"
	}
	port, _, _ = strings.Cut(port, ",")
	port, _, _ = strings.Cut(port, "-")
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || host == "" {
		return "", "", fmt.Errorf("the Hysteria server must be host:port")
	}
	return host, port, nil
}
