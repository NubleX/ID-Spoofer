package vpn

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WireGuard is easy to recognise and needs UDP. An exit of ID-Spoofer also
// accepts it wrapped: inside QUIC, which looks like ordinary web traffic over
// UDP, or inside TLS over TCP, which also passes Tor, SSH and proxies. The
// wrapping only hides and carries; WireGuard still does the encryption.

// Ways to carry WireGuard.
const (
	WrapUDP  = "udp"
	WrapQUIC = "quic"
	WrapTLS  = "tls"
)

// Wrap is where an exit accepts wrapped WireGuard, and the key its TLS
// certificate must carry. A client config holds it as a comment, so other
// WireGuard programs still read the file.
type Wrap struct {
	Port int
	Key  ed25519.PublicKey
}

const wrapComment = "# idspoof-wrap ="

// String is the comment line.
func (w Wrap) String() string {
	return fmt.Sprintf("%s %d %s", wrapComment, w.Port, base64.StdEncoding.EncodeToString(w.Key))
}

func parseWrap(line string) (*Wrap, error) {
	f := strings.Fields(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), wrapComment)))
	if len(f) != 2 {
		return nil, errors.New("idspoof-wrap needs a port and a key")
	}
	port, err := strconv.Atoi(f[0])
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("idspoof-wrap has a bad port")
	}
	k, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil, errors.New("idspoof-wrap has a bad key")
	}
	return &Wrap{port, ed25519.PublicKey(k)}, nil
}

// wrapKey is the exit's TLS key. It follows from its WireGuard key, so it
// needs no file of its own and clients can pin it.
func wrapKey(wgPrivate [32]byte) ed25519.PrivateKey {
	seed := sha256.Sum256(append([]byte("idspoof wrap key\x00"), wgPrivate[:]...))
	return ed25519.NewKeyFromSeed(seed[:])
}

// WrapFor is what clients of an exit need to know.
func WrapFor(wgPrivate [32]byte, port int) Wrap {
	return Wrap{port, wrapKey(wgPrivate).Public().(ed25519.PublicKey)}
}

func serverTLS(k ed25519.PrivateKey, proto string) (*tls.Config, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, err
	}
	name := make([]byte, 6)
	rand.Read(name)
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: fmt.Sprintf("%x", name)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}},
		MinVersion: tls.VersionTLS13, NextProtos: []string{proto}}, nil
}

// clientTLS accepts exactly the exit's key: there is no authority to ask.
func clientTLS(w Wrap, host, proto string) *tls.Config {
	sni := ""
	if net.ParseIP(host) == nil {
		sni = host
	}
	return &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS13, NextProtos: []string{proto},
		InsecureSkipVerify: true, // replaced by the check of the key below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the exit sent no certificate")
			}
			if k, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey); !ok || !k.Equal(w.Key) {
				return errors.New("this is not the exit's key")
			}
			return nil
		}}
}

// frameConn carries datagrams over a stream, each behind its length.
type frameConn struct {
	net.Conn
	r   *bufio.Reader
	wmu sync.Mutex
}

func newFrameConn(c net.Conn) *frameConn { return &frameConn{Conn: c, r: bufio.NewReaderSize(c, 4096)} }

func (f *frameConn) Read(p []byte) (int, error) {
	var h [2]byte
	if _, err := io.ReadFull(f.r, h[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n > len(p) {
		if _, err := f.r.Discard(n); err != nil {
			return 0, err
		}
		return 0, errors.New("datagram too large")
	}
	return io.ReadFull(f.r, p[:n])
}

func (f *frameConn) Write(p []byte) (int, error) {
	if len(p) > 65535 {
		return 0, errors.New("datagram too large")
	}
	b := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(b, uint16(len(p)))
	copy(b[2:], p)
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if _, err := f.Conn.Write(b); err != nil {
		return 0, err
	}
	return len(p), nil
}

// dialWrapTLS reaches an exit's wrapped WireGuard over TCP.
func dialWrapTLS(ctx context.Context, host string, w Wrap, out Outbound) (net.Conn, error) {
	c, err := out.Dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(w.Port)))
	if err != nil {
		return nil, err
	}
	t := tls.Client(c, clientTLS(w, host, "h2"))
	if err := t.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, fmt.Errorf("TLS: %w", err)
	}
	return newFrameConn(t), nil
}

// The exit side. Every wrapped client gets its own UDP socket towards the
// exit's WireGuard port, so the engine sees an ordinary client.

const (
	wrapClients = 128
	wrapIdle    = 3 * time.Minute
)

type wrapServer struct {
	target string
	logf   Logf
	n      atomic.Int32
	stop   []io.Closer
}

// serveWrap starts what it can of QUIC and TLS on port. Neither is needed for
// plain WireGuard, so a busy port is only reported.
func serveWrap(wg [32]byte, port, target int, logf Logf) *wrapServer {
	s := &wrapServer{target: net.JoinHostPort("127.0.0.1", strconv.Itoa(target)), logf: logf}
	k := wrapKey(wg)
	if cfg, err := serverTLS(k, "h2"); err == nil {
		if l, err := net.Listen("tcp", ":"+strconv.Itoa(port)); err != nil {
			logf("no WireGuard inside TLS: %v", err)
		} else {
			s.stop = append(s.stop, l)
			go s.acceptTLS(l, cfg)
		}
	}
	if cfg, err := serverTLS(k, "h3"); err == nil {
		if c, err := listenQUIC(port, cfg, s); err != nil {
			logf("no WireGuard inside QUIC: %v", err)
		} else {
			s.stop = append(s.stop, c)
		}
	}
	return s
}

func (s *wrapServer) Close() error {
	if s == nil {
		return nil
	}
	for _, c := range s.stop {
		c.Close()
	}
	return nil
}

func (s *wrapServer) acceptTLS(l net.Listener, cfg *tls.Config) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			t := tls.Server(c, cfg)
			c.SetDeadline(time.Now().Add(15 * time.Second))
			if err := t.Handshake(); err != nil {
				c.Close()
				return
			}
			c.SetDeadline(time.Time{})
			s.carry(newFrameConn(t))
		}()
	}
}

// carry passes datagrams between a wrapped client and the WireGuard port.
func (s *wrapServer) carry(c net.Conn) {
	defer c.Close()
	if s.n.Add(1) > wrapClients {
		s.n.Add(-1)
		return
	}
	defer s.n.Add(-1)
	wg, err := net.Dial("udp", s.target)
	if err != nil {
		return
	}
	roomy(wg)
	defer wg.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 65535)
		for {
			wg.SetReadDeadline(time.Now().Add(wrapIdle))
			n, err := wg.Read(b)
			if err != nil {
				c.Close()
				return
			}
			if _, err := c.Write(b[:n]); err != nil {
				return
			}
		}
	}()
	b := make([]byte, 65535)
	for {
		c.SetReadDeadline(time.Now().Add(wrapIdle))
		n, err := c.Read(b)
		if err != nil {
			break
		}
		wg.Write(b[:n])
	}
	wg.Close()
	<-done
}
