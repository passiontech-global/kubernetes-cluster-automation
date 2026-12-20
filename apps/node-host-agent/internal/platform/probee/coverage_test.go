package probee

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestListResourceVersion(t *testing.T) {
	if rv, ok := ListResourceVersion([]byte(`{"metadata":{"resourceVersion":"12345"}}`)); !ok || rv != 12345 {
		t.Fatalf("valid RV = (%d,%v), want (12345,true)", rv, ok)
	}
	if _, ok := ListResourceVersion([]byte(`not-json`)); ok {
		t.Fatal("invalid JSON should return false")
	}
	if _, ok := ListResourceVersion([]byte(`{"metadata":{"resourceVersion":"abc"}}`)); ok {
		t.Fatal("non-numeric RV should return false")
	}
	if _, ok := ListResourceVersion([]byte(`{}`)); ok {
		t.Fatal("missing RV should return false")
	}
	// Lenient json/v2 options: lone surrogate & duplicate keys in skipped items must not fail RV extraction.
	lenient := []byte(`{"metadata":{"resourceVersion":"987"},"items":[{"msg":"\uD83D","dup":1,"dup":2}]}`)
	if rv, ok := ListResourceVersion(lenient); !ok || rv != 987 {
		t.Fatalf("lenient RV = (%d,%v), want (987,true)", rv, ok)
	}
}

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pgbouncer-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
}

func readPGStartupOrSSL(c net.Conn) (isSSL bool, ok bool) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return false, false
	}
	n := int(binary.BigEndian.Uint32(lenBuf[:]))
	if n < 8 || n > 4096 {
		return false, false
	}
	payload := make([]byte, n-4)
	if _, err := io.ReadFull(c, payload); err != nil {
		return false, false
	}
	return bytes.Equal(payload, []byte{0x04, 0xd2, 0x16, 0x2f}), true
}

func TestPGWireProbe(t *testing.T) {
	ssl := PGSSLRequest()
	if len(ssl) != 8 || binary.BigEndian.Uint32(ssl[:4]) != 8 || binary.BigEndian.Uint32(ssl[4:]) != 80877103 {
		t.Fatalf("unexpected PGSSLRequest: %x", ssl)
	}
	msg := PGStartupMessage("postgres", "postgres")
	if len(msg) < 8 || msg[4] != 0 || msg[5] != 3 {
		t.Fatalf("unexpected PGStartupMessage: %x", msg)
	}

	for _, b := range []byte{'R', 'S', 'N', 'K'} {
		if !PGFirstByteOK(b) {
			t.Fatalf("PGFirstByteOK(%q) = false, want true", b)
		}
	}
	if PGFirstByteOK('E') {
		t.Fatal("PGFirstByteOK('E') = true, want false")
	}

	// Start a local TCP listener that declines SSL ('N') then responds 'R' then 'E'.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	replies := make(chan byte, 2)
	replies <- 'R'
	replies <- 'E'
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				for {
					isSSL, ok := readPGStartupOrSSL(conn)
					if !ok {
						return
					}
					if isSSL {
						_, _ = conn.Write([]byte{'N'})
						continue
					}
					select {
					case b := <-replies:
						_, _ = conn.Write([]byte{b})
					default:
					}
					return
				}
			}(c)
		}
	}()

	if !PGWireProbe(context.Background(), ln.Addr().String()) {
		t.Fatal("expected PGWireProbe('R') to return true")
	}
	if PGWireProbeWithTimeout(context.Background(), ln.Addr().String(), time.Second) {
		t.Fatal("expected PGWireProbeWithTimeout('E') to return false")
	}
	// Closed/unreachable port returns false.
	if PGWireProbeWithTimeout(context.Background(), "127.0.0.1:1", 50*time.Millisecond) {
		t.Fatal("expected closed port probe to return false")
	}
}

func TestPGWireProbeTLSNegotiation(t *testing.T) {
	tlsCfg := selfSignedTLSConfig(t)

	startTLSServer := func(reply byte) string {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					isSSL, ok := readPGStartupOrSSL(conn)
					if !ok || !isSSL {
						return
					}
					if _, err := conn.Write([]byte{'S'}); err != nil {
						return
					}
					tc := tls.Server(conn, tlsCfg)
					if err := tc.HandshakeContext(t.Context()); err != nil {
						return
					}
					defer func() { _ = tc.Close() }()
					if isSSL2, ok2 := readPGStartupOrSSL(tc); !ok2 || isSSL2 {
						return
					}
					_, _ = tc.Write([]byte{reply})
				}(c)
			}
		}()
		return ln.Addr().String()
	}

	okAddr := startTLSServer('R')
	if !PGWireProbe(context.Background(), okAddr) {
		t.Fatal("expected PGWireProbe to auto-upgrade on 'S' with self-signed cert")
	}
	if !PGWireProbeWithTLS(context.Background(), okAddr, time.Second, "require") {
		t.Fatal("expected PGWireProbeWithTLS('require') to succeed on 'S'")
	}
	if PGWireProbeWithTLS(context.Background(), okAddr, time.Second, "disable") {
		t.Fatal("expected PGWireProbeWithTLS('disable') to fail against SSL-only server")
	}
	if PGWireProbeWithTLS(context.Background(), okAddr, time.Second, "verify-full") {
		t.Fatal("expected PGWireProbeWithTLS('verify-full') to reject untrusted self-signed cert")
	}

	errAddr := startTLSServer('E')
	if PGWireProbeWithTLS(context.Background(), errAddr, time.Second, "require") {
		t.Fatal("expected 'E' over TLS to return false")
	}

	// Plaintext server replying 'N' works under default "prefer", fails under "require",
	// and works under "disable" (without SSLRequest).
	plainLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plainLn.Close() })
	go func() {
		for {
			c, err := plainLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				for {
					isSSL, ok := readPGStartupOrSSL(conn)
					if !ok {
						return
					}
					if isSSL {
						_, _ = conn.Write([]byte{'N'})
						continue
					}
					_, _ = conn.Write([]byte{'R'})
					return
				}
			}(c)
		}
	}()

	if !PGWireProbe(context.Background(), plainLn.Addr().String()) {
		t.Fatal("expected PGWireProbe('N' fallback) to succeed")
	}
	if PGWireProbeWithTLS(context.Background(), plainLn.Addr().String(), time.Second, "require") {
		t.Fatal("expected PGWireProbeWithTLS('require') to fail when server replies 'N'")
	}
	if !PGWireProbeWithTLS(context.Background(), plainLn.Addr().String(), time.Second, "disable") {
		t.Fatal("expected PGWireProbeWithTLS('disable') to succeed on plaintext server")
	}
}

func TestPGWireProbeHonorsContextDeadlineAndCancel(t *testing.T) {
	// Listener accepts connections, reads, and holds open silently without replying.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan struct{}, 2)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				// Wait for the client's 8-byte PGSSLRequest so the cancel arm
				// fires deterministically while the client blocks on ReadFull.
				var req [8]byte
				_, _ = io.ReadFull(conn, req[:])
				select {
				case accepted <- struct{}{}:
				default:
				}
				<-done
			}(c)
		}
	}()

	// 1. Tighter ctx.Deadline() overrides long timeout.
	ctxDL, cancelDL := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancelDL()
	start := time.Now()
	if PGWireProbeWithTimeout(ctxDL, ln.Addr().String(), 5*time.Second) {
		t.Fatal("expected silent listener to fail on ctx deadline")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("PGWireProbeWithTimeout took %v — ctx.Deadline() ignored", elapsed)
	}

	// 2. Active ctx cancellation unblocks in-flight ReadFull immediately via AfterFunc.
	// Drain any buffered signal from step 1 before starting step 2.
	select {
	case <-accepted:
	default:
	}
	ctxCancel, cancel := context.WithCancel(context.Background())
	go func() {
		<-accepted
		cancel()
	}()
	start = time.Now()
	if PGWireProbeWithTimeout(ctxCancel, ln.Addr().String(), 5*time.Second) {
		t.Fatal("expected silent listener to fail on ctx cancel")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("PGWireProbeWithTimeout took %v — ctx cancel did not close conn", elapsed)
	}
}
