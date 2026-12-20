// postgres.go — the Postgres wire-protocol liveness probe: a
// StartupMessage handshake whose first response byte proves the
// server (or pgbouncer frontend) actually speaks the protocol —
// the check that catches "port open, auth/backend dead" states a
// TCP connect cannot see.
package probee

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// pgAuthOK is the first-response-byte healthy set: 'R' auth request
// / 'S' param status / 'N' notice / 'K' backend key.
const pgAuthOK = "RSNK"

// PGSSLRequest returns the 8-byte PostgreSQL SSLRequest packet
// (length=8, code=80877103).
func PGSSLRequest() []byte {
	return []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}
}

// PGStartupMessage builds the Postgres protocol-3.0 StartupMessage.
func PGStartupMessage(user, db string) []byte {
	params := "user\x00" + user + "\x00database\x00" + db + "\x00\x00"
	msg := append([]byte{0, 3, 0, 0}, params...) // 196608 big-endian
	pkt := make([]byte, 4, 4+len(msg))
	binary.BigEndian.PutUint32(pkt, uint32(len(msg)+4)) // length incl. itself
	return append(pkt, msg...)
}

// PGFirstByteOK classifies the first server response byte: 'R' auth
// request / 'S' param status / 'N' notice / 'K' backend key = healthy;
// 'E' (ErrorResponse, e.g. server_login_retry), RST or timeout = broken.
func PGFirstByteOK(b byte) bool {
	return strings.IndexByte(pgAuthOK, b) >= 0
}

// PGWireProbe is the native-Go port of lib.sh pg_wire_ok: send a
// Postgres StartupMessage (user=postgres db=postgres, protocol 3.0)
// after SSLRequest negotiation and check the first response byte — 'R'
// auth request / 'S' param status / 'N' notice / 'K' backend key =
// healthy; 'E' error, RST or timeout = broken (pgbouncer "server login
// has been failing"). The 8s dial+deadline budget matches the shell
// `timeout 8` parity.
func PGWireProbe(ctx context.Context, hostport string) bool {
	return PGWireProbeWithTimeout(ctx, hostport, 8*time.Second)
}

// PGWireProbeWithTimeout is PGWireProbe with an explicit dial+IO timeout
// (auto-negotiates TLS via SSLRequest and falls back to plaintext on 'N').
func PGWireProbeWithTimeout(ctx context.Context, hostport string, timeout time.Duration) bool {
	return PGWireProbeWithTLS(ctx, hostport, timeout, "prefer")
}

// PGWireProbeWithTLS is PGWireProbeWithTimeout with explicit sslmode control
// ("disable", "allow", "prefer", "require", "verify-ca", "verify-full").
// Empty sslMode defaults to "prefer" (auto-upgrade to TLS on 'S' with
// InsecureSkipVerify for self-signed/internal certs; plaintext fallback on 'N').
func PGWireProbeWithTLS(ctx context.Context, hostport string, timeout time.Duration, sslMode string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, "5432"
	}
	mode := strings.ToLower(strings.TrimSpace(sslMode))
	if mode == "" {
		mode = "prefer"
	}
	dl := probeDeadline(ctx, timeout)
	d := net.Dialer{Deadline: dl}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(dl)

	ioConn := conn
	if mode != "disable" {
		if _, err := conn.Write(PGSSLRequest()); err != nil {
			return false
		}
		var sslReply [1]byte
		if _, err := io.ReadFull(conn, sslReply[:]); err != nil {
			return false
		}
		switch sslReply[0] {
		case 'S':
			// sslmode=require/prefer/allow skip certificate verification (libpq parity);
			// verify-ca validates the chain against trusted CAs without hostname matching;
			// verify-full validates both chain and DNS/IP SAN match.
			tlsCfg := &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: mode != "verify-full", //nolint:gosec // G402: libpq sslmode=prefer/allow/require/verify-ca parity (verify-ca enforces CA chain via VerifyConnection below)
				ServerName:         host,
			}
			if mode == "verify-ca" {
				tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return errors.New("probee: missing peer certificate")
					}
					opts := x509.VerifyOptions{
						Intermediates: x509.NewCertPool(),
					}
					for _, ic := range cs.PeerCertificates[1:] {
						opts.Intermediates.AddCert(ic)
					}
					_, err := cs.PeerCertificates[0].Verify(opts)
					return err
				}
			}
			tlsConn := tls.Client(conn, tlsCfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				return false
			}
			ioConn = tlsConn
		case 'N':
			if mode == "require" || mode == "verify-ca" || mode == "verify-full" {
				return false
			}
		default:
			return false
		}
	}

	if _, err := ioConn.Write(PGStartupMessage("postgres", "postgres")); err != nil {
		return false
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(ioConn, b); err != nil {
		return false
	}
	return PGFirstByteOK(b[0])
}
