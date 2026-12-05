// probes_test.go — cdeps.PGWireOK postgres wire probe.

package cdeps_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

func serveMockPGWire(c net.Conn, reply byte) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	for {
		var lenBuf [4]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint32(lenBuf[:]))
		if n < 8 || n > 4096 {
			return
		}
		payload := make([]byte, n-4)
		if _, err := io.ReadFull(c, payload); err != nil {
			return
		}
		if bytes.Equal(payload, []byte{0x04, 0xd2, 0x16, 0x2f}) {
			_, _ = c.Write([]byte{'N'})
			continue
		}
		_, _ = c.Write([]byte{reply})
		return
	}
}

func TestPGWire(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback")
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveMockPGWire(c, 'R') // auth request = healthy
		}
	}()
	if !cdeps.PGWireOK(context.Background(), ln.Addr().String()) {
		t.Fatal("cdeps.PGWireOK rejected an R response")
	}
	ln2, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback")
	}
	defer func() { _ = ln2.Close() }()
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			go serveMockPGWire(c, 'E') // ErrorResponse = broken
		}
	}()
	if cdeps.PGWireOK(context.Background(), ln2.Addr().String()) {
		t.Fatal("cdeps.PGWireOK accepted an E response")
	}
}
