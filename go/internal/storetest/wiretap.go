// SPDX-License-Identifier: Apache-2.0

package storetest

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// SQLTap records SQL statements sent over a local plaintext TCP connection to
// MySQL or PostgreSQL without modifying traffic or requiring DB privileges.
type SQLTap struct {
	Addr string

	mu     sync.Mutex
	stmts  []string
	ln     net.Listener
	wg     sync.WaitGroup
	closed chan struct{}
}

// Reset clears recorded statements.
func (tap *SQLTap) Reset() {
	tap.mu.Lock()
	tap.stmts = nil
	tap.mu.Unlock()
}

// Statements returns a copy of all recorded SQL statements since open or Reset.
func (tap *SQLTap) Statements() []string {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	out := make([]string, len(tap.stmts))
	copy(out, tap.stmts)
	return out
}

func (tap *SQLTap) record(sql string) {
	sql = strings.TrimSpace(sql)
	if sql == "" {
		return
	}
	tap.mu.Lock()
	tap.stmts = append(tap.stmts, sql)
	tap.mu.Unlock()
}

// StartMySQLTap starts a transparent TCP proxy to upstreamAddr that records
// MySQL COM_QUERY (0x03) and COM_STMT_PREPARE (0x16) statements in order.
func StartMySQLTap(t *testing.T, upstreamAddr string) *SQLTap {
	t.Helper()
	return startTap(t, upstreamAddr, sniffMySQL)
}

// StartPostgresTap starts a transparent TCP proxy to upstreamAddr that records
// PostgreSQL v3 Simple Query ('Q') and Extended Query ('P'+'B') statements in
// execution order.
func StartPostgresTap(t *testing.T, upstreamAddr string) *SQLTap {
	t.Helper()
	return startTap(t, upstreamAddr, sniffPostgres)
}

func startTap(t *testing.T, upstreamAddr string, sniff func(r io.Reader, record func(string))) *SQLTap {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	tap := &SQLTap{
		Addr:   ln.Addr().String(),
		ln:     ln,
		closed: make(chan struct{}),
	}
	t.Cleanup(func() {
		close(tap.closed)
		_ = ln.Close()
		tap.wg.Wait()
	})
	tap.wg.Add(1)
	go func() {
		defer tap.wg.Done()
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			tap.wg.Add(1)
			go func() {
				defer tap.wg.Done()
				tap.proxy(client, upstreamAddr, sniff)
			}()
		}
	}()
	return tap
}

func (tap *SQLTap) proxy(client net.Conn, upstreamAddr string, sniff func(io.Reader, func(string))) {
	defer func() { _ = client.Close() }()
	server, err := net.Dial("tcp", upstreamAddr)
	if err != nil {
		return
	}
	defer func() { _ = server.Close() }()

	pr, pw := io.Pipe()
	var done sync.WaitGroup
	done.Add(2)
	go func() {
		defer done.Done()
		sniff(pr, tap.record)
		_, _ = io.Copy(io.Discard, pr)
	}()
	go func() {
		defer done.Done()
		_, _ = io.Copy(client, server)
		_ = client.Close()
	}()
	_, _ = io.Copy(io.MultiWriter(server, pw), client)
	_ = pw.Close()
	_ = server.Close()
	done.Wait()
}

func sniffMySQL(r io.Reader, record func(string)) {
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		pktLen := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		seq := hdr[3]
		if pktLen == 0 {
			continue
		}
		payload := make([]byte, pktLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return
		}
		// New client commands always start with sequence_id 0 (auth packets use >= 1).
		if seq == 0 && len(payload) > 1 && (payload[0] == 0x03 || payload[0] == 0x16) {
			record(string(payload[1:]))
		}
	}
}

func sniffPostgres(r io.Reader, record func(string)) {
	// Skip initial SSLRequest / GSSENCRequest / StartupMessage packets.
	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return
		}
		total := int(binary.BigEndian.Uint32(lenBuf[:]))
		if total < 8 {
			return
		}
		body := make([]byte, total-4)
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		code := binary.BigEndian.Uint32(body[:4])
		if code == 196608 { // Protocol 3.0 StartupMessage
			break
		}
	}

	stmts := map[string]string{}
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		msgType := hdr[0]
		total := int(binary.BigEndian.Uint32(hdr[1:5]))
		if total < 4 {
			return
		}
		body := make([]byte, total-4)
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		switch msgType {
		case 'Q': // Simple Query
			record(strings.TrimRight(string(body), "\x00"))
		case 'P': // Parse: stmtName\0query\0...
			name, rest, ok := cutCString(body)
			if !ok {
				continue
			}
			query, _, ok := cutCString(rest)
			if ok {
				stmts[name] = query
			}
		case 'B': // Bind: portalName\0stmtName\0...
			_, rest, ok := cutCString(body)
			if !ok {
				continue
			}
			stmtName, _, ok := cutCString(rest)
			if ok {
				if q := stmts[stmtName]; q != "" {
					record(q)
				}
			}
		case 'C': // Close
			if len(body) > 1 && body[0] == 'S' {
				if name, _, ok := cutCString(body[1:]); ok {
					delete(stmts, name)
				}
			}
		case 'X': // Terminate
			return
		}
	}
}

func cutCString(b []byte) (string, []byte, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, false
	}
	return string(b[:i]), b[i+1:], true
}
