// Copyright 2026 The uTLS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import "io"

// UtlsEarlyDataExtension carries the early_data extension (RFC 8446 4.2.10) in
// a hand-built ClientHelloSpec.
//
// It writes nothing until a resumed session actually permits 0-RTT: the
// connection decides that while loading the session -- the ticket has to allow
// early data, the cipher suite has to match and the ALPN has to be the same one
// -- and enables the extension only then. That is what a browser looks like:
// Chrome's first ClientHello to an origin has no early_data, and the resumed
// one does.
//
// Place it anywhere in the spec except last; pre_shared_key must be last.
type UtlsEarlyDataExtension struct {
	enabled bool
}

// SetEnabled is called by the connection once it knows whether this handshake
// will offer early data.
func (e *UtlsEarlyDataExtension) SetEnabled(v bool) { e.enabled = v }

// Enabled reports whether this handshake offers early data.
func (e *UtlsEarlyDataExtension) Enabled() bool { return e.enabled }

func (e *UtlsEarlyDataExtension) writeToUConn(uc *UConn) error { return nil }

func (e *UtlsEarlyDataExtension) Len() int {
	if !e.enabled {
		return 0
	}
	return 4 // type + length, the body is empty
}

func (e *UtlsEarlyDataExtension) Read(b []byte) (int, error) {
	if !e.enabled {
		return 0, io.EOF
	}
	if len(b) < e.Len() {
		return 0, io.ErrShortBuffer
	}
	b[0] = byte(extensionEarlyData >> 8)
	b[1] = byte(extensionEarlyData)
	b[2] = 0
	b[3] = 0
	return e.Len(), io.EOF
}

// applyEarlyData tells any early_data extension in the spec whether this
// handshake offers early data. Called after the session is loaded and before
// the ClientHello is marshaled.
func (uconn *UConn) applyEarlyData(offered bool) {
	uconn.HandshakeState.Hello.EarlyData = offered
	for _, ext := range uconn.Extensions {
		if ed, ok := ext.(*UtlsEarlyDataExtension); ok {
			ed.SetEnabled(offered)
		}
	}
}
