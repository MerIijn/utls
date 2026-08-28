package tls

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
)

// extensionTrustAnchors is the trust_anchors extension
// (draft-ietf-tls-trust-anchor-ids). Chrome ships it from version 152.
const extensionTrustAnchors uint16 = 0xca34

// TrustAnchorsExtension carries the list of trust anchor identifiers a client
// will accept, each an opaque byte string with a one-byte length prefix, inside
// a two-byte-length list.
//
// Chrome draws a fresh order for the list on every connection, the same way it
// shuffles its extensions, so a fixed order is a tell across correlated
// connections. Set Shuffle to reproduce that; the order is drawn once per
// connection, when the ClientHello is built, and IDs itself is never reordered
// so a spec shared between connections stays safe to reuse.
type TrustAnchorsExtension struct {
	IDs     [][]byte
	Shuffle bool

	order [][]byte // this connection's order; empty until the hello is built
}

func (e *TrustAnchorsExtension) list() [][]byte {
	if len(e.order) > 0 {
		return e.order
	}
	return e.IDs
}

func (e *TrustAnchorsExtension) bodyLen() int {
	n := 0
	for _, id := range e.IDs {
		n += 1 + len(id)
	}
	return n
}

func (e *TrustAnchorsExtension) Len() int {
	return 4 + 2 + e.bodyLen()
}

func (e *TrustAnchorsExtension) writeToUConn(uc *UConn) error {
	ids := make([][]byte, len(e.IDs))
	copy(ids, e.IDs)
	if e.Shuffle && len(ids) > 1 {
		// Fisher-Yates, drawn from the connection's own randomness so the order
		// is per-connection rather than per-process.
		var buf [4]byte
		for i := len(ids) - 1; i > 0; i-- {
			if _, err := io.ReadFull(uc.config.rand(), buf[:]); err != nil {
				return err
			}
			j := int(binary.BigEndian.Uint32(buf[:]) % uint32(i+1))
			ids[i], ids[j] = ids[j], ids[i]
		}
	}
	e.order = ids
	return nil
}

func (e *TrustAnchorsExtension) Read(b []byte) (int, error) {
	if len(b) < e.Len() {
		return 0, io.ErrShortBuffer
	}
	body := e.bodyLen()
	binary.BigEndian.PutUint16(b[0:], extensionTrustAnchors)
	binary.BigEndian.PutUint16(b[2:], uint16(2+body))
	binary.BigEndian.PutUint16(b[4:], uint16(body))
	n := 6
	for _, id := range e.list() {
		b[n] = byte(len(id))
		n++
		n += copy(b[n:], id)
	}
	return e.Len(), io.EOF
}

// UnmarshalJSON accepts {"trust_anchors": ["d6790901", ...]} so the extension
// can appear in a JSON-described ClientHello like the rest.
func (e *TrustAnchorsExtension) UnmarshalJSON(data []byte) error {
	var ta struct {
		IDs     []string `json:"trust_anchors"`
		Shuffle bool     `json:"shuffle"`
	}
	if err := json.Unmarshal(data, &ta); err != nil {
		return err
	}
	e.IDs = nil
	for _, id := range ta.IDs {
		raw, err := hex.DecodeString(id)
		if err != nil {
			return err
		}
		e.IDs = append(e.IDs, raw)
	}
	e.Shuffle = ta.Shuffle
	return nil
}

func (e *TrustAnchorsExtension) Write(_ []byte) (int, error) { return 0, nil }
