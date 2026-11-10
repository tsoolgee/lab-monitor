package netguard

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

var errNoSNI = errors.New("no SNI in ClientHello")

// readClientHello reads the first TLS record (must be a ClientHello) and returns
// its raw bytes plus the server_name. A ClientHello without SNI is refused.
func readClientHello(r *bufio.Reader) ([]byte, string, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, "", err
	}
	if hdr[0] != 0x16 { // handshake
		return nil, "", errors.New("not TLS")
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n < 4 || n > 16384 {
		return nil, "", errors.New("bad record length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, "", err
	}
	sni, err := parseSNI(body)
	if err != nil {
		return nil, "", err
	}
	return append(hdr, body...), sni, nil
}

// parseSNI extracts server_name from a ClientHello handshake message.
func parseSNI(b []byte) (string, error) {
	bad := errors.New("malformed ClientHello")
	if len(b) < 4 || b[0] != 0x01 { // client_hello
		return "", bad
	}
	hl := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	b = b[4:]
	if hl > len(b) {
		return "", bad // fragmented over several records: refuse (browsers don't do this)
	}
	b = b[:hl]
	// version(2) random(32)
	if len(b) < 34 {
		return "", bad
	}
	b = b[34:]
	skip := func(lenBytes int) bool {
		if len(b) < lenBytes {
			return false
		}
		l := 0
		for i := 0; i < lenBytes; i++ {
			l = l<<8 | int(b[i])
		}
		if len(b) < lenBytes+l {
			return false
		}
		b = b[lenBytes+l:]
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) { // session id, cipher suites, compression
		return "", bad
	}
	if len(b) < 2 {
		return "", errNoSNI
	}
	el := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if el > len(b) {
		return "", bad
	}
	b = b[:el]
	for len(b) >= 4 {
		typ := binary.BigEndian.Uint16(b)
		l := int(binary.BigEndian.Uint16(b[2:]))
		if 4+l > len(b) {
			return "", bad
		}
		data := b[4 : 4+l]
		b = b[4+l:]
		if typ != 0 { // server_name
			continue
		}
		if len(data) < 2 {
			return "", bad
		}
		data = data[2:] // list length
		for len(data) >= 3 {
			nt := data[0]
			nl := int(binary.BigEndian.Uint16(data[1:]))
			if 3+nl > len(data) {
				return "", bad
			}
			if nt == 0 {
				return string(data[3 : 3+nl]), nil
			}
			data = data[3+nl:]
		}
	}
	return "", errNoSNI
}
