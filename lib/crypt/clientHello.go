package crypt

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
)

// ReadClientHelloSNI reads up to 4 TLS Handshake records (total payload <= 16KB)
// from c (after optional pre-read prefix bytes), reassembling fragmented multi-record
// ClientHello messages, and returns the SNI hostname alongside all raw bytes read.
func ReadClientHelloSNI(c net.Conn, prefix ...byte) (string, []byte, bool) {
	const (
		maxTLSRecordBytes = 16384
		maxRecords        = 4
	)
	var rawAll []byte
	var handshakeAll []byte
	remPrefix := prefix

	readExact := func(dst []byte) error {
		off := 0
		if len(remPrefix) > 0 {
			n := copy(dst, remPrefix)
			remPrefix = remPrefix[n:]
			off += n
		}
		if off < len(dst) {
			_, err := io.ReadFull(c, dst[off:])
			return err
		}
		return nil
	}

	for rec := 0; rec < maxRecords; rec++ {
		var hdr [5]byte
		if err := readExact(hdr[:]); err != nil {
			if len(rawAll) == 0 && len(remPrefix) > 0 {
				rawAll = append(rawAll, remPrefix...)
			}
			return "", rawAll, false
		}
		if hdr[0] != 0x16 {
			rawAll = append(rawAll, hdr[:]...)
			return "", rawAll, false
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || len(handshakeAll)+recLen > maxTLSRecordBytes {
			rawAll = append(rawAll, hdr[:]...)
			return "", rawAll, false
		}
		payload := make([]byte, recLen)
		if err := readExact(payload); err != nil {
			rawAll = append(rawAll, hdr[:]...)
			return "", rawAll, false
		}
		rawAll = append(rawAll, hdr[:]...)
		rawAll = append(rawAll, payload...)
		handshakeAll = append(handshakeAll, payload...)

		if handshakeAll[0] != 1 {
			return "", rawAll, false
		}
		if len(handshakeAll) >= 4 {
			msgLen := int(handshakeAll[1])<<16 | int(handshakeAll[2])<<8 | int(handshakeAll[3])
			if msgLen <= 0 || 4+msgLen > maxTLSRecordBytes {
				return "", rawAll, false
			}
			if len(handshakeAll) >= 4+msgLen {
				hello := new(ClientHelloMsg)
				if hello.Unmarshal(append([]byte(nil), handshakeAll...)) {
					return hello.GetServerName(), rawAll, true
				}
				return "", rawAll, false
			}
		}
	}
	return "", rawAll, false
}

type CurveID uint16
type SignatureScheme uint16

const (
	statusTypeOCSP               uint8  = 1
	extensionServerName          uint16 = 0
	extensionStatusRequest       uint16 = 5
	extensionSupportedCurves     uint16 = 10
	extensionSupportedPoints     uint16 = 11
	extensionSignatureAlgorithms uint16 = 13
	extensionALPN                uint16 = 16
	extensionSCT                 uint16 = 18 // https://tools.ietf.org/html/rfc6962#section-6
	extensionSessionTicket       uint16 = 35
	extensionNextProtoNeg        uint16 = 13172 // not IANA assigned
	extensionRenegotiationInfo   uint16 = 0xff01
	scsvRenegotiation            uint16 = 0x00ff
)

type ClientHelloMsg struct {
	raw                          []byte
	vers                         uint16
	random                       []byte
	sessionId                    []byte
	cipherSuites                 []uint16
	compressionMethods           []uint8
	nextProtoNeg                 bool
	serverName                   string
	ocspStapling                 bool
	scts                         bool
	supportedCurves              []CurveID
	supportedPoints              []uint8
	ticketSupported              bool
	sessionTicket                []uint8
	supportedSignatureAlgorithms []SignatureScheme
	secureRenegotiation          []byte
	secureRenegotiationSupported bool
	alpnProtocols                []string
}

func (m *ClientHelloMsg) GetServerName() string {
	return m.serverName
}

func (m *ClientHelloMsg) Unmarshal(data []byte) bool {
	if len(data) < 42 {
		return false
	}
	// Handshake type must be ClientHello (0x01)
	if data[0] != 1 {
		return false
	}
	msgLen := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if msgLen <= 0 || 4+msgLen > len(data) {
		return false
	}
	data = data[:4+msgLen]

	m.raw = data
	m.vers = uint16(data[4])<<8 | uint16(data[5])
	m.random = data[6:38]
	sessionIdLen := int(data[38])
	if sessionIdLen > 32 || len(data) < 39+sessionIdLen {
		return false
	}
	m.sessionId = data[39 : 39+sessionIdLen]
	data = data[39+sessionIdLen:]
	if len(data) < 2 {
		return false
	}
	// cipherSuiteLen is the number of bytes of cipher suite numbers. Since
	// they are uint16s, the number must be even.
	cipherSuiteLen := int(data[0])<<8 | int(data[1])
	if cipherSuiteLen%2 == 1 || len(data) < 2+cipherSuiteLen {
		return false
	}
	numCipherSuites := cipherSuiteLen / 2
	m.cipherSuites = make([]uint16, numCipherSuites)
	for i := 0; i < numCipherSuites; i++ {
		m.cipherSuites[i] = uint16(data[2+2*i])<<8 | uint16(data[3+2*i])
		if m.cipherSuites[i] == scsvRenegotiation {
			m.secureRenegotiationSupported = true
		}
	}
	data = data[2+cipherSuiteLen:]
	if len(data) < 1 {
		return false
	}
	compressionMethodsLen := int(data[0])
	if len(data) < 1+compressionMethodsLen {
		return false
	}
	m.compressionMethods = data[1 : 1+compressionMethodsLen]
	data = data[1+compressionMethodsLen:]

	m.nextProtoNeg = false
	m.serverName = ""
	m.ocspStapling = false
	m.ticketSupported = false
	m.sessionTicket = nil
	m.supportedSignatureAlgorithms = nil
	m.alpnProtocols = nil
	m.scts = false

	if len(data) == 0 {
		// ClientHello is optionally followed by extension data
		return true
	}
	if len(data) < 2 {
		return false
	}

	extensionsLength := int(data[0])<<8 | int(data[1])
	data = data[2:]
	if extensionsLength > len(data) {
		return false
	}
	data = data[:extensionsLength]

	for len(data) != 0 {
		if len(data) < 4 {
			return false
		}
		extension := uint16(data[0])<<8 | uint16(data[1])
		length := int(data[2])<<8 | int(data[3])
		data = data[4:]
		if len(data) < length {
			return false
		}

		if extension == extensionServerName {
			d := data[:length]
			if len(d) < 2 {
				return false
			}
			namesLen := int(d[0])<<8 | int(d[1])
			d = d[2:]
			if len(d) != namesLen {
				return false
			}
			for len(d) > 0 {
				if len(d) < 3 {
					return false
				}
				nameType := d[0]
				nameLen := int(d[1])<<8 | int(d[2])
				d = d[3:]
				if len(d) < nameLen {
					return false
				}
				if nameType == 0 {
					m.serverName = string(d[:nameLen])
					// RFC 6066 section 3: SNI must not end with a trailing dot or contain control chars
					if strings.HasSuffix(m.serverName, ".") || strings.ContainsAny(m.serverName, "\r\n\x00 ") {
						m.serverName = ""
						return false
					}
					break
				}
				d = d[nameLen:]
			}
		}
		data = data[length:]
	}

	return true
}
