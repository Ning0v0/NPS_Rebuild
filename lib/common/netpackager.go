package common

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
)

type NetPackager interface {
	Pack(writer io.Writer) (err error)
	UnPack(reader io.Reader) (err error)
}

const (
	ipV4       = 1
	domainName = 3
	ipV6       = 4
)

type UDPHeader struct {
	Rsv  uint16
	Frag uint8
	Addr *Addr
}

func NewUDPHeader(rsv uint16, frag uint8, addr *Addr) *UDPHeader {
	return &UDPHeader{
		Rsv:  rsv,
		Frag: frag,
		Addr: addr,
	}
}

type Addr struct {
	Type uint8
	Host string
	Port uint16
}

func (addr *Addr) String() string {
	return net.JoinHostPort(addr.Host, strconv.Itoa(int(addr.Port)))
}

func (addr *Addr) Decode(b []byte) error {
	if len(b) < 1 {
		return errors.New("decode error: empty buffer")
	}
	addr.Type = b[0]
	pos := 1
	switch addr.Type {
	case ipV4:
		if len(b) < pos+net.IPv4len+2 {
			return errors.New("decode error: truncated ipv4 address")
		}
		addr.Host = net.IP(b[pos : pos+net.IPv4len]).String()
		pos += net.IPv4len
	case ipV6:
		if len(b) < pos+net.IPv6len+2 {
			return errors.New("decode error: truncated ipv6 address")
		}
		addr.Host = net.IP(b[pos : pos+net.IPv6len]).String()
		pos += net.IPv6len
	case domainName:
		if len(b) < pos+1 {
			return errors.New("decode error: missing domain length")
		}
		addrlen := int(b[pos])
		if addrlen == 0 {
			return errors.New("decode error: empty domain name")
		}
		pos++
		if len(b) < pos+addrlen+2 {
			return errors.New("decode error: truncated domain address")
		}
		addr.Host = string(b[pos : pos+addrlen])
		pos += addrlen
	default:
		return errors.New("decode error: unsupported address type")
	}

	addr.Port = binary.BigEndian.Uint16(b[pos : pos+2])
	return nil
}

func (addr *Addr) Encode(b []byte) (int, error) {
	if len(b) < 7 {
		return 0, errors.New("encode error: buffer too small")
	}
	b[0] = addr.Type
	pos := 1
	switch addr.Type {
	case ipV4:
		if len(b) < pos+net.IPv4len+2 {
			return 0, errors.New("encode error: buffer too small for ipv4")
		}
		ip4 := net.ParseIP(addr.Host).To4()
		if ip4 == nil {
			ip4 = net.IPv4zero.To4()
		}
		pos += copy(b[pos:], ip4)
	case domainName:
		if len(addr.Host) > 255 || len(b) < pos+1+len(addr.Host)+2 {
			return 0, errors.New("encode error: domain too long or buffer too small")
		}
		b[pos] = byte(len(addr.Host))
		pos++
		pos += copy(b[pos:], []byte(addr.Host))
	case ipV6:
		if len(b) < pos+net.IPv6len+2 {
			return 0, errors.New("encode error: buffer too small for ipv6")
		}
		hostNoZone, _, _ := strings.Cut(addr.Host, "%")
		ip16 := net.ParseIP(hostNoZone).To16()
		if ip16 == nil {
			ip16 = net.IPv6zero.To16()
		}
		pos += copy(b[pos:], ip16)
	default:
		b[0] = ipV4
		copy(b[pos:pos+4], net.IPv4zero.To4())
		pos += 4
	}
	binary.BigEndian.PutUint16(b[pos:pos+2], addr.Port)
	pos += 2

	return pos, nil
}

func (h *UDPHeader) Write(w io.Writer) error {
	b := BufPoolUdp.Get().([]byte)
	defer BufPoolUdp.Put(b)

	binary.BigEndian.PutUint16(b[:2], h.Rsv)
	b[2] = h.Frag

	addr := h.Addr
	if addr == nil {
		addr = &Addr{}
	}
	length, err := addr.Encode(b[3:])
	if err != nil {
		return err
	}

	_, err = w.Write(b[:3+length])
	return err
}

type UDPDatagram struct {
	Header *UDPHeader
	Data   []byte
}

func ReadUDPDatagram(r io.Reader) (*UDPDatagram, error) {
	b := BufPoolMax.Get().([]byte)
	defer PutBufPoolMax(b)

	n, err := io.ReadFull(r, b[:5])
	if err != nil {
		return nil, err
	}

	header := &UDPHeader{
		Rsv:  binary.BigEndian.Uint16(b[:2]),
		Frag: b[2],
	}

	atype := b[3]
	hlen := 0
	switch atype {
	case ipV4:
		hlen = 10
	case ipV6:
		hlen = 22
	case domainName:
		if b[4] == 0 {
			return nil, errors.New("empty domain name")
		}
		hlen = 7 + int(b[4])
	default:
		return nil, errors.New("addr not support")
	}
	if hlen > len(b) {
		return nil, errors.New("udp datagram header exceeds buffer size")
	}

	dlen := int(header.Rsv)
	if dlen == 0 { // standard SOCKS5 UDP datagram
		extra, err := io.ReadAll(io.LimitReader(r, int64(len(b)-n+1)))
		if err != nil {
			return nil, err
		}
		if len(extra) > len(b)-n {
			return nil, errors.New("udp datagram exceeds maximum buffer size")
		}
		copy(b[n:], extra)
		n += len(extra)
		if n < hlen {
			return nil, errors.New("truncated udp datagram")
		}
		dlen = n - hlen
	} else { // extended feature, for UDP over TCP, using reserved field as data length
		if dlen < 0 || hlen+dlen > len(b) {
			return nil, errors.New("udp datagram length out of bounds")
		}
		if _, err := io.ReadFull(r, b[n:hlen+dlen]); err != nil {
			return nil, err
		}
		n = hlen + dlen
	}
	header.Addr = new(Addr)
	if err := header.Addr.Decode(b[3:hlen]); err != nil {
		return nil, err
	}
	data := make([]byte, dlen)
	copy(data, b[hlen:n])
	return &UDPDatagram{
		Header: header,
		Data:   data,
	}, nil
}

func NewUDPDatagram(header *UDPHeader, data []byte) *UDPDatagram {
	return &UDPDatagram{
		Header: header,
		Data:   data,
	}
}

func (d *UDPDatagram) Write(w io.Writer) error {
	h := d.Header
	if h == nil {
		h = &UDPHeader{}
	}
	buf := bytes.Buffer{}
	if err := h.Write(&buf); err != nil {
		return err
	}
	if _, err := buf.Write(d.Data); err != nil {
		return err
	}

	_, err := buf.WriteTo(w)
	return err
}

func ToSocksAddr(addr net.Addr) *Addr {
	host := "0.0.0.0"
	port := 0
	var atyp uint8 = ipV4
	if addr != nil {
		h, p, _ := net.SplitHostPort(addr.String())
		h, _, _ = strings.Cut(h, "%")
		host = h
		port, _ = strconv.Atoi(p)
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			atyp = ipV6
		}
	}
	return &Addr{
		Type: atyp,
		Host: host,
		Port: uint16(port),
	}
}
