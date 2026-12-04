//go:build linux

package knock

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

const (
	ethPAll  = 0x0003
	ethPIP   = 0x0800
	ethPIP6  = 0x86dd
	ethPVLAN = 0x8100
	ethPQinQ = 0x88a8
)

// Capture reads raw Ethernet frames from one or more interfaces.
type Capture struct {
	fds  []int
	port int
	buf  []byte
}

// OpenCapture opens AF_PACKET sockets. It requires CAP_NET_RAW (root or the
// capability); errors are returned to the caller.
func OpenCapture(port int, interfaces []string) (*Capture, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid knock port %d", port)
	}
	if len(interfaces) == 0 {
		interfaces = []string{""}
	}
	c := &Capture{port: port, buf: make([]byte, 65536)}
	for _, name := range interfaces {
		ifindex := 0
		if name != "" {
			ifi, err := netInterfaces(name)
			if err != nil {
				c.Close()
				return nil, err
			}
			ifindex = ifi
		}
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPAll)))
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("raw socket: %w", err)
		}
		addr := &syscall.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifindex}
		if err := syscall.Bind(fd, addr); err != nil {
			_ = syscall.Close(fd)
			c.Close()
			return nil, fmt.Errorf("bind %s: %w", name, err)
		}
		c.fds = append(c.fds, fd)
	}
	return c, nil
}

// Close closes all sockets.
func (c *Capture) Close() {
	for _, fd := range c.fds {
		_ = syscall.Close(fd)
	}
	c.fds = nil
}

// Read blocks until a UDP packet for the configured port arrives.
func (c *Capture) Read() ([]byte, netip.Addr, error) {
	if len(c.fds) == 0 {
		return nil, netip.Addr{}, fmt.Errorf("capture closed")
	}
	for {
		var set syscall.FdSet
		maxfd := 0
		for _, fd := range c.fds {
			set.Bits[fd/64] |= 1 << (uint(fd) % 64)
			if fd > maxfd {
				maxfd = fd
			}
		}
		_, err := syscall.Select(maxfd+1, &set, nil, nil, nil)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return nil, netip.Addr{}, err
		}
		for _, fd := range c.fds {
			if set.Bits[fd/64]&(1<<(uint(fd)%64)) == 0 {
				continue
			}
			n, _, err := syscall.Recvfrom(fd, c.buf, 0)
			if err != nil || n <= 0 {
				continue
			}
			payload, src, ok := ParseFrame(c.buf[:n], c.port)
			if ok {
				out := append([]byte(nil), payload...)
				return out, src, nil
			}
		}
	}
}

// ParseFrame extracts the UDP payload and source IP from an Ethernet frame.
func ParseFrame(frame []byte, port int) ([]byte, netip.Addr, bool) {
	if len(frame) < 14 {
		return nil, netip.Addr{}, false
	}
	offset := 14
	etherType := binary.BigEndian.Uint16(frame[12:14])
	for etherType == ethPVLAN || etherType == ethPQinQ {
		if len(frame) < offset+4 {
			return nil, netip.Addr{}, false
		}
		etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
		offset += 4
	}
	switch etherType {
	case ethPIP:
		return parseIPv4(frame[offset:], port)
	case ethPIP6:
		return parseIPv6(frame[offset:], port)
	default:
		return nil, netip.Addr{}, false
	}
}

func parseIPv4(p []byte, port int) ([]byte, netip.Addr, bool) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return nil, netip.Addr{}, false
	}
	ihl := int(p[0]&0x0f) * 4
	if ihl < 20 || len(p) < ihl+8 || p[9] != 17 {
		return nil, netip.Addr{}, false
	}
	if binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
		return nil, netip.Addr{}, false // fragment
	}
	var src [4]byte
	copy(src[:], p[12:16])
	udp := p[ihl:]
	payload, ok := parseUDP(udp, port)
	if !ok {
		return nil, netip.Addr{}, false
	}
	return payload, netip.AddrFrom4(src), true
}

func parseIPv6(p []byte, port int) ([]byte, netip.Addr, bool) {
	if len(p) < 40 || p[0]>>4 != 6 || p[6] != 17 {
		return nil, netip.Addr{}, false
	}
	var src [16]byte
	copy(src[:], p[8:24])
	payload, ok := parseUDP(p[40:], port)
	if !ok {
		return nil, netip.Addr{}, false
	}
	return payload, netip.AddrFrom16(src), true
}

func parseUDP(p []byte, port int) ([]byte, bool) {
	if len(p) < 8 {
		return nil, false
	}
	dst := int(binary.BigEndian.Uint16(p[2:4]))
	length := int(binary.BigEndian.Uint16(p[4:6]))
	if dst != port || length < 8 || length > len(p) {
		return nil, false
	}
	return p[8:length], true
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func netInterfaces(name string) (int, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("interface %s: %w", name, err)
	}
	return ifi.Index, nil
}
