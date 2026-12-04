//go:build linux

package knock

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func udpFrame(payload []byte, dstPort int, v6 bool, vlan bool) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], 12345)
	binary.BigEndian.PutUint16(udp[2:4], uint16(dstPort))
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)

	var eth []byte
	if vlan {
		eth = make([]byte, 18)
		copy(eth[0:6], []byte{1, 2, 3, 4, 5, 6})
		copy(eth[6:12], []byte{6, 5, 4, 3, 2, 1})
		binary.BigEndian.PutUint16(eth[12:14], 0x8100)
		binary.BigEndian.PutUint16(eth[14:16], 100)
		if v6 {
			binary.BigEndian.PutUint16(eth[16:18], 0x86dd)
		} else {
			binary.BigEndian.PutUint16(eth[16:18], 0x0800)
		}
	} else {
		eth = make([]byte, 14)
		copy(eth[0:6], []byte{1, 2, 3, 4, 5, 6})
		copy(eth[6:12], []byte{6, 5, 4, 3, 2, 1})
		if v6 {
			binary.BigEndian.PutUint16(eth[12:14], 0x86dd)
		} else {
			binary.BigEndian.PutUint16(eth[12:14], 0x0800)
		}
	}

	if v6 {
		ip := make([]byte, 40)
		ip[0] = 0x60
		ip[6] = 17
		binary.BigEndian.PutUint16(ip[4:6], uint16(len(udp)))
		src := netip.MustParseAddr("fd00::5").As16()
		copy(ip[8:24], src[:])
		return append(append(eth, ip...), udp...)
	}
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(udp)))
	ip[8] = 64
	ip[9] = 17
	src := netip.MustParseAddr("10.0.0.5").As4()
	copy(ip[12:16], src[:])
	return append(append(eth, ip...), udp...)
}

func TestParseFrameIPv4(t *testing.T) {
	payload := []byte("WKSP-test")
	frame := udpFrame(payload, 62201, false, false)
	got, src, ok := ParseFrame(frame, 62201)
	if !ok || string(got) != string(payload) || src.String() != "10.0.0.5" {
		t.Fatalf("ok=%v src=%s payload=%q", ok, src, got)
	}
}

func TestParseFrameIPv6VLAN(t *testing.T) {
	payload := []byte("WKSP-v6")
	frame := udpFrame(payload, 62201, true, true)
	got, src, ok := ParseFrame(frame, 62201)
	if !ok || string(got) != string(payload) || src.String() != "fd00::5" {
		t.Fatalf("ok=%v src=%s payload=%q", ok, src, got)
	}
}

func TestParseFrameWrongPort(t *testing.T) {
	frame := udpFrame([]byte("x"), 1234, false, false)
	if _, _, ok := ParseFrame(frame, 62201); ok {
		t.Fatal("wrong port accepted")
	}
}
