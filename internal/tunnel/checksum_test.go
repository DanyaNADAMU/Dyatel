package tunnel

import (
	"encoding/binary"
	"testing"
)

// buildV4UDP assembles an IPv4/UDP datagram with the given checksum stored in the
// UDP header, so a test can express "right", "wrong" and "absent" explicitly.
func buildV4UDP(payload []byte, storedChecksum uint16) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], 40000)
	binary.BigEndian.PutUint16(udp[2:], 19134)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
	ip[8] = 63
	ip[9] = 17
	copy(ip[12:], []byte{10, 66, 67, 1})
	copy(ip[16:], []byte{10, 66, 67, 2})
	pkt := append(ip, udp...)
	if storedChecksum != 0 {
		binary.BigEndian.PutUint16(pkt[20+6:], storedChecksum)
	}
	return pkt
}

func udpCksum(t *testing.T, pkt []byte) uint16 {
	t.Helper()
	return binary.BigEndian.Uint16(pkt[26:28])
}

// TestClearInvalidUDPChecksumDropsBadValue is the v4-UDP regression: a bad
// checksum inside the tunnel made the userspace netstack drop the datagram, so a
// UDP forward silently answered nothing over IPv4 (TCP and IPv6 were fine).
func TestClearInvalidUDPChecksumDropsBadValue(t *testing.T) {
	pkt := buildV4UDP([]byte("hexdump"), 0x1234)
	if udpChecksumValid(pkt, 20) {
		t.Fatal("test packet unexpectedly has a valid checksum")
	}
	clearInvalidUDPChecksum(pkt)
	if got := udpCksum(t, pkt); got != 0 {
		t.Fatalf("bad checksum not cleared: 0x%04x", got)
	}
}

// TestClearInvalidUDPChecksumKeepsValid leaves a correct checksum untouched: the
// wrapper must never weaken a datagram that arrived intact.
func TestClearInvalidUDPChecksumKeepsValid(t *testing.T) {
	pkt := buildV4UDP([]byte("payload"), 0)
	// Compute the proper checksum by asking the verifier's arithmetic to fail
	// once, then deriving the stored value: simpler to brute-force the header by
	// filling with the one value that validates.
	for c := 1; c <= 0xffff; c++ {
		binary.BigEndian.PutUint16(pkt[26:], uint16(c))
		if udpChecksumValid(pkt, 20) {
			break
		}
	}
	want := udpCksum(t, pkt)
	if want == 0 {
		t.Fatal("could not build a valid checksum")
	}
	clearInvalidUDPChecksum(pkt)
	if got := udpCksum(t, pkt); got != want {
		t.Fatalf("valid checksum was modified: 0x%04x -> 0x%04x", want, got)
	}
}

// TestClearInvalidUDPChecksumIgnoresIPv6 keeps IPv6 alone: there a zero checksum
// means "invalid", not "absent", so zeroing would break a working datagram.
func TestClearInvalidUDPChecksumIgnoresIPv6(t *testing.T) {
	pkt := make([]byte, 48)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:], 8) // payload length
	pkt[6] = 17
	binary.BigEndian.PutUint16(pkt[46:], 0x1234)
	clearInvalidUDPChecksum(pkt)
	if got := binary.BigEndian.Uint16(pkt[46:]); got != 0x1234 {
		t.Fatalf("IPv6 UDP header was touched: 0x%04x", got)
	}
}

// TestUDPChecksumTolerantWriteForwards guards the Device wrapper: it must put the
// (possibly rewritten) buffer through to the wrapped device.
func TestUDPChecksumTolerantWriteForwards(t *testing.T) {
	var seen []byte
	d := &udpChecksumTolerant{Device: &captureTun{onWrite: func(b []byte) { seen = append([]byte(nil), b...) }}}
	if _, err := d.Write([][]byte{buildV4UDP([]byte("x"), 0xbeef)}, 0); err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 || binary.BigEndian.Uint16(seen[26:]) != 0 {
		t.Fatalf("wrapped device saw checksum 0x%04x", binary.BigEndian.Uint16(seen[26:]))
	}
}
