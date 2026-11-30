package tunnel

import (
	"encoding/binary"

	"github.com/amnezia-vpn/amneziawg-go/tun"
)

// udpChecksumTolerant wraps the netstack device and clears an IPv4 UDP checksum
// that does not validate, so the packet is treated as "checksum not supplied"
// (RFC 768) instead of being dropped.
//
// Forwarded datagrams can reach the proxer with the checksum still deferred to
// hardware; DNAT/MASQUERADE then adjust it incrementally and the value that ends
// up inside the tunnel can be unusable. The kernel client accepts such a packet
// (it does not validate on forward), while the userspace netstack validates and
// silently drops it, which surfaces as "UDP over IPv4 through a forward simply
// never answers" even though TCP and IPv6 are fine.
//
// Zeroing is safe here: the datagram travelled through an authenticated,
// encrypted WireGuard tunnel, so the UDP checksum adds no end-to-end integrity
// that the tunnel does not already provide. The check only ever *removes* a
// checksum that is already wrong; valid ones are left untouched.
type udpChecksumTolerant struct {
	tun.Device
}

func (d *udpChecksumTolerant) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if pkt := b[offset:]; len(pkt) > 0 {
			clearInvalidUDPChecksum(pkt)
		}
	}
	return d.Device.Write(bufs, offset)
}

// clearInvalidUDPChecksum zeroes the UDP checksum of an IPv4 packet when the
// carried checksum is present but wrong. Anything else, including IPv6 (where a
// zero checksum is illegal and the header has no length we would have to trust),
// is left alone.
func clearInvalidUDPChecksum(pkt []byte) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < 20 || total < ihl+8 || total > len(pkt) {
		return
	}
	if pkt[9] != 17 { // not UDP
		return
	}
	pkt = pkt[:total]
	udp := pkt[ihl:]
	if binary.BigEndian.Uint16(udp[6:8]) == 0 {
		return // "no checksum": already the legal zero form
	}
	if udpChecksumValid(pkt, ihl) {
		return
	}
	udp[6], udp[7] = 0, 0
}

// udpChecksumValid verifies the UDP checksum over the pseudo-header, the UDP
// header and the payload.
func udpChecksumValid(pkt []byte, ihl int) bool {
	udp := pkt[ihl:]
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(pkt[12:14]))
	sum += uint32(binary.BigEndian.Uint16(pkt[14:16]))
	sum += uint32(binary.BigEndian.Uint16(pkt[16:18]))
	sum += uint32(binary.BigEndian.Uint16(pkt[18:20]))
	sum += 17 // protocol
	sum += uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i:]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum) == 0xffff
}
