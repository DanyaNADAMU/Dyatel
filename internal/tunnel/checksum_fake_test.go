package tunnel

import "github.com/amnezia-vpn/amneziawg-go/tun"

// captureTun records what the checksum wrapper hands to the wrapped device; the
// embedded nil Device is never called.
type captureTun struct {
	tun.Device
	onWrite func([]byte)
}

func (c *captureTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		c.onWrite(b[offset:])
	}
	return len(bufs), nil
}
