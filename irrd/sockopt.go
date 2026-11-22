package irrd

import (
	"fmt"
	"net"
	"net/netip"
)

const maxSendBufferBytes = 2 << 20 // 2 MiB ceiling matching bgpq3 sx_maxsockbuf

func parseLocalTCPAddr(laddr string) (*net.TCPAddr, error) {

	ip, err := netip.ParseAddr(laddr)
	if err != nil || ip.Zone() != "" {
		return nil, fmt.Errorf("%w: invalid local bind address %q", ErrInvalidCommand, laddr)
	}

	return &net.TCPAddr{IP: ip.AsSlice()}, nil
}

// tuneSendBuffer attempts a best-effort SO_SNDBUF increase up to 2 MiB to
// improve large pipelined writes. Failures (for example under gVisor or
// constrained containers) are intentionally non-fatal.
func tuneSendBuffer(conn net.Conn) {

	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}

	for size := maxSendBufferBytes; size >= 256<<10; size >>= 1 {
		if err := tcpConn.SetWriteBuffer(size); err == nil {
			return
		}
	}
}
