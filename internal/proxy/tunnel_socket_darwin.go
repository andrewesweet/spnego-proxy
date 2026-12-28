package proxy

import "golang.org/x/sys/unix"

func tcpAborted(fd int, writeOpen bool) bool {
	// XNU reports CLOSE_WAIT on a peer FIN while our write side is
	// open. A reset leaves CLOSED or removes the TCP control block.
	// TCP_CONNECTION_INFO works even behind unread data and after a
	// copy has consumed ECONNRESET (bsd/netinet/tcp_usrreq.c).
	if writeOpen {
		const closed = 0 // TCPS_CLOSED in bsd/netinet/tcp_fsm.h
		info, err := unix.GetsockoptTCPConnectionInfo(fd, unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		return err == unix.ECONNRESET || err == nil && info.State == closed
	}
	// After our FIN, CLOSED alone no longer distinguishes a reset.
	// Report a pending error to the coordinator, which ends the tunnel.
	code, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
	return err == nil && code != 0
}

func pendingWrite(fd int) (int, error) {
	return unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_NWRITE)
}
