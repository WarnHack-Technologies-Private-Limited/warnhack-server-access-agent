//go:build !linux

package direct

import (
	"net"
	"time"
)

func limitUnacked(*net.TCPConn, time.Duration) {}
