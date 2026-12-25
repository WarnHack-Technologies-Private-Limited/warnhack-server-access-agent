package direct

import (
	"net"
	"time"

	wslib "github.com/gorilla/websocket"
)

// A laptop that sleeps or changes networks leaves its connections half-open:
// nothing arrives any more and no error is reported. The browser cannot tell,
// because it only talks to this agent, so the terminal froze until TCP gave up,
// up to 15 minutes later. These limits end the session within about a minute.

// writeTimeout frees a session whose peer stopped reading.
const writeTimeout = 30 * time.Second

// Variables for the tests.
var (
	relayPingPeriod = 15 * time.Second
	relayPongWait   = 45 * time.Second
)

// keepAlive pings the relay. Every PONG extends the read deadline.
func (r *relayConn) keepAlive() {
	ticker := time.NewTicker(relayPingPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-ticker.C:
			if err := r.ws.WriteControl(wslib.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
				_ = r.ws.Close()
				return
			}
		}
	}
}

func (r *relayConn) extend(string) error {
	return r.ws.SetReadDeadline(time.Now().Add(relayPongWait))
}

// detectDeadPeer makes the kernel report a dead peer on a plain TCP connection.
func detectDeadPeer(conn *net.TCPConn) {
	_ = conn.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 10 * time.Second, Count: 3})
	limitUnacked(conn, 45*time.Second)
}
