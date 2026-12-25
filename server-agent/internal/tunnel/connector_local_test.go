package tunnel

import (
	"slices"
	"testing"

	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/config"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/pty"
	"github.com/WarnHack-Technologies-Private-Limited/warnhack-server-access-agent/server-agent/internal/tunnel/protocol"
)

// recorder has one Local terminal, channel 10001, and one of the gateway.
type recorder struct {
	ChannelHandler
	touched []uint32
}

func (r *recorder) IsLocalChannel(id uint32) bool { return id == 10001 }
func (r *recorder) WriteToChannel(id uint32, _ []byte) error {
	r.touched = append(r.touched, id)
	return nil
}
func (r *recorder) ResizeChannel(id uint32, _, _ int) error {
	r.touched = append(r.touched, id)
	return nil
}
func (r *recorder) CloseChannel(id uint32) { r.touched = append(r.touched, id) }
func (r *recorder) ReplayScrollback(id uint32, _ func([]byte)) bool {
	r.touched = append(r.touched, id)
	return true
}

// The gateway connection could type into a Local terminal and fetch its last output,
// although Local mode is there so that this does not pass through the gateway.
func TestGatewayCannotReachLocalTerminals(t *testing.T) {
	h := &recorder{}
	c := NewConnector(&config.Config{AgentID: "a"}, h, nil)
	for _, id := range []uint32{10001, 654321} {
		for _, f := range []*protocol.Frame{
			{Type: protocol.TypeData, Payload: []byte("id\n")},
			{Type: protocol.TypeResize, Payload: []byte(`{"cols":1,"rows":1}`)},
			{Type: protocol.TypeResumeChannel},
			{Type: protocol.TypeCloseChannel},
		} {
			f.ChannelID = id
			c.handleFrame(f)
		}
	}
	if !slices.Equal(h.touched, []uint32{654321, 654321, 654321, 654321}) {
		t.Errorf("channels reached: %v", h.touched)
	}
}

func TestSpawnerKnowsLocalChannels(t *testing.T) {
	s := pty.NewSpawner("/bin/sh", 1, "", func(uint32, []byte) {}, func(uint32) {})
	s.SetChannelSession(10001, "session")
	if !s.IsLocalChannel(10001) || s.IsLocalChannel(654321) {
		t.Error("direct and gateway channels are not told apart")
	}
}
