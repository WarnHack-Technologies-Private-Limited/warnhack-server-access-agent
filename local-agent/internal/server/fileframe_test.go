package server

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func fileMessage(typ byte, channel uint32, payload string) []byte {
	b := binary.BigEndian.AppendUint32([]byte{typ}, channel)
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	return append(b, payload...)
}

func TestClassify(t *testing.T) {
	for key := byte(0x10); key <= 0x17; key++ {
		k := string([]byte{key})
		for _, text := range []string{k, k + "a", k + "12345678", k + "ls -la /var/log\n", k + k + k, k + "\x01\x05\x0b" + k + "\r",
			k + "äöü 日本語 paste that goes on for a while\nand a second line\n"} {
			if classify([]byte(text)) != terminalInput {
				t.Errorf("%q taken for a file frame", text)
			}
		}
		for _, channel := range []uint32{0, 1, 100_123} {
			for _, payload := range []string{"", "x", `{"path":"/","requestId":"r"}`, string(make([]byte, 65568))} {
				f := fileMessage(key, channel, payload)
				if classify(f) != fileFrame {
					t.Errorf("type 0x%02x channel %d payload %d not recognised", key, channel, len(payload))
				}
				for _, broken := range [][]byte{f[:len(f)-1], append(append([]byte{}, f...), 'x'), f[:5]} {
					if classify(broken) == terminalInput {
						t.Errorf("type 0x%02x: a broken frame of %d bytes would be typed into the shell", key, len(broken))
					}
				}
			}
		}
	}
	if classify(nil) != terminalInput || classify([]byte("ls\n")) != terminalInput {
		t.Error("plain input")
	}
}

// Through the whole agent: keys arrive as DATA, file frames unchanged, broken
// frames not at all.
func TestControlKeysReachTheShell(t *testing.T) {
	type got struct {
		typ     byte
		payload string
	}
	frames := make(chan got, 64)
	_, agent := startAgent(t)
	c := openTerminal(t, agent, relay(t, func(c *websocket.Conn) {
		for {
			_, m, err := c.ReadMessage()
			if err != nil {
				return
			}
			frames <- got{m[0], string(m[9:])}
		}
	}))
	expect := func(want got) {
		t.Helper()
		select {
		case g := <-frames:
			if g != want {
				t.Fatalf("got 0x%02x %q, want 0x%02x %q", g.typ, g.payload, want.typ, want.payload)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("0x%02x %q never arrived", want.typ, want.payload)
		}
	}
	for key := byte(0x10); key <= 0x17; key++ {
		for _, text := range []string{string([]byte{key}), string([]byte{key}) + "echo hello\n"} {
			_ = c.WriteMessage(websocket.BinaryMessage, []byte(text))
			expect(got{0x02, text})
		}
		file := fileMessage(key, 0, `{"path":"/"}`)
		_ = c.WriteMessage(websocket.BinaryMessage, file[:len(file)-2])
		_ = c.WriteMessage(websocket.BinaryMessage, file)
		expect(got{key, `{"path":"/"}`})
	}
}
