// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	wp "github.com/bropines/awg-wireproxy"
)

func sample() string {
	// Synthetic keys and TEST-NET endpoint. No actual credentials.
	return "[Interface]\nPrivateKey = " + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) + "\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nJc = 4\nJmin = 50\nJmax = 100\nS1 = 20\nS2 = 40\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n[Peer]\nPublicKey = " + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)) + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"
}

func TestConfig(t *testing.T) {
	good, err := normalizeConfig("# vpn://DO-NOT-IMPORT\n" + sample())
	if err != nil || strings.Contains(good, "DO-NOT-IMPORT") {
		t.Fatal("valid config rejected or subscription metadata retained", err)
	}
	for _, s := range []string{
		sample() + "\n[Socks5]\nBindAddress=0.0.0.0:1080",
		strings.Replace(sample(), "Jc = 4", "PostUp = sh bad", 1),
		strings.Replace(sample(), "Jc = 4", "WGConfig = /etc/shadow", 1),
		strings.Replace(sample(), "DNS = 1.1.1.1\n", "", 1),
		strings.Replace(sample(), "Jc = 4", "Jc = $ENV", 1),
		sample() + "\n[Peer]\nPublicKey=abc",
		strings.Replace(sample(), "Jc = 4", "Jc = 4\nJc = 8", 1),
	} {
		if _, e := normalizeConfig(s); e == nil {
			t.Fatal("unsafe config accepted")
		}
	}
	// The pinned parser must accept our normalized configuration without starting a tunnel.
	f, err := os.CreateTemp(t.TempDir(), "config")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString(good); err != nil {
		t.Fatal(err)
	}
	f.Close()
	config, err := wp.ParseConfig(f.Name())
	if err != nil {
		t.Fatalf("upstream parser failed: %v", err)
	}
	if len(config.Routines) != 0 {
		t.Fatal("unexpected listener")
	}
}

func TestYandexBlock(t *testing.T) {
	for _, h := range []string{"music.yandex.ru", "api.music.yandex.net", "YANDEX.RU.", "ya.ru", "yastatic.net", "127.0.0.1", "192.168.0.1", "::1", "169.254.169.254", "localhost", "printer.local"} {
		if !forbiddenHost(h) {
			t.Errorf("not blocked: %s", h)
		}
	}
	for _, h := range []string{"chatgpt.com", "api.openai.com", "generativelanguage.googleapis.com", "api.x.ai", "example.org", "1.1.1.1"} {
		if forbiddenHost(h) {
			t.Errorf("unexpectedly blocked: %s", h)
		}
	}
}

type mockTunnel struct{ called chan string }

func (m mockTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	m.called <- address
	a, b := net.Pipe()
	go func() { defer b.Close(); io.Copy(b, b) }()
	return a, nil
}
func transact(t *testing.T, host string, pass string) (byte, string) {
	t.Helper()
	m := mockTunnel{make(chan string, 1)}
	a, b := net.Pipe()
	defer a.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serveSOCKS(ctx, b, m, "1234567890123456")
	a.SetDeadline(time.Now().Add(time.Second * 3))
	a.Write([]byte{5, 1, 2})
	r := make([]byte, 2)
	if _, e := io.ReadFull(a, r); e != nil || r[1] != 2 {
		t.Fatal("handshake", e)
	}
	auth := append([]byte{1, 6}, []byte("jarvis")...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, []byte(pass)...)
	a.Write(auth)
	if _, e := io.ReadFull(a, r); e != nil {
		t.Fatal(e)
	}
	if r[1] != 0 {
		return r[1], "denied-auth"
	}
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, []byte(host)...)
	req = append(req, 1, 187)
	a.Write(req)
	out := make([]byte, 10)
	if _, e := io.ReadFull(a, out); e != nil {
		t.Fatal(e)
	}
	called := ""
	select {
	case called = <-m.called:
	default:
	}
	return out[1], called
}

func TestSocksRouting(t *testing.T) {
	code, called := transact(t, "api.openai.com", "1234567890123456")
	if code != 0 || called != "api.openai.com:443" {
		t.Fatalf("unexpected %d %s", code, called)
	}
	code, called = transact(t, "music.yandex.ru", "1234567890123456")
	if code != 2 || called != "" {
		t.Fatal("Yandex leaked to tunnel")
	}
	code, called = transact(t, "api.openai.com", "wrong")
	if code != 1 || called != "denied-auth" {
		t.Fatal("incorrect password accepted")
	}
}

func TestRPC(t *testing.T) {
	var in, out bytes.Buffer
	if err := writeFrame(&in, map[string]any{"method": "init", "params": map[string]any{"api": 1, "settings": map[string]any{"enabled": false}}}); err != nil {
		t.Fatal(err)
	}
	writeFrame(&in, map[string]any{"method": "unrelated", "params": nil})
	writeFrame(&in, map[string]any{"method": "shutdown"})
	if err := run(&in, &out); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		var n uint32
		if e := binary.Read(&out, binary.LittleEndian, &n); e != nil {
			t.Fatal(e)
		}
		payload := make([]byte, n)
		io.ReadFull(&out, payload)
		var v map[string]any
		if e := json.Unmarshal(payload, &v); e != nil {
			t.Fatal(e)
		}
		if _, ok := v["result"]; !ok {
			t.Fatal("RPC contract")
		}
	}
}

// Test native panel actions over the real length-prefixed RPC entry point.
// Never start a real tunnel or send a subscriber key.
func TestPanelActions(t *testing.T) {
	var in, out bytes.Buffer
	writeFrame(&in, map[string]any{"method": "init", "params": map[string]any{"api": 1, "settings": map[string]any{"enabled": false}}})
	for _, a := range []string{"setup-help", "status", "unknown"} {
		writeFrame(&in, map[string]any{"method": "panel.action", "params": map[string]any{"action": a, "step": "", "value": "SYNTHETIC_DONT_ECHO"}})
	}
	writeFrame(&in, map[string]any{"method": "shutdown"})
	if err := run(&in, &out); err != nil {
		t.Fatal(err)
	}
	for i, expected := range []string{"", "import-config.html", "Проверить", "Неизвестное действие"} {
		var n uint32
		if err := binary.Read(&out, binary.LittleEndian, &n); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(&out, payload); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(payload), "SYNTHETIC_DONT_ECHO") {
			t.Fatal("secret leaked")
		}
		if i > 0 && !strings.Contains(string(payload), expected) {
			t.Errorf("action %d missing expected result", i)
		}
		var parsed map[string]any
		if json.Unmarshal(payload, &parsed) != nil {
			t.Fatal("invalid reply")
		}
		if i > 0 {
			result, ok := parsed["result"].(map[string]any)
			if !ok {
				t.Fatal("invalid panel result")
			}
			msg, ok := result["message"].(string)
			if !ok || len([]rune(msg)) > 500 {
				t.Fatal("invalid panel message")
			}
		}
	}
	if out.Len() != 0 {
		t.Fatal("unexpected frames")
	}
}

