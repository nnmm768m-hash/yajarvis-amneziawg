// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 nnmm768m-hash
// Prior v0.1.0 MIT grant is preserved in LICENSE-0.1.0-MIT.
package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	wp "github.com/bropines/awg-wireproxy"
)

const Version = "0.1.1"
const maxFrame = 4 << 20
const defaultPort = 25344

var errConfig = errors.New("Некорректный или неподдерживаемый конфиг WireGuard/AmneziaWG")

type settings struct {
	Enabled   bool   `json:"enabled"`
	ConfigB64 string `json:"config_b64"`
	Password  string `json:"proxy_password"`
}
type rpcRequest struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}
type initParams struct {
	Api      int      `json:"api"`
	Settings settings `json:"settings"`
}
type tunnel interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}
type bridge struct {
	mu       sync.Mutex
	cancel   context.CancelFunc
	listener net.Listener
	tun      *wp.VirtualTun
	status   string
	wg       sync.WaitGroup
}

func isAWGKey(k string) bool {
	switch k {
	case "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
		"headerprotectionkey", "contentpaddingaddition", "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout",
		"maxhandshakeattempts", "randomtrailers", "disablecookies":
		return true
	}
	return false
}

// Accept exactly a single Interface and Peer. Reject arbitrary file references, shell
// hooks, extra listeners, includes and variable expansion. Preserve AWG parameters.
func normalizeConfig(text string) (string, error) {
	if len(text) == 0 || len(text) > 65536 || strings.ContainsRune(text, 0) {
		return "", errConfig
	}
	text = strings.TrimPrefix(text, "\uFEFF")
	var out strings.Builder
	section := ""
	nIf, nPeer := 0, 0
	seen := map[string]bool{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			switch strings.ToLower(line) {
			case "[interface]":
				if nIf != 0 || nPeer != 0 {
					return "", errConfig
				}
				nIf++
				section = "interface"
				out.WriteString("[Interface]\n")
			case "[peer]":
				if nIf != 1 || nPeer != 0 {
					return "", errConfig
				}
				nPeer++
				section = "peer"
				out.WriteString("[Peer]\n")
			default:
				return "", errConfig
			}
			if section == "peer" && !seen["interface/dns"] {
				return "", errors.New("В конфиге нужен DNS для резолвинга внутри туннеля")
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return "", errConfig
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		k := strings.ToLower(key)
		// The ordinary WG/AWG configuration parser does not execute hooks.
		// Never pass unsupported options through, including variable interpolation.
		if value == "" || strings.ContainsAny(value, "\r\x00$") || len(value) > 16384 {
			return "", errConfig
		}
		sk := section + "/" + k
		if seen[sk] {
			return "", errConfig
		}
		seen[sk] = true
		if section == "interface" {
			switch k {
			case "privatekey", "address", "dns", "mtu":
			default:
				if !isAWGKey(k) {
					return "", errConfig
				}
			}
		} else {
			switch k {
			case "publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive":
			default:
				return "", errConfig
			}
		}
		out.WriteString(key + " = " + value + "\n")
	}
	for _, k := range []string{"interface/privatekey", "interface/address", "interface/dns", "peer/publickey", "peer/endpoint", "peer/allowedips"} {
		if !seen[k] {
			return "", errConfig
		}
	}
	if nIf != 1 || nPeer != 1 {
		return "", errConfig
	}
	return out.String(), nil
}

func forbiddenHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.ContainsAny(host, "\x00/\\@") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		// Only allow public addresses; deny local addresses and link-local.
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()
	}
	for _, suffix := range []string{"yandex.ru", "yandex.net", "yandex.com", "yandex.by", "yandex.kz", "ya.ru", "yandex.cloud", "yandex-team.ru", "yastatic.net"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return host == "localhost" || strings.HasSuffix(host, ".local") || !strings.Contains(host, ".")
}

func readFrame(r io.Reader) (rpcRequest, error) {
	var sz uint32
	var req rpcRequest
	if err := binary.Read(r, binary.LittleEndian, &sz); err != nil {
		return req, err
	}
	if sz == 0 || sz > maxFrame {
		return req, errors.New("invalid frame length")
	}
	buf := make([]byte, sz)
	if _, err := io.ReadFull(r, buf); err != nil {
		return req, err
	}
	return req, json.Unmarshal(buf, &req)
}
func writeFrame(w io.Writer, result any) error {
	payload, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if len(payload) > maxFrame {
		return errors.New("frame too large")
	}
	if err = binary.Write(w, binary.LittleEndian, uint32(len(payload))); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

func (b *bridge) setStatus(s string) { b.mu.Lock(); b.status = s; b.mu.Unlock() }
func (b *bridge) getStatus() string  { b.mu.Lock(); defer b.mu.Unlock(); return b.status }
func (b *bridge) stop() {
	if b.cancel != nil {
		b.cancel()
	}
	if b.listener != nil {
		_ = b.listener.Close()
	}
	if b.tun != nil {
		b.tun.Dev.Close()
	}
	b.wg.Wait()
	b.cancel = nil
	b.listener = nil
	b.tun = nil
	b.setStatus("VPN выключен")
}

func (b *bridge) configure(s settings) {
	b.stop()
	if !s.Enabled {
		return
	}
	// Require a dedicated local password, not account credentials.
	if len(s.Password) < 16 || len(s.Password) > 128 {
		b.setStatus("Нужен отдельный пароль прокси длиной 16–128 символов")
		return
	}
	if len(s.ConfigB64) > 90000 {
		b.setStatus("Конфигурация слишком большая")
		return
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.ConfigB64))
	if err != nil {
		b.setStatus("Нужна конфигурация в Base64")
		return
	}
	config, err := normalizeConfig(string(decoded))
	clear(decoded)
	if err != nil {
		b.setStatus(err.Error())
		return
	}
	f, err := os.CreateTemp("", "nnmm-awg-*.conf")
	if err != nil {
		b.setStatus("Не удалось создать защищённый временный файл")
		return
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err = f.WriteString(config); err != nil {
		_ = f.Close()
		b.setStatus("Не удалось подготовить конфигурацию")
		return
	}
	if err = f.Close(); err != nil {
		b.setStatus("Не удалось подготовить конфигурацию")
		return
	}
	parsed, err := wp.ParseConfig(path)
	if err != nil {
		b.setStatus("AWG: ошибка формата конфигурации (секреты не выводятся)")
		return
	}
	// A second guard: no inherited tunnel listeners or additional rules.
	if len(parsed.Routines) != 0 {
		b.setStatus("Лишние слушатели запрещены")
		return
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:25344")
	if err != nil {
		b.setStatus("Локальный порт 25344 занят")
		return
	}
	vt, err := wp.StartWireguard(parsed, 0)
	if err != nil {
		_ = ln.Close()
		b.setStatus("AWG: не удалось создать туннель")
		return
	}
	if vt.SystemDNS {
		_ = ln.Close()
		vt.Dev.Close()
		b.setStatus("DNS должен идти через VPN")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.listener = ln
	b.tun = vt
	b.cancel = cancel
	b.setStatus("Локальный SOCKS5 запущен; соединение проверяется при первом запросе")
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		slots := make(chan struct{}, 8)
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				b.wg.Add(1)
				go func() { defer b.wg.Done(); defer func() { <-slots }(); serveSOCKS(ctx, c, vt.Tnet, s.Password) }()
			default:
				_ = c.Close()
			}
		}
	}()
}

// TCP-only SOCKS5 server, RFC 1928/1929. Always authentication, always loopback
// listener. Never direct fallback. No UDP listener or system routing.
func serveSOCKS(ctx context.Context, c net.Conn, dial tunnel, password string) {
	defer c.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = c.Close()
		case <-done:
		}
	}()
	_ = c.SetDeadline(time.Now().Add(12 * time.Second))
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 5 || h[1] == 0 {
		return
	}
	methods := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{2}) {
		_, _ = c.Write([]byte{5, 255})
		return
	}
	if _, err := c.Write([]byte{5, 2}); err != nil {
		return
	}
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 1 || h[1] == 0 {
		return
	}
	user := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, user); err != nil {
		return
	}
	var pLen [1]byte
	if _, err := io.ReadFull(c, pLen[:]); err != nil || pLen[0] == 0 {
		return
	}
	pass := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(c, pass); err != nil {
		return
	}
	good := subtle.ConstantTimeCompare(user, []byte("jarvis")) & subtle.ConstantTimeCompare(pass, []byte(password))
	clear(pass)
	if good != 1 {
		_, _ = c.Write([]byte{1, 1})
		return
	}
	if _, err := c.Write([]byte{1, 0}); err != nil {
		return
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 || req[2] != 0 {
		return
	}
	reply := func(code byte) { _, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if req[1] != 1 {
		reply(7)
		return
	}
	var host string
	switch req[3] {
	case 1:
		var a [4]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return
		}
		host = net.IP(a[:]).String()
	case 4:
		var a [16]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return
		}
		host = net.IP(a[:]).String()
	case 3:
		if _, err := io.ReadFull(c, pLen[:]); err != nil || pLen[0] == 0 {
			return
		}
		a := make([]byte, int(pLen[0]))
		if _, err := io.ReadFull(c, a); err != nil {
			return
		}
		host = string(a)
	default:
		reply(8)
		return
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(p[:])
	if forbiddenHost(host) || port == 0 {
		reply(2)
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	remote, err := dial.DialContext(dialCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	cancel()
	if err != nil {
		reply(4)
		return
	}
	defer remote.Close()
	reply(0)
	_ = c.SetDeadline(time.Time{})
	joined := make(chan struct{})
	go func() { _, _ = io.Copy(remote, c); _ = remote.Close(); _ = c.Close(); close(joined) }()
	_, _ = io.Copy(c, remote)
	_ = c.Close()
	_ = remote.Close()
	<-joined
}

func run(in io.Reader, out io.Writer) error {
	b := &bridge{status: "VPN выключен"}
	defer b.stop()
	init, err := readFrame(in)
	if err != nil {
		return err
	}
	var p initParams
	if init.Method != "init" || json.Unmarshal(init.Params, &p) != nil || p.Api != 1 {
		return errors.New("unsupported protocol")
	}
	// Avoid blocking SDK init on DNS/handshake; configure runs in a worker.
	// No configuration is allowed to start without Enabled and local credentials.
	configQueue := make(chan settings, 1)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		for s := range configQueue {
			b.configure(s)
		}
	}()
	defer func() { close(configQueue); <-workerDone }()
	enqueue := func(s settings) {
		select {
		case configQueue <- s:
		default:
			select {
			case <-configQueue:
			default:
			}
			configQueue <- s
		}
	}
	enqueue(p.Settings)
	if err = writeFrame(out, map[string]any{"result": map[string]any{"api": 1, "tools": []any{}}}); err != nil {
		return err
	}
	for {
		req, e := readFrame(in)
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		var result any
		switch req.Method {
		case "shutdown":
			return nil
		case "configure":
			var s settings
			if json.Unmarshal(req.Params, &s) != nil {
				return errors.New("invalid settings")
			}
			enqueue(s)
		case "panel.action":
			var a struct {
				Action string `json:"action"`
				Step   string `json:"step"`
				Value  string `json:"value"`
			}
			if json.Unmarshal(req.Params, &a) != nil {
				result = map[string]any{"message": "Некорректный запрос"}
				break
			}
			switch a.Action {
			case "setup-help":
				result = map[string]any{"message": "Скачайте отдельный .conf в личном кабинете Amnezia Premium (Конфигурационные файлы). Откройте import-config.html из релиза локально, выберите файл, скопируйте конфигурацию и пароль в Bridge; сохраните, затем скопируйте готовую SOCKS5-ссылку в официальный VPN. Ключ подписки vpn:// не нужен."}
			case "status":
				result = map[string]any{"message": b.getStatus() + ". Для проверки удалённого туннеля нажмите «Проверить» в официальном VPN."}
			default:
				result = map[string]any{"message": "Неизвестное действие"}
			}

		case "command", "voice.command":
			var cmd string
			if json.Unmarshal(req.Params, &cmd) == nil {
				cmd = strings.ToLower(strings.TrimSpace(cmd))
				if cmd == "статус амнезии" || cmd == "статус vpn" || cmd == "статус впн" {
					result = b.getStatus()
				}
			}
		}
		if err = writeFrame(out, map[string]any{"result": result}); err != nil {
			return err
		}
	}
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(Version)
		return
	}
	runtime.GOMAXPROCS(2)
	debug.SetMemoryLimit(72 << 20)
	debug.SetGCPercent(70)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() { <-signals; _ = os.Stdin.Close() }()
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "AmneziaWG Bridge: RPC завершён")
		os.Exit(1)
	}
}

