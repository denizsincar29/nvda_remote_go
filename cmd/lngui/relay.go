package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

// Мини-релей NVDA Remote: держит TLS-соединения, распределяет id и
// пересылает пакеты между клиентами одного канала. Нужен, чтобы NVDA
// подключалась к localhost (нулевая задержка), а не к nvdaremote.com.

type relayClient struct {
	conn net.Conn
	id   int
	kind string // master | slave
	ch   string

	mu sync.Mutex
}

func (c *relayClient) send(b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.conn.Write(append(b, '\n')); err != nil {
		c.conn.Close()
	}
}

type relay struct {
	ln      net.Listener
	channel string
	logger  *slog.Logger

	mu    sync.Mutex
	conns map[int]*relayClient
	next  int

	// onClients вызывается при изменении состава клиентов.
	onClients func([]ClientInfo)
}

type ClientInfo struct {
	ID   int    `json:"id"`
	Kind string `json:"kind"`
}

func newRelay(addr, channel string, logger *slog.Logger) (*relay, error) {
	cert, err := generateCertificate()
	if err != nil {
		return nil, err
	}
	ln, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		return nil, err
	}
	r := &relay{ln: ln, channel: channel, logger: logger, conns: map[int]*relayClient{}, next: 10}
	go r.acceptLoop()
	return r, nil
}

func (r *relay) Addr() string { return r.ln.Addr().String() }

func (r *relay) acceptLoop() {
	for {
		conn, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.handle(conn)
	}
}

func (r *relay) clients() []ClientInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ClientInfo, 0, len(r.conns))
	for _, c := range r.conns {
		out = append(out, ClientInfo{ID: c.id, Kind: c.kind})
	}
	return out
}

func (r *relay) notify() {
	if r.onClients != nil {
		r.onClients(r.clients())
	}
}

func (r *relay) handle(conn net.Conn) {
	sc := &relayClient{conn: conn}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)

	defer func() {
		conn.Close()
		if sc.id != 0 {
			r.mu.Lock()
			delete(r.conns, sc.id)
			r.mu.Unlock()
			left, _ := json.Marshal(map[string]any{"type": "client_left", "origin": sc.id})
			r.broadcast(left, sc.id)
			r.notify()
			r.logger.Info("Клиент отключился", "id", sc.id, "type", sc.kind)
		}
	}()

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var base struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(line, &base); err != nil {
			continue
		}
		switch base.Type {
		case "ping", "protocol_version":
			continue
		case "join":
			var join struct {
				Channel        string `json:"channel"`
				ConnectionType string `json:"connection_type"`
			}
			if err := json.Unmarshal(line, &join); err != nil {
				sc.send([]byte(`{"type":"error","error":"invalid_parameters"}`))
				continue
			}
			if join.Channel != "" && join.Channel != r.channel {
				sc.send([]byte(`{"type":"error","error":"invalid_parameters"}`))
				continue
			}
			if join.ConnectionType == "" {
				join.ConnectionType = "master"
			}
			r.register(sc, join.Channel, join.ConnectionType)
			continue
		}
		if sc.id == 0 {
			sc.send([]byte(`{"type":"error","error":"invalid_parameters"}`))
			continue
		}
		// пересылаем всем остальным, проставляя origin
		var generic map[string]any
		if err := json.Unmarshal(line, &generic); err != nil {
			continue
		}
		generic["origin"] = sc.id
		b, _ := json.Marshal(generic)
		r.broadcast(b, sc.id)
	}
}

func (r *relay) register(sc *relayClient, channel, kind string) {
	r.mu.Lock()
	sc.id = r.next
	r.next++
	sc.kind = kind
	sc.ch = channel
	r.conns[sc.id] = sc

	others := make([]map[string]any, 0, len(r.conns))
	ids := make([]int, 0, len(r.conns))
	for _, c := range r.conns {
		if c.id == sc.id {
			continue
		}
		ids = append(ids, c.id)
		others = append(others, map[string]any{"id": c.id, "connection_type": c.kind})
	}
	r.mu.Unlock()

	if len(others) > 0 {
		joined, _ := json.Marshal(map[string]any{
			"type": "client_joined", "origin": sc.id, "id": sc.id, "connection_type": sc.kind,
		})
		r.broadcast(joined, sc.id)
	}

	resp, _ := json.Marshal(map[string]any{
		"type": "channel_joined", "channel": r.channel, "origin": sc.id,
		"user_ids": append([]int{sc.id}, ids...), "clients": others,
	})
	sc.send(resp)
	r.logger.Info("Клиент подключился", "id", sc.id, "type", kind)
	r.notify()
}

func (r *relay) broadcast(b []byte, except int) {
	r.mu.Lock()
	targets := make([]*relayClient, 0, len(r.conns))
	for id, c := range r.conns {
		if id == except {
			continue
		}
		targets = append(targets, c)
	}
	r.mu.Unlock()
	for _, c := range targets {
		c.send(b)
	}
}

func (r *relay) Close() { r.ln.Close() }

func describeClients(list []ClientInfo) string {
	if len(list) == 0 {
		return "никого"
	}
	parts := make([]string, 0, len(list))
	for _, c := range list {
		parts = append(parts, fmt.Sprintf("%s #%d", c.Kind, c.ID))
	}
	return strings.Join(parts, ", ")
}
