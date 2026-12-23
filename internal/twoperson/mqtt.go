package twoperson

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	mqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/mochi-mqtt/server/v2/packets"
)

type terminalInputPayload struct {
	Code string `json:"code"`
	TS   int64  `json:"ts"`
	Sig  string `json:"sig"`
}

// Broker wraps an embedded Mochi MQTT server with WebSocket proxying for /mqtt.
type Broker struct {
	server *mqtt.Server
	wsAddr string
	proxy  *httputil.ReverseProxy
	engine *Engine
}

// StartBroker starts an embedded Mochi MQTT server with an internal WebSocket listener
// (proxied on /mqtt) and an optional raw TCP listener (e.g. ":1883" locally).
func StartBroker(engine *Engine, tcpAddr string) (*Broker, error) {
	wsAddr, err := pickFreeLoopbackAddr()
	if err != nil {
		return nil, fmt.Errorf("allocate ws loopback port: %w", err)
	}

	srv := mqtt.New(&mqtt.Options{
		InlineClient: true,
	})
	if err := srv.AddHook(new(auth.AllowHook), nil); err != nil {
		return nil, fmt.Errorf("add mqtt allow hook: %w", err)
	}

	wsListener := listeners.NewWebsocket(listeners.Config{
		ID:      "ws-internal",
		Address: wsAddr,
	})
	if err := srv.AddListener(wsListener); err != nil {
		return nil, fmt.Errorf("add mqtt websocket listener: %w", err)
	}

	if tcpAddr != "" {
		tcpListener := listeners.NewTCP(listeners.Config{
			ID:      "tcp-local",
			Address: tcpAddr,
		})
		if err := srv.AddListener(tcpListener); err != nil {
			return nil, fmt.Errorf("add mqtt tcp listener: %w", err)
		}
	}

	b := &Broker{
		server: srv,
		wsAddr: wsAddr,
		engine: engine,
	}

	if err := srv.Subscribe("yc/term/+/input", 1, b.handleInputPacket); err != nil {
		return nil, fmt.Errorf("subscribe term input: %w", err)
	}

	targetURL, _ := url.Parse("http://" + wsAddr)
	b.proxy = httputil.NewSingleHostReverseProxy(targetURL)

	go func() {
		if err := srv.Serve(); err != nil {
			log.Printf("mqtt server stopped: %v", err)
		}
	}()

	// Wait briefly until the internal WebSocket listener is accepting TCP connections.
	if err := waitForTCP(wsAddr, 2*time.Second); err != nil {
		_ = srv.Close()
		return nil, fmt.Errorf("mqtt ws listener did not start: %w", err)
	}

	engine.SetDisplayPublisher(b.PublishDisplay)
	engine.PublishIdleDisplays()

	return b, nil
}

// WSProxyHandler returns an http.Handler that bridges /mqtt WebSocket upgrades
// to Mochi's internal WebSocket listener on the single Cloud Run HTTP port.
func (b *Broker) WSProxyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = "/"
		b.proxy.ServeHTTP(w, r)
	})
}

// PublishDisplay publishes a DisplayCommand JSON payload to yc/term/<id>/display.
func (b *Broker) PublishDisplay(terminalID string, cmd DisplayCommand) {
	payload, err := json.Marshal(cmd)
	if err != nil {
		return
	}
	topic := fmt.Sprintf("yc/term/%s/display", terminalID)
	if err := b.server.Publish(topic, payload, false, 0); err != nil {
		log.Printf("mqtt publish %s: %v", topic, err)
	}
}

// Close shuts down the embedded MQTT broker.
func (b *Broker) Close() error {
	return b.server.Close()
}

func (b *Broker) handleInputPacket(_ *mqtt.Client, _ packets.Subscription, pk packets.Packet) {
	parts := strings.Split(pk.TopicName, "/")
	if len(parts) != 4 || parts[0] != "yc" || parts[1] != "term" || parts[3] != "input" {
		return
	}
	terminalID := parts[2]

	var in terminalInputPayload
	if err := json.Unmarshal(pk.Payload, &in); err != nil {
		log.Printf("invalid input payload from %s: %v", terminalID, err)
		return
	}

	// Run asynchronously so we don't block Mochi's inline packet dispatch loop.
	go func() {
		if _, err := b.engine.SubmitDial(terminalID, in.Code, in.TS, in.Sig); err != nil {
			log.Printf("terminal %s input error: %v", terminalID, err)
		}
	}()
}

func pickFreeLoopbackAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, nil
}

func waitForTCP(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(15 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", addr)
}
