package main

import (
	"context"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

// /ws/viewer?watch=online uses the existing account socket, without a
// session grant, ICE credentials or access to another user's presence.
func serveOnlineWatch(db *store.Store, directory consoleIdentity, hub *relay.Hub, conn *protocol.Conn, user, token string) error {
	// A subscription is not a remote desktop. Revalidate at heartbeat and
	// delivery without counting the watcher as a login-bound remote session.
	conn.SetMaxPayload(4096)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var m protocol.Message
	if err := conn.ReadJSON(&m); err != nil {
		return err
	}
	id := m.DeviceID
	if m.Type != "watch_device" || !publicIdentityIDPattern.MatchString(id) {
		return nil
	}
	allowed := func() bool {
		if !directory.Valid(token) {
			return false
		}
		_, err := db.EffectiveDeviceAccess(context.Background(), user, id)
		return err == nil
	}
	send := func(m protocol.Message) error {
		conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		return conn.WriteJSON(m)
	}
	denied := protocol.Message{Type: "error", ErrorCode: "viewer_unauthorized"}
	if !allowed() {
		return send(denied)
	}
	online, cancel := hub.WatchOnline(id)
	defer cancel()
	if err := send(protocol.Message{Type: "device_waiting", DeviceID: id}); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn.SetReadDeadline(time.Now().Add(60 * time.Second))
			var response protocol.Message
			if err := conn.ReadJSON(&response); err != nil || response.Type != "pong" {
				return
			}
		}
	}()
	tick := time.NewTicker(25 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return nil
		case <-tick.C:
			if !allowed() {
				return send(denied)
			}
			if err := send(protocol.Message{Type: "ping"}); err != nil {
				return err
			}
		case <-online:
			if !allowed() {
				return send(denied)
			}
			return send(protocol.Message{Type: "device_online", DeviceID: id})
		}
	}
}
