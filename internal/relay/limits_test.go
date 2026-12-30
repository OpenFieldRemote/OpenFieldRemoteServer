package relay

import (
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
)

func limitedViewer(t *testing.T, config relaylimit.Config, account string) (*viewerSession, *protocol.Conn, *relaylimit.Manager) {
	t.Helper()
	manager, err := relaylimit.Open("")
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.SetConfig(config); err != nil {
		t.Fatal(err)
	}
	hub := New("")
	hub.SetRelayLimits(manager, func(viewerID string, guest bool) string { return account })
	server, client := websocketPair(t)
	viewer := &viewerSession{
		conn: server, id: "limited-session", viewerID: "viewer-1",
		controls: make(chan []byte, viewerControlSlots), finalControls: make(chan []byte, 1),
		frames: make(chan []byte, 1), fileOut: make(chan []byte, viewerFileSlots), audioFrames: make(chan []byte, 1),
		done: make(chan struct{}),
	}
	limits := hub.openRelayLimiter(viewer)
	if limits == nil || limits.FileBytesPerSecond != config.FileBytesPerSecond || limits.ScreenBitsPerSecond != config.ScreenBitsPerSecond {
		t.Fatalf("advertised limits=%+v", limits)
	}
	viewer.writerActive.Store(true)
	go viewer.writeLoop()
	t.Cleanup(func() { viewer.close(); client.Close() })
	return viewer, client, manager
}

// Agent -> Viewer file records are paced by the Relay itself, and control
// messages are not stuck behind a waiting file record.
func TestRelayPacesHostFileRecordsWithoutDelayingControl(t *testing.T) {
	viewer, client, manager := limitedViewer(t, relaylimit.Config{FileBytesPerSecond: 1 << 20, ScreenBitsPerSecond: 4_000_000}, "acct")
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	record := strings.Repeat("A", 40<<10)
	const records = 40
	go func() {
		for i := 0; i < records; i++ {
			for len(viewer.fileOut) >= cap(viewer.fileOut)-1 {
				time.Sleep(5 * time.Millisecond)
			}
			viewer.enqueueFile(protocol.Message{Type: "secure_file", SessionID: viewer.id, Ciphertext: record})
			if i == records/2 {
				viewer.enqueueControl(protocol.Message{Type: "pong", PingID: "control-probe"})
			}
		}
	}()
	start := time.Now()
	files := 0
	var controlAt time.Duration
	var bytes int
	for files < records {
		_, payload, err := client.ReadMessage()
		if err != nil {
			t.Fatalf("read after %d files: %v", files, err)
		}
		if strings.Contains(string(payload), "control-probe") {
			controlAt = time.Since(start)
			continue
		}
		files++
		bytes += len(payload)
	}
	elapsed := time.Since(start).Seconds()
	rate := float64(bytes) / elapsed
	if rate > 1.1*float64(1<<20) {
		t.Fatalf("host file records forwarded at %.0f B/s, above 1 MiB/s +10%%", rate)
	}
	if controlAt == 0 || controlAt.Seconds() > elapsed*0.8 {
		t.Fatalf("control message delivered at %v of %.2fs: stuck behind paced files", controlAt, elapsed)
	}
	if manager.Traffic().RelayBytes < int64(bytes) || manager.MonthUsage("acct") < int64(bytes) {
		t.Fatalf("relay accounting=%+v usage=%d want>=%d", manager.Traffic(), manager.MonthUsage("acct"), bytes)
	}
}

// A modified Viewer that floods file records is still held to the limit:
// the Relay waits before forwarding each record.
func TestRelayPacesGreedyViewerUploads(t *testing.T) {
	viewer, _, _ := limitedViewer(t, relaylimit.Config{FileBytesPerSecond: 1 << 20}, "")
	const record = 40 << 10
	start := time.Now()
	sent := 0
	for i := 0; i < 40; i++ {
		if !viewer.waitViewerFile(record) {
			t.Fatal("viewer closed")
		}
		sent += record
	}
	rate := float64(sent) / time.Since(start).Seconds()
	if rate > 1.1*float64(1<<20) {
		t.Fatalf("viewer upload forwarded at %.0f B/s", rate)
	}
}

func TestRelayScreenPacingKeepsLatestFrame(t *testing.T) {
	viewer, client, _ := limitedViewer(t, relaylimit.Config{ScreenBitsPerSecond: 1_000_000}, "")
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	frame := make([]byte, 40<<10)
	start := time.Now()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			select {
			case viewer.frames <- frame:
			default:
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	received := 0
	for time.Since(start) < 1500*time.Millisecond {
		kind, payload, err := client.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if kind == protocol.BinaryMessage {
			received += len(payload)
		}
	}
	bits := float64(received*8) / time.Since(start).Seconds()
	// One burst (512 KiB) is admitted up front; beyond that the rate holds.
	if elapsed := time.Since(start).Seconds(); bits > (1_000_000+float64(512<<10)*8/elapsed)*1.1 {
		t.Fatalf("screen forwarded at %.0f bit/s", bits)
	}
}

func TestTrafficReportAccountsP2PBytesAtMostOncePerSecond(t *testing.T) {
	viewer, _, manager := limitedViewer(t, relaylimit.DefaultConfig(), "")
	now := time.Now()
	var last time.Time
	viewer.acceptTrafficReport(protocol.Message{Type: "traffic_report", P2PBytes: 5000}, now, &last)
	viewer.acceptTrafficReport(protocol.Message{Type: "traffic_report", P2PBytes: 5000}, now.Add(100*time.Millisecond), &last)
	viewer.acceptTrafficReport(protocol.Message{Type: "traffic_report", P2PBytes: -1}, now.Add(2*time.Second), &last)
	viewer.acceptTrafficReport(protocol.Message{Type: "traffic_report", P2PBytes: maxTrafficReportBytes + 1}, now.Add(3*time.Second), &last)
	viewer.acceptTrafficReport(protocol.Message{Type: "traffic_report", P2PBytes: 7}, now.Add(4*time.Second), &last)
	if got := manager.Traffic().P2PBytes; got != 5007 {
		t.Fatalf("p2p bytes=%d", got)
	}
	if manager.Traffic().RelaySessions != 0 {
		t.Fatalf("a P2P-only session counted as relay: %d", manager.Traffic().RelaySessions)
	}
}

func TestQuotaExceededSessionGetsMinimumRates(t *testing.T) {
	manager, _ := relaylimit.Open("")
	_ = manager.SetConfig(relaylimit.Config{FileBytesPerSecond: 1 << 20, ScreenBitsPerSecond: 4_000_000, MonthlyQuotaGB: 1})
	manager.AddRelay("heavy", 1_000_000_000)
	hub := New("")
	hub.SetRelayLimits(manager, func(string, bool) string { return "heavy" })
	viewer := &viewerSession{viewerID: "v", done: make(chan struct{})}
	limits := hub.openRelayLimiter(viewer)
	if limits == nil || !limits.QuotaExceeded || limits.FileBytesPerSecond != relaylimit.QuotaFileBytesPerSecond || limits.ScreenBitsPerSecond != relaylimit.QuotaScreenBitsPerSecond {
		t.Fatalf("quota limits=%+v", limits)
	}
}

func TestSessionBudget(t *testing.T) {
	now := time.Unix(100, 0)
	var b sessionBudget
	for i := 0; i < 4; i++ {
		if !b.allow(now) {
			t.Fatal("startup burst throttled")
		}
	}
	if b.allow(now) || b.allow(now.Add(-time.Hour)) || b.allow(now.Add(time.Second-time.Nanosecond)) ||
		!b.allow(now.Add(time.Second)) || b.allow(now.Add(time.Second)) {
		t.Fatal("expected a single credit after one second")
	}
	for i := 0; i < 5; i++ {
		if b.allow(now.Add(time.Hour)) != (i < 4) {
			t.Fatal("idle credit must saturate at four")
		}
	}
}
