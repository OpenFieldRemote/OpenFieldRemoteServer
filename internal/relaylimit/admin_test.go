package relaylimit

import (
	"testing"
	"time"
)

func TestNodeBandwidthSharedAcrossSessions(t *testing.T) {
	now := time.Now()
	manager, err := open("", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.SetConfig(Config{TotalBitsPerSecond: -1}); err == nil {
		t.Fatal("negative rate")
	}
	if err := manager.SetConfig(Config{TotalBitsPerSecond: 8 << 20}); err != nil {
		t.Fatal(err)
	}
	a, b := manager.OpenSession("a"), manager.OpenSession("b")
	a.TakeScreen(512 << 10)
	if delay := b.ReserveFile(1 << 20); delay != time.Second || a.ScreenDue() != time.Second {
		t.Fatalf("delay %v", delay)
	}
	now = now.Add(time.Second)
	if a.ScreenDue() != 0 {
		t.Fatal("debt remained")
	}
	if manager.Bandwidth()[now.Add(-time.Second).Unix()/3600%24].Peak != 12<<20 {
		t.Fatal("missing peak")
	}
}
