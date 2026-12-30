package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

func TestTeamPolicyTemplatesPersistAndUseRevisionCAS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "templates.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	created, err := database.CreateTeamPolicyTemplate(ctx, "  紧急支持  ", "owner", true, "8h", "30m", []string{"screen", "control"})
	if err != nil {
		t.Fatal(err)
	}
	if created.Name != "紧急支持" || created.Revision != 1 || !reflect.DeepEqual(created.AllowedCapabilities, []string{"screen", "control"}) {
		t.Fatalf("created=%+v", created)
	}
	if _, err := database.CreateTeamPolicyTemplate(ctx, "紧急支持", "owner", false, "", "", []string{}); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("duplicate err=%v", err)
	}
	if _, err := database.UpdateTeamPolicyTemplate(ctx, created.ID, "只读支持", "owner", 99, true, "7d", "1h", []string{"screen"}); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("stale update err=%v", err)
	}
	updated, err := database.UpdateTeamPolicyTemplate(ctx, created.ID, "只读支持", "owner", 1, true, "7d", "1h", []string{"screen"})
	if err != nil || updated.Revision != 2 || updated.Name != "只读支持" {
		t.Fatalf("updated=%+v err=%v", updated, err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	database, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	items, err := database.ListTeamPolicyTemplates(ctx)
	if err != nil || len(items) != 1 || items[0].Revision != 2 || items[0].ID != created.ID {
		t.Fatalf("items=%+v err=%v", items, err)
	}
	if err := database.DeleteTeamPolicyTemplate(ctx, created.ID, 1); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("stale delete err=%v", err)
	}
	if err := database.DeleteTeamPolicyTemplate(ctx, created.ID, 2); err != nil {
		t.Fatal(err)
	}
	if err := database.DeleteTeamPolicyTemplate(ctx, created.ID, 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing delete err=%v", err)
	}
}

func TestTeamPolicyTemplateRejectsNonCanonicalPolicyAndSchema32IsInspectable(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "templates.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	if _, _, err := database.EnsureInstance(ctx, "Template Test"); err != nil {
		t.Fatal(err)
	}
	invalid := []struct {
		name, lease, duration string
		enforced              bool
		capabilities          []string
	}{
		{"", "8h", "30m", true, []string{"screen"}},
		{"bad\nname", "8h", "30m", true, []string{"screen"}},
		{"remove-smuggle", "", "", false, []string{"screen"}},
		{"bad-order", "8h", "30m", true, []string{"control", "screen"}},
		{"duplicate", "8h", "30m", true, []string{"screen", "screen"}},
		{"unknown", "8h", "30m", true, []string{"camera"}},
	}
	for _, testCase := range invalid {
		if _, err := database.CreateTeamPolicyTemplate(ctx, testCase.name, "owner", testCase.enforced, testCase.lease, testCase.duration, testCase.capabilities); !errors.Is(err, ErrTeamPolicyTemplate) {
			t.Fatalf("case=%s err=%v", testCase.name, err)
		}
	}
	info, err := InspectDatabase(ctx, database.path)
	if err != nil || info.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("info=%+v err=%v", info, err)
	}
}
