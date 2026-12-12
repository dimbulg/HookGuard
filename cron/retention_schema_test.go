package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func extractFunctionBlock(content, marker string) (string, error) {
	start := strings.Index(content, marker)
	if start == -1 {
		return "", fmt.Errorf("marker not found: %s", marker)
	}
	remaining := content[start:]
	end := strings.Index(remaining, "$$;")
	if end == -1 {
		return "", fmt.Errorf("end delimiter not found for marker: %s", marker)
	}
	return remaining[:end+3], nil
}

func TestPayloadPartitionDropFunctionGuardsUnsafeEvents(t *testing.T) {
	t.Helper()

	type fileCase struct {
		name string
		path string
	}

	files := []fileCase{
		{name: "postgres init", path: "../docker/postgres/init.sql"},
		{name: "management migration", path: "../management/src/lib/db.ts"},
	}

	for _, tc := range files {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatalf("read %s: %v", tc.path, err)
			}

			block, err := extractFunctionBlock(string(raw), "CREATE OR REPLACE FUNCTION drop_old_event_payload_partitions")
			if err != nil {
				t.Fatalf("extract drop function in %s: %v", tc.path, err)
			}

			required := []string{
				"SELECT EXISTS (",
				"OR NOT EXISTS (",
				"d.status NOT IN (''SUCCESS'', ''FAILED'', ''FILTERED'')",
				"WHERE d.event_id = p.event_id",
			}
			for _, snippet := range required {
				if !strings.Contains(block, snippet) {
					t.Fatalf("missing safety guard %q in %s", snippet, tc.path)
				}
			}
		})
	}
}

func TestSchemaContainsManagementAuditLogTable(t *testing.T) {
	t.Helper()

	type fileCase struct {
		name string
		path string
	}

	files := []fileCase{
		{name: "postgres init", path: "../docker/postgres/init.sql"},
		{name: "management migration", path: "../management/src/lib/db.ts"},
	}

	for _, tc := range files {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatalf("read %s: %v", tc.path, err)
			}
			content := string(raw)
			if !strings.Contains(content, "CREATE TABLE IF NOT EXISTS management_audit_log") {
				t.Fatalf("missing management_audit_log table in %s", tc.path)
			}
			if !strings.Contains(content, "idx_management_audit_org_created_at") {
				t.Fatalf("missing management_audit_log organization index in %s", tc.path)
			}
		})
	}
}

func TestSchemaContainsDeliveryStatusFilterIndexes(t *testing.T) {
	t.Helper()

	type fileCase struct {
		name string
		path string
	}

	files := []fileCase{
		{name: "postgres init", path: "../docker/postgres/init.sql"},
		{name: "management migration", path: "../management/src/lib/db.ts"},
	}

	required := []string{
		"idx_deliveries_event_status",
		"idx_deliveries_event_manual_true",
	}

	for _, tc := range files {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatalf("read %s: %v", tc.path, err)
			}
			content := string(raw)
			for _, snippet := range required {
				if !strings.Contains(content, snippet) {
					t.Fatalf("missing %s in %s", snippet, tc.path)
				}
			}
		})
	}
}
