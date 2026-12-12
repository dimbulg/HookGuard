package main

import (
	"os"
	"strings"
	"testing"
)

// Tests reference the package-level constants (deleteEventsQuery,
// deleteOrphanedDeliveriesQuery) defined in main.go so they can
// never drift out of sync with the actual SQL that is executed.

func TestDeleteEventsQuerySyntax(t *testing.T) {
	if !strings.Contains(deleteEventsQuery, "DELETE FROM events") {
		t.Error("events cleanup query must target the events table")
	}
	if !strings.Contains(deleteEventsQuery, "make_interval(days => $2)") {
		t.Error("events cleanup query must use parameterized retention interval")
	}
	if !strings.Contains(deleteEventsQuery, "$1") {
		t.Error("events cleanup query must use parameterised batch size")
	}
	if !strings.Contains(deleteEventsQuery, "AND EXISTS (") {
		t.Error("events cleanup query must keep rows without deliveries to avoid dropping in-flight events")
	}
	if !strings.Contains(deleteEventsQuery, "AND NOT EXISTS (") {
		t.Error("events cleanup query must skip events with non-terminal deliveries")
	}
	if !strings.Contains(deleteEventsQuery, "d.status NOT IN ('SUCCESS', 'FAILED', 'FILTERED')") {
		t.Error("events cleanup query must treat SUCCESS/FAILED/FILTERED as terminal")
	}
}

func TestDeleteOrphanedDeliveriesQuerySyntax(t *testing.T) {
	if !strings.Contains(deleteOrphanedDeliveriesQuery, "DELETE FROM deliveries") {
		t.Error("deliveries cleanup query must target the deliveries table")
	}
	if !strings.Contains(deleteOrphanedDeliveriesQuery, "make_interval(days => $2)") {
		t.Error("deliveries cleanup query must use parameterized retention interval")
	}
	if !strings.Contains(deleteOrphanedDeliveriesQuery, "$1") {
		t.Error("deliveries cleanup query must use parameterised batch size")
	}
	if !strings.Contains(deleteOrphanedDeliveriesQuery, "LEFT JOIN events") {
		t.Error("orphaned deliveries query must join events to find orphans")
	}
}

func TestDeleteAuditLogQuerySyntax(t *testing.T) {
	if !strings.Contains(deleteAuditLogQuery, "DELETE FROM management_audit_log") {
		t.Error("audit cleanup query must target the management_audit_log table")
	}
	if !strings.Contains(deleteAuditLogQuery, "make_interval(days => $2)") {
		t.Error("audit cleanup query must use parameterized retention interval")
	}
	if !strings.Contains(deleteAuditLogQuery, "$1") {
		t.Error("audit cleanup query must use parameterised batch size")
	}
}

func TestBatchSizePositive(t *testing.T) {
	if batchSize <= 0 {
		t.Errorf("batchSize must be positive, got %d", batchSize)
	}
}

func TestDefaultRetentionDaysPositive(t *testing.T) {
	if defaultRetentionDays <= 0 {
		t.Errorf("defaultRetentionDays must be positive, got %d", defaultRetentionDays)
	}
}

func TestDefaultAuditRetentionDaysPositive(t *testing.T) {
	if defaultAuditRetentionDays <= 0 {
		t.Errorf("defaultAuditRetentionDays must be positive, got %d", defaultAuditRetentionDays)
	}
}

func TestParsePositiveIntEnvFallbackAndClamp(t *testing.T) {
	t.Setenv("TEST_PARSE_INT", "")
	if got := parsePositiveIntEnv("TEST_PARSE_INT", 7, 1, 10); got != 7 {
		t.Fatalf("expected fallback 7, got %d", got)
	}

	t.Setenv("TEST_PARSE_INT", "not-a-number")
	if got := parsePositiveIntEnv("TEST_PARSE_INT", 7, 1, 10); got != 7 {
		t.Fatalf("expected fallback on invalid value, got %d", got)
	}

	t.Setenv("TEST_PARSE_INT", "0")
	if got := parsePositiveIntEnv("TEST_PARSE_INT", 7, 1, 10); got != 1 {
		t.Fatalf("expected clamp to min=1, got %d", got)
	}

	t.Setenv("TEST_PARSE_INT", "42")
	if got := parsePositiveIntEnv("TEST_PARSE_INT", 7, 1, 10); got != 10 {
		t.Fatalf("expected clamp to max=10, got %d", got)
	}

	t.Setenv("TEST_PARSE_INT", "5")
	if got := parsePositiveIntEnv("TEST_PARSE_INT", 7, 1, 10); got != 5 {
		t.Fatalf("expected parsed value 5, got %d", got)
	}

	// Ensure env cleanup for non-parallel test environments.
	_ = os.Unsetenv("TEST_PARSE_INT")
}
