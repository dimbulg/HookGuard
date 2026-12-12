package main

import (
	"database/sql"
	"log"
	"os"
	"strconv"

	_ "github.com/lib/pq"
)

const batchSize = 1000
const defaultRetentionDays = 7
const defaultAuditRetentionDays = 180

// deleteEventsQuery removes only terminal events older than retentionDays in batches.
// Events are preserved when:
// 1) there is no delivery yet (possible in-flight processing gap), or
// 2) at least one delivery is non-terminal (PENDING/PENDING_RETRY/RETRY_IN_PROGRESS).
// Deliveries for deleted terminal events are removed automatically via ON DELETE CASCADE.
const deleteEventsQuery = `WITH candidates AS (
	SELECT e.id
	FROM events e
	WHERE e.created_at < NOW() - make_interval(days => $2)
	  AND EXISTS (
		SELECT 1 FROM deliveries d
		WHERE d.event_id = e.id
	  )
	  AND NOT EXISTS (
		SELECT 1 FROM deliveries d
		WHERE d.event_id = e.id
		  AND d.status NOT IN ('SUCCESS', 'FAILED', 'FILTERED')
	  )
	ORDER BY e.created_at ASC
	LIMIT $1
)
DELETE FROM events e
USING candidates c
WHERE e.id = c.id`

// deleteOrphanedDeliveriesQuery removes deliveries older than retentionDays
// that have no parent event (orphans from race conditions or schema changes).
const deleteOrphanedDeliveriesQuery = `DELETE FROM deliveries WHERE id IN (
	SELECT d.id FROM deliveries d
	LEFT JOIN events e ON e.id = d.event_id
	WHERE d.created_at < NOW() - make_interval(days => $2)
	  AND e.id IS NULL
	LIMIT $1
)`

// deleteAuditLogQuery removes old management control-plane audit records.
const deleteAuditLogQuery = `DELETE FROM management_audit_log WHERE id IN (
	SELECT id
	FROM management_audit_log
	WHERE created_at < NOW() - make_interval(days => $2)
	ORDER BY created_at ASC
	LIMIT $1
)`

func parsePositiveIntEnv(name string, fallback, min, max int) int {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		log.Printf("Invalid %s=%q, using default %d", name, raw, fallback)
		return fallback
	}
	if parsed < min {
		log.Printf("%s=%d below minimum %d, clamping", name, parsed, min)
		return min
	}
	if parsed > max {
		log.Printf("%s=%d above maximum %d, clamping", name, parsed, max)
		return max
	}
	return parsed
}

func main() {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		log.Fatal("DATABASE_URL environment variable is required")
	}
	retentionDays := parsePositiveIntEnv("HOOKGUARD_RETENTION_DAYS", defaultRetentionDays, 1, 3650)
	auditRetentionDays := parsePositiveIntEnv("HOOKGUARD_AUDIT_RETENTION_DAYS", defaultAuditRetentionDays, 1, 3650)

	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		log.Fatalf("Failed to open DB: %v", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(5)
	db.SetMaxIdleConns(2)

	if err := db.Ping(); err != nil {
		log.Fatalf("Failed to connect to DB: %v", err)
	}

	// Ensure today's and tomorrow's payload partitions exist.
	if _, err := db.Exec(`SELECT ensure_event_payloads_partition((NOW() AT TIME ZONE 'UTC')::date)`); err != nil {
		log.Printf("Warning: ensure current payload partition failed: %v", err)
	}
	if _, err := db.Exec(`SELECT ensure_event_payloads_partition(((NOW() AT TIME ZONE 'UTC')::date + INTERVAL '1 day')::date)`); err != nil {
		log.Printf("Warning: ensure next-day payload partition failed: %v", err)
	}

	// Drop old payload partitions first for cheap retention of large payload bytes.
	var droppedPayloadPartitions int
	if err := db.QueryRow(`SELECT COALESCE(drop_old_event_payload_partitions($1), 0)`, retentionDays).Scan(&droppedPayloadPartitions); err != nil {
		log.Printf("Warning: failed to drop old payload partitions: %v", err)
	} else if droppedPayloadPartitions > 0 {
		log.Printf("Dropped %d old payload partitions.", droppedPayloadPartitions)
	}

	// Delete old events in batches (older than 7 days)
	// Deliveries are removed automatically via ON DELETE CASCADE
	totalEvents := int64(0)
	for {
		res, err := db.Exec(deleteEventsQuery, batchSize, retentionDays)
		if err != nil {
			log.Printf("Error deleting old events batch: %v", err)
			break
		}
		rows, _ := res.RowsAffected()
		totalEvents += rows
		if rows < int64(batchSize) {
			break
		}
	}
	log.Printf("Cleaned up %d old events (deliveries removed via cascade).", totalEvents)

	// Delete orphaned deliveries in batches (older than 7 days, no parent event)
	totalDeliveries := int64(0)
	for {
		res, err := db.Exec(deleteOrphanedDeliveriesQuery, batchSize, retentionDays)
		if err != nil {
			log.Printf("Error deleting orphaned deliveries batch: %v", err)
			break
		}
		rows, _ := res.RowsAffected()
		totalDeliveries += rows
		if rows < int64(batchSize) {
			break
		}
	}
	log.Printf("Cleaned up %d orphaned old deliveries.", totalDeliveries)

	// Delete old management audit rows in batches (if table exists).
	var auditTableExists bool
	if err := db.QueryRow(`SELECT to_regclass('public.management_audit_log') IS NOT NULL`).Scan(&auditTableExists); err != nil {
		log.Printf("Warning: failed to detect management_audit_log table: %v", err)
	} else if auditTableExists {
		totalAuditRows := int64(0)
		for {
			res, err := db.Exec(deleteAuditLogQuery, batchSize, auditRetentionDays)
			if err != nil {
				log.Printf("Warning: failed to clean up management audit log batch: %v", err)
				break
			}
			rows, _ := res.RowsAffected()
			totalAuditRows += rows
			if rows < int64(batchSize) {
				break
			}
		}
		log.Printf("Cleaned up %d old management audit rows.", totalAuditRows)
	} else {
		log.Printf("management_audit_log table not found; skipping audit retention cleanup")
	}
}
