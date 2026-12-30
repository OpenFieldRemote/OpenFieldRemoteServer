package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// DirectoryEntry is a single read snapshot of the data sent to clients.
// The access field is informational. Session authorization rechecks live
// grants with EffectiveDeviceAccess.
type DirectoryEntry struct {
	Device
	SortOrder int32
	Revision  int64
	Owned     bool
	Access    string
	Policy    DeviceTrustPolicy
	Receipts  []DeviceTrustPolicyReceipt
	Rotations []DeviceKeyRotation
}

// Resolve the strongest direct or inherited grant before reading the
// device metadata. Auditors are always capped at view access. Every role,
// owner and admin included, sees only devices it added or was granted:
// accounts on one server are independent. The admin console lists all
// devices through DeviceDirectory with manage set.
const directoryGrants = `WITH grants AS (
 SELECT device_id,access FROM user_device_access WHERE user_id=?1
 UNION ALL
 SELECT m.device_id,g.access FROM user_group_access g
 JOIN device_group_memberships m ON m.group_id=g.group_id WHERE g.user_id=?1
), visible AS (
 SELECT device_id, CASE WHEN MAX(access='control') AND u.role<>'auditor' THEN 'control' ELSE 'view' END AS permission
 FROM grants JOIN users u ON u.id=?1
 WHERE u.role IN ('owner','admin','member','auditor') AND u.disabled=0 AND u.security_reset_required=0 AND u.erased_at IS NULL
 GROUP BY device_id
) `

// DeviceDirectory reads all visible devices in one transaction. No query is
// issued per row. An unconfigured policy uses the same virtual revision as
// DeviceTrustPolicy, and members never fetch the administrator receipts.
func (s *Store) DeviceDirectory(ctx context.Context, userID string, manage bool) ([]DirectoryEntry, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	items, err := readDirectory(ctx, tx, userID, manage)
	if err != nil {
		return nil, err
	}
	// Avoid the SQLite parameter limit even on large self-hosted instances.
	const batchSize = 400
	for start := 0; start < len(items); start += batchSize {
		batch := items[start:min(start+batchSize, len(items))]
		if err := loadDirectoryHistory(ctx, tx, batch, manage); err != nil {
			return nil, err
		}
	}
	return items, tx.Commit()
}

func readDirectory(ctx context.Context, tx *sql.Tx, userID string, manage bool) ([]DirectoryEntry, error) {
	prefix, access, join := "", "'control'", ""
	if !manage {
		prefix, access = directoryGrants, "v.permission"
		join = " JOIN visible v ON v.device_id=d.id AND d.status='active'"
	}
	query := prefix + `SELECT d.id,d.name,d.platform,d.version,d.public_key,d.key_fingerprint,d.status,
 d.created_at,d.last_seen_at,d.last_connected_at,d.revoked_at,
 COALESCE(us.alias,ds.alias,''),COALESCE(us.group_name,ds.group_name,''),COALESCE(us.notes,ds.notes,''),
 COALESCE(us.favorite,ds.favorite,0),COALESCE(us.updated_at,ds.updated_at),COALESCE(us.sort_order,0),COALESCE(us.revision,0),
 EXISTS(SELECT 1 FROM user_device_access g WHERE g.device_id=d.id AND g.user_id=?1 AND g.created_by=g.user_id AND g.access='control'),` + access + `,
  COALESCE(p.enforced,0),COALESCE(p.max_trust_lease,''),COALESCE(p.max_session_duration,''),
  COALESCE(p.allowed_capabilities_json,''),COALESCE(p.revision,1),COALESCE(p.updated_at,0),COALESCE(p.updated_by,'')` +
		deviceTables + join + ` LEFT JOIN device_trust_policies p ON p.device_id=d.id
 LEFT JOIN account_device_settings us ON us.user_id=?1 AND us.device_id=d.id
 WHERE NOT EXISTS(SELECT 1 FROM removed_devices r WHERE r.device_id=d.id)
 ORDER BY COALESCE(us.favorite,ds.favorite,0) DESC, COALESCE(us.sort_order,0),
 COALESCE(NULLIF(COALESCE(us.alias,ds.alias),''),d.name),d.id`
	rows, err := tx.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := make([]DirectoryEntry, 0)
	for rows.Next() {
		var entry DirectoryEntry
		p := &entry.Policy
		var caps string
		var updated int64
		device, err := scanDevice(rows, &entry.SortOrder, &entry.Revision, &entry.Owned, &entry.Access, &p.Enforced, &p.MaxTrustLease, &p.MaxSessionDuration,
			&caps, &p.Revision, &updated, &p.UpdatedBy)
		if err != nil {
			return nil, err
		}
		entry.Device = device
		p.DeviceID = device.ID
		p.Configured = p.Revision > 1
		p.AllowedCapabilities = []string{}
		if p.Configured {
			if err := decodePolicyCapabilities(caps, &p.AllowedCapabilities); err != nil {
				return nil, err
			}
			value := time.Unix(updated, 0).UTC()
			p.UpdatedAt = &value
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func loadDirectoryHistory(ctx context.Context, tx *sql.Tx, batch []DirectoryEntry, manage bool) error {
	byID := make(map[string]*DirectoryEntry, len(batch))
	args := make([]any, len(batch))
	for i := range batch {
		byID[batch[i].ID] = &batch[i]
		args[i] = batch[i].ID
	}
	ids := "(" + strings.Repeat("?,", len(batch)-1) + "?)"
	// Select just the last 32 per device using the (device_id,sequence)
	// index. Return them oldest first, as in ListDeviceKeyRotations.
	rows, err := tx.QueryContext(ctx, `SELECT d.id,r.sequence,r.previous_public_key,r.public_key,r.signature,r.rotated_at
  FROM devices d JOIN device_key_rotations r ON r.rowid IN (
   SELECT rowid FROM device_key_rotations WHERE device_id=d.id ORDER BY sequence DESC LIMIT 32
  ) WHERE d.id IN `+ids+` ORDER BY d.id,r.sequence`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var item DeviceKeyRotation
		var rotated int64
		if err := rows.Scan(&id, &item.Sequence, &item.PreviousPublicKey, &item.PublicKey, &item.Signature, &rotated); err != nil {
			return err
		}
		item.RotatedAt = time.Unix(rotated, 0).UTC()
		byID[id].Rotations = append(byID[id].Rotations, item)
	}
	if err := rows.Err(); err != nil || !manage {
		return err
	}
	// RecordDeviceTrustPolicyReceipt retains at most 32 rows per device.
	receipts, err := tx.QueryContext(ctx, `SELECT device_id,policy_key_id,revision,policy_expires_at,
  state,effective_max_trust_lease,policy_version,effective_max_session_duration,effective_capabilities_json,accepted_at,recorded_at,
  agent_public_key,agent_signature FROM device_trust_policy_receipts
  WHERE device_id IN `+ids+` ORDER BY device_id,accepted_at DESC,recorded_at DESC,policy_key_id,revision DESC`, args...)
	if err != nil {
		return err
	}
	defer receipts.Close()
	for receipts.Next() {
		item, err := scanDeviceTrustPolicyReceipt(receipts)
		if err != nil {
			return err
		}
		entry := byID[item.DeviceID]
		if len(entry.Receipts) < 32 {
			entry.Receipts = append(entry.Receipts, item)
		}
	}
	return receipts.Err()
}
