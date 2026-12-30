package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

type ConnectionRecord struct {
	protocol.SessionMetrics
	DeviceID    string   `json:"deviceId"`
	Time        int64    `json:"time"`
	End         int64    `json:"end,omitempty"`
	Device      string   `json:"device"`
	Viewer      string   `json:"viewer"`
	Outgoing    bool     `json:"outgoing"`
	Incoming    bool     `json:"incoming"`
	Method      string   `json:"method"`
	Permissions []string `json:"permissions"`
	Transport   string   `json:"transport,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	Result      string   `json:"result"`
	SessionID   string   `json:"-"`
}

// Personal history is narrower than the team audit log, even for owners.
// A delegated grant doesn't make the recipient the owner of a host. Filter
// before pagination and never expose correlation IDs, IPs or raw metadata.
func (s *Store) ConnectionHistory(ctx context.Context, user string, since time.Time, before int64, filter string) ([]ConnectionRecord, int64, error) {
	rows, err := s.db.QueryContext(ctx, `
 SELECT a.rowid,a.occurred_at,COALESCE(e.occurred_at,0),d.id,COALESCE(NULLIF(COALESCE(us.alias,ds.alias),''),d.name),
 v.user_id IS NOT NULL,g.user_id IS NOT NULL,a.action,a.metadata_json,COALESCE(e.metadata_json,'{}')
 FROM audit_events a
 JOIN devices d ON d.id=a.target_id
 LEFT JOIN device_settings ds ON ds.device_id=d.id
 LEFT JOIN account_device_settings us ON us.device_id=d.id AND us.user_id=?
 LEFT JOIN viewer_identity_owners v ON COALESCE(json_extract(a.metadata_json,'$.guest'),0)=0 AND v.viewer_id=a.actor_id AND a.actor_type='viewer' AND v.user_id=? AND v.created_at<=a.occurred_at
 LEFT JOIN user_device_access g ON g.device_id=d.id AND g.user_id=? AND g.access='control' AND g.created_by=g.user_id AND g.created_at<=a.occurred_at
 LEFT JOIN audit_events e ON e.rowid=(SELECT b.rowid FROM audit_events b WHERE a.action='session.start' AND b.target_id=a.target_id
 AND b.action='session.end' AND b.outcome='success' AND b.occurred_at>=a.occurred_at
 AND json_extract(b.metadata_json,'$.sessionId')=json_extract(a.metadata_json,'$.sessionId') LIMIT 1)
 WHERE a.target_type='device' AND a.rowid<? AND a.occurred_at>=?
 AND (v.user_id IS NOT NULL OR g.user_id IS NOT NULL)
 AND (?<>'out' OR v.user_id IS NOT NULL) AND (?<>'in' OR g.user_id IS NOT NULL)
 AND ((?<>'failed' AND a.action='session.start' AND a.outcome='success') OR
 (a.action IN ('session.authorize','assist_invite.lock','assist_invite.redeem') AND a.outcome='denied'))
 ORDER BY a.rowid DESC LIMIT 101`, user, user, user, before, since.Unix(), filter, filter, filter)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	result := []ConnectionRecord{}
	var cursor int64
	for rows.Next() {
		if len(result) == 100 {
			return result, cursor, nil
		}
		var item ConnectionRecord
		var action, start, end string
		if err = rows.Scan(&cursor, &item.Time, &item.End, &item.DeviceID, &item.Device, &item.Outgoing, &item.Incoming, &action, &start, &end); err != nil {
			return nil, 0, err
		}
		var meta struct {
			SessionID, ViewerName, Authorization string
			Capabilities                         []string
		}
		var final struct {
			protocol.SessionMetrics
			Transport, EndReason string
			Capabilities         []string
		}
		if err = json.Unmarshal([]byte(start), &meta); err != nil {
			return nil, 0, err
		}
		if err = json.Unmarshal([]byte(end), &final); err != nil {
			return nil, 0, err
		}
		item.SessionID, item.Viewer, item.Method, item.Permissions = meta.SessionID, meta.ViewerName, meta.Authorization, meta.Capabilities
		item.Transport, item.Reason = final.Transport, final.EndReason
		item.SessionMetrics = final.SessionMetrics
		if final.Capabilities != nil {
			item.Permissions = final.Capabilities
		}
		if item.Route == "" && item.End != 0 {
			item.Duration = max(0, item.End-item.Time)
			switch item.Transport {
			case "relay":
				item.Route = "relay"
			case "webrtc":
				item.Route = "direct"
			}
		}
		switch action {
		case "session.start":
			item.Result = "ended"
			if item.End == 0 {
				item.Result = "interrupted"
			}
		case "session.authorize":
			item.Result = "denied"
		default:
			item.Method = "assistance"
			item.Result = "invalid_code"
		}
		result = append(result, item)
	}
	return result, 0, rows.Err()
}

const historyEndIndex = `CREATE INDEX IF NOT EXISTS audit_session_ends_idx ON audit_events(target_id, occurred_at) WHERE action='session.end'`
