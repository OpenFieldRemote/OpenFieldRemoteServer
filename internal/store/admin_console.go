package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

// ConsoleDirectory contains account references only. A self-granted control
// row is created by AuthorizeDevice at enrollment. A delegated grant does not
// make the recipient the device owner.
type ConsoleDirectory struct {
	Owners    map[string]string `json:"owners"`
	Viewers   map[string]string `json:"viewers"`
	LastLogin map[string]int64  `json:"lastLogin"`
}

func (s *Store) ConsoleDirectory(ctx context.Context) (ConsoleDirectory, error) {
	d := ConsoleDirectory{map[string]string{}, map[string]string{}, map[string]int64{}}
	rows, err := s.db.QueryContext(ctx, `
 SELECT 'device',device_id,user_id,0 FROM user_device_access WHERE created_by=user_id AND access='control'
 UNION ALL SELECT 'viewer',viewer_id,user_id,0 FROM viewer_identity_owners
 UNION ALL SELECT 'login','',actor_id,MAX(occurred_at) FROM audit_events WHERE actor_type='user' AND outcome='success' AND action IN ('auth.login','auth.resume') GROUP BY actor_id`)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, key, id string
		var at int64
		if err := rows.Scan(&kind, &key, &id, &at); err != nil {
			return d, err
		}
		switch kind {
		case "device":
			d.Owners[key] = id
		case "viewer":
			d.Viewers[key] = id
		case "login":
			d.LastLogin[id] = at
		}
	}
	return d, rows.Err()
}

// ConsoleEvents filters before paging so unrelated high-frequency events
// cannot displace connections or management actions. Never return mail,
// raw audit metadata, network addresses, file names or input.
type ConsoleEvent struct {
	protocol.SessionMetrics
	Time          int64  `json:"time"`
	Actor         string `json:"actor"`
	Target        string `json:"target"`
	Action        string `json:"action"`
	Outcome       string `json:"outcome"`
	ViewerName    string `json:"viewerName,omitempty"`
	Authorization string `json:"authorization,omitempty"`
	Transport     string `json:"transport,omitempty"`
	EndReason     string `json:"endReason,omitempty"`
	Guest         bool   `json:"guest,omitempty"`
	Disabled      bool   `json:"disabled,omitempty"`
	StatusChanged bool   `json:"statusChanged,omitempty"`
	RoleChanged   bool   `json:"roleChanged,omitempty"`
	Role          string `json:"role,omitempty"`
}

func (s *Store) ConsoleEvents(ctx context.Context, since time.Time, before int64) ([]ConsoleEvent, int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.rowid,a.occurred_at,a.actor_id,a.target_id,a.action,a.outcome,a.metadata_json
 FROM audit_events a WHERE occurred_at>=? AND a.rowid<? AND (
 a.action IN ('session.start','session.end','session.authorize','team.user.update','team.invitation.create','team.invitation.revoke','team.user.logout','device.revoke','admin.disconnect','relay_limits.update','instance.auth_settings_update','instance.backup','instance.time_limits','account.email_change') OR
 (a.action IN ('assist_invite.lock','assist_invite.redeem') AND a.outcome='denied'))
 ORDER BY a.rowid DESC LIMIT 501`, since.UTC().Unix(), before)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []ConsoleEvent{}
	var cursor int64
	for rows.Next() {
		if len(items) == 500 {
			return items, cursor, nil
		}
		var item ConsoleEvent
		var raw, actor, target, action, outcome string
		var stamp int64
		if err := rows.Scan(&cursor, &stamp, &actor, &target, &action, &outcome, &raw); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal([]byte(raw), &item)
		item.Actor, item.Target, item.Action, item.Time, item.Outcome = actor, target, action, stamp, outcome
		items = append(items, item)
	}
	return items, 0, rows.Err()
}
func (s *Store) ConsoleSummary(ctx context.Context) (map[string]int, error) {
	var today, direct, relay int
	now := s.now().UTC()
	err := s.db.QueryRowContext(ctx, `SELECT
 COUNT(*) FILTER(WHERE action='session.start' AND occurred_at>=?),
 COUNT(*) FILTER(WHERE action='session.end' AND COALESCE(json_extract(metadata_json,'$.route'),json_extract(metadata_json,'$.transport')) IN ('direct','webrtc')),
 COUNT(*) FILTER(WHERE action='session.end' AND COALESCE(json_extract(metadata_json,'$.route'),json_extract(metadata_json,'$.transport')) IN ('relay','turn'))
 FROM audit_events WHERE occurred_at>=? AND outcome='success' AND action IN ('session.start','session.end')`, now.Truncate(24*time.Hour).Unix(), now.AddDate(0, 0, -7).Unix()).Scan(&today, &direct, &relay)
	return map[string]int{"today": today, "direct": direct, "relay": relay}, err
}
