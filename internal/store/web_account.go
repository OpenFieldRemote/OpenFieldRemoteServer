package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

// Keep the startup mismatch guard without requiring a coordinated environment
// edit when the owner proves both addresses. Only the exact configured/current
// pair is accepted. The old address itself need not remain in the database.
func ownerEmailPair(configured, current string) string {
	sum := sha256.Sum256([]byte(configured + "\x00" + current))
	return hex.EncodeToString(sum[:])
}

func (s *Store) OwnerEmailMatches(ctx context.Context, configured, current string) bool {
	if configured == "" || configured == current {
		return true
	}
	pair, found, err := s.Setting(ctx, "owner.verified_email_change")
	return err == nil && found && pair == ownerEmailPair(configured, current)
}

func (s *Store) SetMyDisplayName(ctx context.Context, id, name string) (User, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.IndexFunc(name, unicode.IsControl) >= 0 || utf8.RuneCountInString(name) > 80 {
		return User{}, ErrTeamValidation
	}
	result, err := s.db.ExecContext(ctx, `UPDATE users SET display_name=?,updated_at=? WHERE id=? AND disabled=0 AND security_reset_required=0 AND erased_at IS NULL`, name, s.now().Unix(), id)
	if err != nil {
		return User{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return User{}, ErrAccessDenied
	}
	return s.User(ctx, id)
}

// ReplaceLoginEmail commits only if both principals are still authorized and
// the verified old address is current. Invalidate remembered logins in the
// same transaction, except the browser that proved both addresses.
func (s *Store) ReplaceLoginEmail(ctx context.Context, actor string, target User, email, keep, configuredOwner string) error {
	normalized, ok := identity.LoginEmail(email)
	if !ok || normalized != email || email == target.Username {
		return ErrTeamValidation
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if actor != target.ID {
		// The code goes only to the new address, so without this check an
		// administrator could sign in as the user and open their devices.
		has, err := accountHasDevicesWithTx(ctx, tx, target.ID)
		if err != nil {
			return err
		}
		if has {
			return ErrAccessDenied
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE users SET username=?,updated_at=? WHERE id=? AND username=? AND disabled=0 AND security_reset_required=0 AND erased_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM users WHERE lower(username)=?)
 AND (id=? OR (role<>'owner' AND EXISTS (SELECT 1 FROM users a WHERE a.id=? AND a.disabled=0 AND a.security_reset_required=0 AND a.erased_at IS NULL
 AND (a.role='owner' OR (a.role='admin' AND users.role IN ('member','auditor'))))))`, email, s.now().Unix(), target.ID, target.Username, email, actor, actor)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrTeamConflict
	}
	if target.ID == ownerID {
		if _, err = tx.ExecContext(ctx, `DELETE FROM server_settings WHERE key='owner.verified_email_change'`); err != nil {
			return err
		}
		if configuredOwner != "" && configuredOwner != email {
			if _, err = tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES('owner.verified_email_change',?,?)`,
				ownerEmailPair(configuredOwner, email), s.now().Unix()); err != nil {
				return err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM auth_resume_tokens WHERE user_id=? AND id<>?`, target.ID, keep); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM email_login_codes WHERE email IN (?,?)`, target.Username, email); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) EraseVerifiedMember(ctx context.Context, id, email string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE users SET disabled=1 WHERE id=? AND username=? AND role='member' AND disabled=0 AND security_reset_required=0 AND erased_at IS NULL`, id, email)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrAccessDenied
	}
	receipt, err := randomID("self")
	if err != nil {
		return err
	}
	now := s.now().UTC()
	if err = s.insertAudit(ctx, tx, AuditEvent{ID: receipt, OccurredAt: now, ActorType: "user", ActorID: id, TargetType: "user", TargetID: id, Action: "account.self_erase", Outcome: "success"}); err != nil {
		return err
	}
	if _, err = eraseAccountInTx(ctx, tx, AccountErasureApproval{ID: receipt, UserID: id}, now); err != nil {
		return err
	}
	return tx.Commit()
}
