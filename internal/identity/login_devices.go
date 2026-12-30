package identity

import "crypto/sha256"

// AttachLoginDevice links a short-lived session to the stable, non-secret row
// ID of a rotating resume token. Never cache the resume secret in memory here.
func (d *Directory) AttachLoginDevice(token, id string) bool {
	m, ok := d.accountByToken(token)
	if !ok || id == "" {
		return false
	}
	key := sha256.Sum256([]byte(token))
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.sessions[key]
	if !ok || entry.signedOut {
		return false
	}
	entry.loginDevice = id
	m.sessions[key] = entry
	return true
}

// SignOutLoginDevice prevents any new requests, including upgrades. A remote
// session already admitted by the host can run until it closes, times out or
// the account is disabled. Keep its bindings available for those hard stops.
func (d *Directory) SignOutLoginDevice(currentToken, id string, others bool) int {
	m, ok := d.accountByToken(currentToken)
	if !ok {
		return 0
	}
	current := sha256.Sum256([]byte(currentToken))
	m.mu.Lock()
	active, ok := m.sessions[current]
	if !ok || active.signedOut {
		m.mu.Unlock()
		return 0
	}
	count := 0
	var hooks []func()
	for key, entry := range m.sessions {
		if key == current || entry.signedOut || (entry.loginDevice != "" && active.loginDevice == entry.loginDevice) {
			continue
		}
		device := entry.loginDevice
		if device == "" {
			device = entry.id
		}
		if !others && id != device {
			continue
		}
		count++
		if len(entry.bindings) == 0 {
			hooks = append(hooks, m.deleteSessionLocked(key)...)
		} else {
			entry.signedOut = true
			m.sessions[key] = entry
			k := key
			hooks = append(hooks, func() { d.forgetSession(k) })
		}
	}
	m.mu.Unlock()
	runSessionCallbacks(hooks)
	return count
}

// VerifyCurrentEmail records step one of a two-inbox change for this session.
// Login and resume by themselves cannot substitute for this confirmation.
func (d *Directory) VerifyCurrentEmail(token, email string, mark bool) bool {
	m, ok := d.accountByToken(token)
	if !ok {
		return false
	}
	key := sha256.Sum256([]byte(token))
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.sessions[key]
	now := m.now()
	if !ok || entry.signedOut || !entry.expiresAt.After(now) || m.username != email {
		return false
	}
	if mark {
		entry.verifiedMailbox = email
		entry.mailboxUntil = now.Add(RecentAuthenticationLifetime)
		m.sessions[key] = entry
	}
	return entry.verifiedMailbox == email && entry.mailboxUntil.After(now)
}

// RevokeHostLogin closes every live session attached to the enrolling login,
// including old cookies retained during a resume-token rotation.
func (d *Directory) RevokeHostLogin(userID, login string) {
	m, ok := d.accountByID(userID)
	if !ok || login == "" {
		return
	}
	m.mu.Lock()
	var hooks []func()
	for key, entry := range m.sessions {
		if entry.loginDevice == login || (entry.loginDevice == "" && entry.id == login) {
			hooks = append(hooks, m.deleteSessionLocked(key)...)
		}
	}
	m.mu.Unlock()
	runSessionCallbacks(hooks)
}
