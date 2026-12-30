package identity

// SessionCount reports active logins, without exposing session IDs, addresses
// or names to the administrator.
func (d *Directory) SessionCount(userID string, remembered map[string]bool) int {
	account, ok := d.accountByID(userID)
	if !ok {
		return len(remembered)
	}
	account.mu.Lock()
	defer account.mu.Unlock()
	now := account.now()
	count := len(remembered)
	for _, session := range account.sessions {
		if !session.signedOut && session.expiresAt.After(now) && !remembered[session.loginDevice] {
			count++
		}
	}
	return count
}
