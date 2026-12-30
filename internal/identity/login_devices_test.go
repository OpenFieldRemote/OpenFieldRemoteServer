package identity

import "testing"

func TestSignOutPreservesCurrentRemoteUntilDisabled(t *testing.T) {
	credential, err := DeriveOwnerCredential("unit test session account")
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDirectory([]Credential{credential})
	if err != nil {
		t.Fatal(err)
	}
	login := func() string {
		token, _, err := d.AuthenticateExternalForUser(credential.UserID, "127.0.0.1", "Browser", func() (bool, error) { return true, nil })
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	a, b := login(), login()
	manager, _ := d.accountByToken(b)
	if !d.AttachLoginDevice(b, "sample-device") {
		t.Fatal("missing device binding")
	}
	closed := false
	release, ok := d.BindSession(b, func() { closed = true })
	if !ok {
		t.Fatal("failed to bind active remote")
	}
	defer release()
	if d.SignOutLoginDevice(a, "sample-device", false) != 1 || d.Valid(b) || manager.Valid(b) || closed || len(d.Sessions(a)) != 1 {
		t.Fatal("signout must reject new requests and keep existing remote")
	}
	if _, ok := manager.BindSession(b, func() {}); ok {
		t.Fatal("new remote after signout")
	}
	d.DisableUser(credential.UserID)
	if !closed || d.Valid(a) {
		t.Fatal("account disable must still close existing remote")
	}
}
