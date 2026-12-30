package main

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/deploymentsecret"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/mailer"
)

// reviewAccount lets an app store reviewer, who cannot read our mail, sign in.
// Its codes are always the same and are not mailed. Requesting a code first,
// the expiry, the attempt limits and the lockout stay as for everybody else.
type reviewAccount struct{ email, code string }

var reviewCodePattern = regexp.MustCompile(`^[0-9]{6}$`)

func reviewAccountFromEnvironment(ownerEmail string) (reviewAccount, error) {
	raw := strings.TrimSpace(os.Getenv("OPENFIELD_REVIEW_EMAIL"))
	if raw == "" {
		return reviewAccount{}, nil
	}
	email, ok := identity.LoginEmail(raw)
	if !ok {
		return reviewAccount{}, errors.New("OPENFIELD_REVIEW_EMAIL is not an email address")
	}
	// Without a configured owner the first account becomes the owner.
	if ownerEmail == "" || email == ownerEmail {
		return reviewAccount{}, errors.New("OPENFIELD_REVIEW_EMAIL needs a different OPENFIELD_OWNER_EMAIL")
	}
	code, err := deploymentsecret.Resolve("OPENFIELD_REVIEW_CODE", "", os.Getenv("OPENFIELD_REVIEW_CODE_FILE"), 64)
	if err != nil {
		return reviewAccount{}, err
	}
	if code = strings.TrimSpace(code); !reviewCodePattern.MatchString(code) {
		return reviewAccount{}, errors.New("OPENFIELD_REVIEW_CODE_FILE must hold six digits")
	}
	return reviewAccount{email: email, code: code}, nil
}

type discardMail struct{}

func (discardMail) SendCode(context.Context, mailer.Message) error { return nil }
