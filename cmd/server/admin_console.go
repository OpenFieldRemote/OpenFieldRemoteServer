package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/mailer"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serveridentity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type timeCeilings struct {
	Assist  int `json:"assistMinutes"`
	Session int `json:"sessionHours"`
}

func (v timeCeilings) valid() bool {
	return v.Assist >= 1 && v.Assist <= 30 && v.Session >= 1 && v.Session <= 168
}

type adminConsole struct {
	auth                                      *emailAuthService
	hub                                       *relay.Hub
	databasePath, stun, setupCode, setupEmail string
	setupLimiter                              *resumeRateLimiter
	tls                                       *tls.Config
	started                                   time.Time
	setupLock, backupLock, policyLock         sync.Mutex
	ceilings                                  timeCeilings
}

func adminError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func (c *adminConsole) register(mux *http.ServeMux) error {
	c.started = time.Now()
	c.setupLimiter = newResumeRateLimiter(20, 10*time.Minute)
	ctx := context.Background()
	status, err := c.auth.database.EmailAccountStatus(ctx, "")
	if err != nil {
		return err
	}
	if status.UserCount == 0 && !c.auth.mailLog && os.Getenv("OPENFIELD_OFFICIAL_SERVICE") != "1" {
		if _, found, err := c.auth.database.Setting(ctx, settingRegistrationPolicy); err != nil {
			return err
		} else if !found {
			if err := c.auth.database.SetSettings(ctx, map[string]string{settingRegistrationPolicy: registrationInvite}); err != nil {
				return err
			}
		}
	}
	if status.UserCount == 0 && c.auth.ownerEmail == "" && (!c.auth.mailLog || c.setupCode != "") {
		// The explicit log-only development mode keeps the existing local demo
		// bootstrap. On a real unprovisioned server even a valid email cannot claim
		// the owner account without the single-start secret.
		c.auth.setupPending.Store(true)
		if c.setupCode == "" {
			var raw [10]byte
			if _, err := rand.Read(raw[:]); err != nil {
				return err
			}
			c.setupCode = base32.StdEncoding.EncodeToString(raw[:])
			c.auth.logger.Info("open /admin/setup with this single-start initialization code", "setupCode", c.setupCode)
		} else if len(c.setupCode) < 8 {
			return errors.New("OPENFIELD_SETUP_CODE requires at least 8 characters")
		}
	}
	c.ceilings = timeCeilings{30, 8}
	if raw, found, err := c.auth.database.Setting(ctx, "admin.time_limits"); err != nil {
		return err
	} else if found {
		if json.Unmarshal([]byte(raw), &c.ceilings) != nil || !c.ceilings.valid() {
			return errors.New("invalid stored admin limits")
		}
	}
	c.applyLimits()
	mux.HandleFunc("/api/v1/admin/setup", c.setup)
	mux.HandleFunc("/invite/", getOnly(c.acceptInvite))
	for _, path := range []string{"system", "directory", "sessions", "logs", "time-limits", "disconnect", "invite", "sign-out", "backup", "backup/verify"} {
		mux.HandleFunc("/api/v1/admin/"+path, c.serve)
	}
	return nil
}

func (c *adminConsole) applyLimits() {
	c.hub.SetTimeCeilings(time.Duration(c.ceilings.Assist)*time.Minute, time.Duration(c.ceilings.Session)*time.Hour)
}
func (c *adminConsole) setup(w http.ResponseWriter, r *http.Request) {
	a := c.auth
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"required": a.setupPending.Load()})
		return
	}
	if r.Method != http.MethodPost {
		adminError(w, 405, "method")
		return
	}
	if !emailAuthPreflight(w, r) {
		return
	}
	if ok, _ := c.setupLimiter.allow(requestRemoteIP(r)); !ok {
		adminError(w, 429, "rate_limited")
		return
	}
	c.setupLock.Lock()
	defer c.setupLock.Unlock()
	if !a.setupPending.Load() {
		adminError(w, 410, "setup_closed")
		return
	}
	var in struct {
		SetupCode, Name, Origin, Email, Code, Locale string
		SMTP                                         mailer.Config
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	if decodeJSONBody(r, &in) != nil || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(in.SetupCode)), []byte(c.setupCode)) != 1 {
		adminError(w, 403, "invalid_setup")
		return
	}
	email, ok := identity.LoginEmail(in.Email)
	if !ok {
		adminError(w, 400, "invalid_email")
		return
	}
	ctx := r.Context()
	if in.Code == "" {
		origin, err := serveridentity.ValidateOrigin(strings.TrimSuffix(in.Origin, "/"))
		if err != nil || strings.HasPrefix(origin, "http:") && !localRequest(r) || !store.ValidInstanceName(strings.TrimSpace(in.Name)) {
			adminError(w, 400, "invalid_instance")
			return
		}
		settings := map[string]string{"server.origin": origin}
		if os.Getenv("OPENFIELD_OFFICIAL_SERVICE") != "1" {
			settings[settingRegistrationPolicy] = registrationInvite
		}
		if in.SMTP.Host != "" {
			cfg, err := in.SMTP.Normalize()
			if err != nil {
				adminError(w, 400, "invalid_smtp")
				return
			}
			settings[settingSMTPHost], settings[settingSMTPPort], settings[settingSMTPTLS] = cfg.Host, strconv.Itoa(cfg.Port), cfg.TLS
			settings[settingSMTPFrom], settings[settingSMTPUsername], settings[settingSMTPPassword] = cfg.From, cfg.Username, cfg.Password
		} else if !a.mailAvailable(ctx) {
			adminError(w, 400, "invalid_smtp")
			return
		}
		if _, err := a.database.UpdateInstanceName(ctx, in.Name); err != nil || a.database.SetSettings(ctx, settings) != nil {
			adminError(w, 500, "internal_error")
			return
		}
		if a.sendScopedCode(w, r, email, normalizeEmailLocale(in.Locale), "instance.setup_code", "unknown", "setup:") {
			c.setupEmail = email
		}
		return
	}
	if c.setupEmail != email {
		adminError(w, 400, "invalid_setup")
		return
	}
	if err := a.database.VerifyEmailCode(ctx, email, a.codeHash("setup:"+email, strings.TrimSpace(in.Code)), emailCodeLimits); err != nil {
		writeEmailCodeFailure(w, err)
		return
	}
	credential, created, err := a.ensureAccount(ctx, email, store.EmailAccountStatus{})
	if err != nil || !created || credential.Role != "owner" {
		adminError(w, 500, "internal_error")
		return
	}
	c.setupCode, c.setupEmail = "", ""
	a.setupPending.Store(false)
	ip := requestRemoteIP(r)
	client := "OpenFieldRemote Admin"
	token, expires, err := a.directory.AuthenticateExternalForUser(credential.UserID, ip, client, func() (bool, error) { return true, nil })
	if err != nil {
		adminError(w, 500, "internal_error")
		return
	}
	_, _ = a.directory.MarkRecentAuthentication(token, ip, identity.AuthenticationMethodEmail)
	a.recordAudit(r, "auth.login", credential.UserID, "success", map[string]any{"setup": true})
	a.finishLogin(w, r, token, expires, credential.UserID, a.issueResumeToken(r, credential.UserID, client), true, map[string]any{"authenticated": true})
}

func (c *adminConsole) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	a := c.auth
	if !a.directory.Enabled() {
		adminError(w, 403, "forbidden")
		return
	}
	p, ok := requireConsoleRole(a.directory, w, r, "owner", "admin")
	if !ok {
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/")
	ctx := r.Context()
	if r.Method == http.MethodGet {
		switch path {
		case "system":
			c.system(w, r)
		case "sessions":
			writeJSON(w, 200, map[string]any{"sessions": c.hub.ActiveSessions()})
		case "directory":
			d, err := a.database.ConsoleDirectory(ctx)
			if err != nil {
				adminError(w, 500, "internal_error")
				return
			}
			n := 0
			if id := r.URL.Query().Get("member"); id != "" {
				devices, err := a.database.LoginDevices(ctx, id)
				if err != nil {
					adminError(w, 500, "internal_error")
					return
				}
				ids := map[string]bool{}
				for _, dev := range devices {
					ids[dev.ID] = true
				}
				n = a.directory.SessionCount(id, ids)
			}
			// Agents report a build string, not a negotiated protocol revision.
			// Flag only releases explicitly declared incompatible by the operator.
			incompatible := []string{}
			for _, v := range strings.Split(os.Getenv("OPENFIELD_INCOMPATIBLE_AGENT_VERSIONS"), ",") {
				if v = strings.TrimSpace(v); v != "" && len(v) <= 32 {
					incompatible = append(incompatible, v)
				}
			}
			writeJSON(w, 200, map[string]any{"directory": d, "sessionCount": n, "version": version, "incompatibleVersions": incompatible})
		case "logs":
			days, _ := strconv.Atoi(r.URL.Query().Get("days"))
			if days == 0 {
				days = 7
			}
			cursor := int64(math.MaxInt64)
			var err error
			if raw := r.URL.Query().Get("before"); raw != "" {
				cursor, err = strconv.ParseInt(raw, 10, 64)
			}
			if err != nil || days < 1 || days > 365 || cursor < 1 {
				adminError(w, 400, "invalid_request")
				return
			}
			events, next, err := a.database.ConsoleEvents(ctx, time.Now().AddDate(0, 0, -days), cursor)
			if err != nil {
				adminError(w, 500, "internal_error")
				return
			}
			writeJSON(w, 200, map[string]any{"events": events, "next": next})
		default:
			adminError(w, 405, "method")
		}
		return
	}
	if r.Method != http.MethodPost || path == "system" || path == "sessions" || path == "logs" || path == "directory" {
		adminError(w, 405, "method")
		return
	}
	if !emailAuthPreflight(w, r) {
		return
	}
	if path != "disconnect" && !requireRecentAuthentication(a.directory, w, r) {
		return
	}
	if path == "backup" || path == "backup/verify" {
		c.backup(w, r, p)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	event := store.AuditEvent{ActorType: "user", ActorID: p.UserID, Outcome: "success"}
	switch path {
	case "time-limits":
		var in timeCeilings
		if decodeJSONBody(r, &in) != nil || !in.valid() {
			adminError(w, 400, "invalid_request")
			return
		}
		c.policyLock.Lock()
		defer c.policyLock.Unlock()
		raw, _ := json.Marshal(in)
		if err := a.database.SetSettings(ctx, map[string]string{"admin.time_limits": string(raw)}); err != nil {
			adminError(w, 500, "internal_error")
			return
		}
		c.ceilings = in
		c.applyLimits()
		event.Action, event.TargetType, event.TargetID = "instance.time_limits", "instance", "default"
	case "disconnect":
		var in struct{ DeviceID, SessionID string }
		if decodeJSONBody(r, &in) != nil || in.SessionID == "" || in.DeviceID == "" {
			adminError(w, 400, "invalid_request")
			return
		}
		if !c.hub.DisconnectSession(in.DeviceID, in.SessionID) {
			adminError(w, 404, "session_gone")
			return
		}
		event.Action, event.TargetType, event.TargetID = "admin.disconnect", "device", in.DeviceID
		event.Metadata = map[string]any{"sessionId": in.SessionID}
	case "sign-out":
		var in struct{ UserID string }
		if decodeJSONBody(r, &in) != nil {
			adminError(w, 400, "invalid_request")
			return
		}
		target, err := a.database.User(ctx, in.UserID)
		if err != nil || target.Role == "owner" || target.ID == p.UserID || target.Role == "admin" && p.Role != "owner" {
			adminError(w, 403, "forbidden")
			return
		}
		a.accountMu.Lock()
		if _, err := a.database.DeleteResumeTokensForUser(ctx, target.ID); err != nil {
			a.accountMu.Unlock()
			adminError(w, 500, "internal_error")
			return
		}
		a.directory.RevokeUserSessions(target.ID)
		a.accountMu.Unlock()
		event.Action, event.TargetType, event.TargetID = "team.user.logout", "user", target.ID
	case "invite":
		c.invite(w, r, p)
		return
	default:
		adminError(w, 405, "method")
		return
	}
	recordAudit(a.logger, a.database, r, event)
	w.WriteHeader(http.StatusNoContent)
}

func (c *adminConsole) invite(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	var in struct{ Email, Role, Locale string }
	if decodeJSONBody(r, &in) != nil || (in.Role != "member" && in.Role != "admin") {
		adminError(w, 400, "invalid_request")
		return
	}
	email, ok := identity.LoginEmail(in.Email)
	if !ok {
		adminError(w, 400, "invalid_email")
		return
	}
	ctx := r.Context()
	a := c.auth
	name, _, _ := strings.Cut(email, "@")
	origin, _, err := a.database.Setting(ctx, "server.origin")
	if err != nil {
		adminError(w, 500, "internal_error")
		return
	}
	if origin == "" {
		origin = "https://" + r.Host
		if !secureRequest(r) {
			origin = "http://" + r.Host
		}
	}
	secret, item, err := a.database.CreateTeamInvitation(ctx, p.UserID, email, name, in.Role, 7*24*time.Hour)
	if err != nil {
		adminError(w, 409, "invite_conflict")
		return
	}
	link := origin + "/invite/" + url.PathEscape(secret)
	if err := a.enqueueMail(ctx, mailer.Message{To: email, Locale: normalizeEmailLocale(in.Locale), Instance: a.instanceName(), InvitationURL: link}); err != nil {
		_, _ = a.database.RevokeTeamInvitation(context.Background(), item.ID)
		adminError(w, 503, "mail_unavailable")
		return
	}
	recordAudit(a.logger, a.database, r, store.AuditEvent{ActorType: "user", ActorID: p.UserID, Action: "team.invitation.create", TargetType: "team_invitation", TargetID: item.ID, Outcome: "success", Metadata: map[string]any{"role": item.Role}})
	writeJSON(w, 201, map[string]any{"url": link, "invitation": item})
}
func (c *adminConsole) acceptInvite(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	item, err := c.auth.database.TeamInvitationBySecret(r.Context(), strings.TrimPrefix(r.URL.Path, "/invite/"))
	if err != nil {
		http.Redirect(w, r, "/login?invite=expired", http.StatusSeeOther)
		return
	}
	// Opening a link does not consume it. Email login consumes the matching
	// invitation atomically with creating the account.
	http.Redirect(w, r, "/login?email="+url.QueryEscape(item.Username), http.StatusSeeOther)
}

func (c *adminConsole) system(w http.ResponseWriter, r *http.Request) {
	c.policyLock.Lock()
	limits := c.ceilings
	c.policyLock.Unlock()
	summary, err := c.auth.database.ConsoleSummary(r.Context())
	if err != nil {
		adminError(w, 500, "internal_error")
		return
	}
	var size int64
	for _, suffix := range []string{"", "-wal"} {
		if info, e := os.Stat(c.databasePath + suffix); e == nil {
			size += info.Size()
		}
	}
	last, _, _ := c.auth.database.Setting(r.Context(), "backup.last")
	_, source, _ := c.auth.effectiveSMTP(r.Context())
	body := map[string]any{
		"version": version, "started": c.started.UTC(), "time": time.Now().UnixMilli(),
		"platform": runtime.GOOS + "/" + runtime.GOARCH, "go": runtime.Version(),
		"dataDir": filepath.Dir(c.databasePath), "databaseSize": size, "lastBackup": last,
		"stun": c.stun, "https": secureRequest(r), "mail": c.auth.mailAvailable(r.Context()),
		"logOnly": c.auth.mailLog && source == "", "summary": summary, "ceilings": limits,
		"bandwidth": c.hub.Bandwidth(), "availableVersion": os.Getenv("OPENFIELD_AVAILABLE_VERSION"),
		"releaseNotes": os.Getenv("OPENFIELD_RELEASE_NOTES"), "autoBackup": os.Getenv("OPENFIELD_BACKUP_PASSWORD_FILE") != "",
	}
	if r.URL.Query().Get("modules") == "1" {
		modules := []string{}
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, d := range info.Deps {
				modules = append(modules, d.Path+" "+d.Version)
			}
		}
		body["modules"] = modules
	}
	if c.tls != nil && len(c.tls.Certificates) > 0 && len(c.tls.Certificates[0].Certificate) > 0 {
		if cert, err := x509.ParseCertificate(c.tls.Certificates[0].Certificate[0]); err == nil {
			body["expires"] = cert.NotAfter
			body["selfSigned"] = cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
		}
	}
	writeJSON(w, 200, body)
}
