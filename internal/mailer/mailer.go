// Package mailer sends the login verification code mail. It deliberately
// supports only the minimum a self-hosted server needs: one SMTP relay with
// STARTTLS, implicit TLS (port 465) or plain SMTP for a trusted local relay,
// plus a log-only sender for test deployments without SMTP.
package mailer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TLS modes.
const (
	TLSStartTLS = "starttls"
	TLSImplicit = "tls"
	TLSNone     = "none"
)

// ProductNameZH and ProductNameEN are the product names used in mail copy.
const (
	ProductNameZH = "开野远程"
	ProductNameEN = "OpenFieldRemote"
)

var ErrNotConfigured = errors.New("mail delivery is not configured")

// Config describes one SMTP relay.
type Config struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	TLS      string
}

// Normalize fills defaults and validates the configuration.
func (c Config) Normalize() (Config, error) {
	c.Host = strings.TrimSpace(c.Host)
	c.Username = strings.TrimSpace(c.Username)
	c.From = strings.TrimSpace(c.From)
	c.TLS = strings.ToLower(strings.TrimSpace(c.TLS))
	if c.Host == "" {
		return Config{}, ErrNotConfigured
	}
	if strings.ContainsAny(c.Host, " /\r\n") {
		return Config{}, errors.New("invalid SMTP host")
	}
	if c.TLS == "" {
		if c.Port == 465 {
			c.TLS = TLSImplicit
		} else {
			c.TLS = TLSStartTLS
		}
	}
	switch c.TLS {
	case TLSStartTLS, TLSImplicit, TLSNone:
	default:
		return Config{}, errors.New("SMTP TLS mode must be starttls, tls or none")
	}
	if c.Port == 0 {
		switch c.TLS {
		case TLSImplicit:
			c.Port = 465
		default:
			c.Port = 587
		}
	}
	if c.Port < 1 || c.Port > 65535 {
		return Config{}, errors.New("invalid SMTP port")
	}
	if c.From == "" {
		return Config{}, errors.New("SMTP sender address is required")
	}
	if _, err := mail.ParseAddress(c.From); err != nil || strings.ContainsAny(c.From, "\r\n") {
		return Config{}, errors.New("invalid SMTP sender address")
	}
	if strings.ContainsAny(c.Username+c.Password, "\r\n") {
		return Config{}, errors.New("invalid SMTP credentials")
	}
	return c, nil
}

// Message is a localized verification, invitation or account notice.
type Message struct {
	To            string
	Code          string
	Purpose       string // server action identifier, never rendered directly
	Locale        string // "zh-CN" or "en-US"; anything else falls back by prefix
	Instance      string // server instance name shown in the mail
	Minutes       int    // validity in minutes
	InvitationURL string
	EmailChanged  bool
}

// Sender delivers a localized message.
type Sender interface {
	SendCode(ctx context.Context, message Message) error
}

// English reports whether a locale should receive English copy. Only
// Chinese locales get Chinese mail.
func English(locale string) bool {
	return !strings.HasPrefix(strings.ToLower(strings.TrimSpace(locale)), "zh")
}

// Tell the recipient exactly which operation a verification code approves.
// Keep account changes and deletion distinct from a normal sign-in.
func codePurpose(action string) (en, zh string) {
	switch action {
	case "account.current_code":
		return "current email verification code", "当前邮箱验证码"
	case "account.email_code":
		return "new sign-in email confirmation code", "更换登录邮箱验证码"
	case "account.erase_code":
		return "account deletion confirmation code", "注销账号验证码"
	case "instance.setup_code":
		return "server owner setup code", "创建服务器所有者验证码"
	case "auth.reauthenticate_email_code":
		return "identity verification code", "身份确认验证码"
	default:
		return "sign-in code", "登录验证码"
	}
}

// Compose returns the subject, plain-text and HTML bodies.
func Compose(message Message) (subject, text, htmlBody string) {
	if message.EmailChanged || message.InvitationURL != "" {
		return notice(message)
	}
	minutes := message.Minutes
	if minutes <= 0 {
		minutes = 10
	}
	instance := strings.TrimSpace(message.Instance)
	en, zh := codePurpose(message.Purpose)
	if English(message.Locale) {
		subject = fmt.Sprintf("%s %s · %s", ProductNameEN, en, message.Code)
		lines := []string{
			fmt.Sprintf("Your %s %s", ProductNameEN, en),
			"",
			"    " + message.Code,
			"",
			fmt.Sprintf("It is valid for %d minutes and can be used once.", minutes),
		}
		if instance != "" {
			lines = append(lines, "Server: "+instance)
		}
		lines = append(lines, "", "If you did not request this, you can ignore this mail. Never share this code with anyone.")
		text = strings.Join(lines, "\r\n")
		htmlBody = codeHTML("en", fmt.Sprintf("Your %s %s", ProductNameEN, en), message.Code,
			fmt.Sprintf("Valid for %d minutes and can be used once.", minutes), instance, "Server",
			"If you did not request this, you can ignore this mail. Never share this code with anyone.")
		return subject, text, htmlBody
	}
	subject = fmt.Sprintf("%s %s · %s", ProductNameZH, zh, message.Code)
	lines := []string{
		fmt.Sprintf("你的%s%s", ProductNameZH, zh),
		"",
		"    " + message.Code,
		"",
		fmt.Sprintf("%d 分钟内有效，只能使用一次。", minutes),
	}
	if instance != "" {
		lines = append(lines, "服务器："+instance)
	}
	lines = append(lines, "", "如果不是你本人操作，请忽略这封邮件。不要把验证码告诉任何人。")
	text = strings.Join(lines, "\r\n")
	htmlBody = codeHTML("zh-CN", fmt.Sprintf("你的%s%s", ProductNameZH, zh), message.Code,
		fmt.Sprintf("%d 分钟内有效，只能使用一次。", minutes), instance, "服务器",
		"如果不是你本人操作，请忽略这封邮件。不要把验证码告诉任何人。")
	return subject, text, htmlBody
}

func notice(message Message) (subject, text, htmlBody string) {
	subject = ProductNameEN + " email changed"
	text = "The email address on your account has changed. If you did not request this, contact your server administrator immediately."
	zh := !English(message.Locale)
	if zh {
		subject = ProductNameZH + "邮箱已变更"
		text = "你的账号已更换邮箱。如非本人操作，请立即联系服务器管理员。"
	}
	if message.InvitationURL != "" {
		subject = ProductNameEN + " invitation"
		text = "Sign in with this email address to join. The invitation is valid for seven days and can be used once."
		if zh {
			subject = ProductNameZH + "成员邀请"
			text = "用此邮箱收取验证码登录即可加入。邀请 7 天内有效，只能使用一次。"
		}
	}
	if instance := strings.TrimSpace(message.Instance); instance != "" {
		text += "\r\n" + instance
	}
	htmlBody = "<p>" + html.EscapeString(subject) + "</p><p>" + strings.ReplaceAll(html.EscapeString(text), "\r\n", "<br>") + "</p>"
	if link, err := url.Parse(message.InvitationURL); err == nil && (link.Scheme == "https" || link.Scheme == "http") && link.Host != "" {
		text += "\r\n" + link.String()
		escaped := html.EscapeString(link.String())
		htmlBody += `<p><a href="` + escaped + `">` + escaped + `</a></p>`
	}
	return subject, text, htmlBody
}

func codeHTML(lang, title, code, validity, instance, instanceLabel, footer string) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="` + lang + `"><head><meta charset="utf-8"><title>` + html.EscapeString(title) + `</title></head>`)
	b.WriteString(`<body style="margin:0;padding:24px;background:#f3f6fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#162747">`)
	b.WriteString(`<div style="max-width:440px;margin:0 auto;background:#ffffff;border-radius:14px;padding:28px">`)
	b.WriteString(`<p style="margin:0 0 16px;font-size:15px">` + html.EscapeString(title) + `</p>`)
	b.WriteString(`<p style="margin:0 0 16px;font-size:32px;letter-spacing:8px;font-weight:700;font-family:ui-monospace,Menlo,monospace">` + html.EscapeString(code) + `</p>`)
	b.WriteString(`<p style="margin:0 0 8px;font-size:14px;color:#50617d">` + html.EscapeString(validity) + `</p>`)
	if instance != "" {
		b.WriteString(`<p style="margin:0 0 8px;font-size:14px;color:#50617d">` + html.EscapeString(instanceLabel) + `: ` + html.EscapeString(instance) + `</p>`)
	}
	b.WriteString(`<p style="margin:16px 0 0;font-size:12px;color:#7a879c">` + html.EscapeString(footer) + `</p>`)
	b.WriteString(`</div></body></html>`)
	return b.String()
}

// BuildMIME renders a multipart/alternative message.
func BuildMIME(from, to, subject, text, htmlBody string, now time.Time) ([]byte, error) {
	if strings.ContainsAny(from+to, "\r\n") {
		return nil, errors.New("invalid mail header")
	}
	boundaryBytes := make([]byte, 12)
	if _, err := rand.Read(boundaryBytes); err != nil {
		return nil, err
	}
	boundary := "ofr-" + hex.EncodeToString(boundaryBytes)
	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, err
	}
	domain := "localhost"
	if parsed, err := mail.ParseAddress(from); err == nil {
		if _, host, ok := strings.Cut(parsed.Address, "@"); ok && host != "" {
			domain = host
		}
	}
	var buffer bytes.Buffer
	header := func(name, value string) { buffer.WriteString(name + ": " + value + "\r\n") }
	header("From", from)
	header("To", to)
	header("Subject", mime.BEncoding.Encode("utf-8", subject))
	header("Date", now.UTC().Format(time.RFC1123Z))
	header("Message-ID", "<"+hex.EncodeToString(idBytes)+"@"+domain+">")
	header("MIME-Version", "1.0")
	header("Auto-Submitted", "auto-generated")
	header("Content-Type", `multipart/alternative; boundary="`+boundary+`"`)
	buffer.WriteString("\r\n")
	for _, part := range []struct{ kind, body string }{{"text/plain", text}, {"text/html", htmlBody}} {
		buffer.WriteString("--" + boundary + "\r\n")
		buffer.WriteString("Content-Type: " + part.kind + "; charset=utf-8\r\n")
		buffer.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
		writer := quotedprintable.NewWriter(&buffer)
		if _, err := writer.Write([]byte(part.body)); err != nil {
			return nil, err
		}
		if err := writer.Close(); err != nil {
			return nil, err
		}
		buffer.WriteString("\r\n")
	}
	buffer.WriteString("--" + boundary + "--\r\n")
	return buffer.Bytes(), nil
}

// SMTP sends mail through one relay.
type SMTP struct {
	Config Config
	// TLSConfig overrides the client TLS configuration (tests only).
	TLSConfig *tls.Config
	Timeout   time.Duration
}

// NewSMTP validates config and returns a sender.
func NewSMTP(config Config) (*SMTP, error) {
	normalized, err := config.Normalize()
	if err != nil {
		return nil, err
	}
	return &SMTP{Config: normalized, Timeout: 20 * time.Second}, nil
}

func (s *SMTP) SendCode(ctx context.Context, message Message) error {
	subject, text, htmlBody := Compose(message)
	return s.Send(ctx, message.To, subject, text, htmlBody)
}

// Send delivers one message.
func (s *SMTP) Send(ctx context.Context, to, subject, text, htmlBody string) error {
	if s == nil {
		return ErrNotConfigured
	}
	config := s.Config
	sender, err := mail.ParseAddress(config.From)
	if err != nil {
		return errors.New("invalid SMTP sender address")
	}
	recipient, err := mail.ParseAddress(to)
	if err != nil {
		return errors.New("invalid recipient address")
	}
	payload, err := BuildMIME(config.From, recipient.Address, subject, text, htmlBody, time.Now())
	if err != nil {
		return err
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	address := net.JoinHostPort(config.Host, strconv.Itoa(config.Port))
	tlsConfig := s.TLSConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{ServerName: config.Host, MinVersion: tls.VersionTLS12}
	}
	dialer := &net.Dialer{Deadline: deadline}
	var conn net.Conn
	if config.TLS == TLSImplicit {
		conn, err = tls.DialWithDialer(dialer, "tcp", address, tlsConfig)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return fmt.Errorf("connect SMTP server: %w", err)
	}
	_ = conn.SetDeadline(deadline)
	client, err := smtp.NewClient(conn, config.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("start SMTP session: %w", err)
	}
	defer client.Close()
	if config.TLS == TLSStartTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not offer STARTTLS")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("SMTP STARTTLS: %w", err)
		}
	}
	if config.Username != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return errors.New("SMTP server does not offer authentication")
		}
		// net/smtp PlainAuth refuses to send credentials over an unencrypted
		// connection to a non-local host, which is the behavior we want.
		if err := client.Auth(smtp.PlainAuth("", config.Username, config.Password, config.Host)); err != nil {
			return fmt.Errorf("SMTP authentication: %w", err)
		}
	}
	if err := client.Mail(sender.Address); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	if err := client.Rcpt(recipient.Address); err != nil {
		return fmt.Errorf("SMTP RCPT TO: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	if _, err := writer.Write(payload); err != nil {
		_ = writer.Close()
		return fmt.Errorf("SMTP write: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("SMTP finish: %w", err)
	}
	// Closing DATA already confirmed acceptance. A disconnect during
	// QUIT must not trigger another delivery of the same message.
	_ = client.Quit()
	return nil
}

// Log writes the code to the server log instead of sending mail. It exists
// only for test deployments and must be explicitly enabled.
type Log struct {
	Logger *slog.Logger
}

func (l Log) SendCode(_ context.Context, message Message) error {
	if l.Logger == nil {
		return ErrNotConfigured
	}
	if message.InvitationURL != "" || message.EmailChanged {
		l.Logger.Info("test account mail", "recipient", MaskEmail(message.To))
		return nil
	}
	l.Logger.Warn(fmt.Sprintf("email code for %s: %s", MaskEmail(message.To), message.Code))
	return nil
}

// MaskEmail hides most of the local part: "alice@example.org" -> "a***e@example.org".
func MaskEmail(address string) string {
	local, domain, ok := strings.Cut(address, "@")
	if !ok {
		return "***"
	}
	switch len(local) {
	case 0:
		return "***@" + domain
	case 1, 2:
		return local[:1] + "***@" + domain
	default:
		return local[:1] + "***" + local[len(local)-1:] + "@" + domain
	}
}
