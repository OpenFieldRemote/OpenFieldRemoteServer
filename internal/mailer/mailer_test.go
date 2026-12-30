package mailer

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"mime/quotedprintable"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestComposeIsLocalized(t *testing.T) {
	subject, text, htmlBody := Compose(Message{To: "a@example.org", Code: "123456", Locale: "zh-CN", Instance: "家里", Minutes: 10})
	if !strings.Contains(subject, "开野远程") || !strings.Contains(subject, "123456") || !strings.Contains(text, "10 分钟内有效") ||
		!strings.Contains(text, "家里") || !strings.Contains(htmlBody, `lang="zh-CN"`) {
		t.Fatalf("unexpected zh mail: %q %q", subject, text)
	}
	subject, text, htmlBody = Compose(Message{To: "a@example.org", Code: "654321", Locale: "en-US"})
	if !strings.Contains(subject, "OpenFieldRemote") || !strings.Contains(text, "valid for 10 minutes") || !strings.Contains(htmlBody, "654321") {
		t.Fatalf("unexpected en mail: %q %q", subject, text)
	}
	if English("zh-TW") || !English("") || !English("fr-FR") {
		t.Fatal("locale fallback is wrong")
	}
	_, _, htmlBody = Compose(Message{Code: "1", Instance: "<script>"})
	if strings.Contains(htmlBody, "<script>") {
		t.Fatal("instance name must be escaped")
	}
}

func TestConfigNormalize(t *testing.T) {
	config, err := Config{Host: "smtp.example.org", Port: 465, From: "no-reply@example.org"}.Normalize()
	if err != nil || config.TLS != TLSImplicit {
		t.Fatalf("465 should default to implicit TLS: %+v %v", config, err)
	}
	config, err = Config{Host: "smtp.example.org", From: "OpenFieldRemote <no-reply@example.org>"}.Normalize()
	if err != nil || config.TLS != TLSStartTLS || config.Port != 587 {
		t.Fatalf("default should be STARTTLS on 587: %+v %v", config, err)
	}
	if _, err := (Config{}).Normalize(); err != ErrNotConfigured {
		t.Fatalf("empty config: %v", err)
	}
	for _, bad := range []Config{
		{Host: "smtp.example.org", From: "bad"},
		{Host: "smtp.example.org", From: "a@example.org", TLS: "ssl3"},
		{Host: "smtp.example.org", From: "a@example.org", Port: 70000},
		{Host: "smtp.example.org", From: "a@example.org", Username: "x\r\nRCPT"},
	} {
		if _, err := bad.Normalize(); err == nil {
			t.Fatalf("expected rejection for %+v", bad)
		}
	}
}

func TestMaskEmail(t *testing.T) {
	for input, want := range map[string]string{
		"alice@example.org": "a***e@example.org",
		"ab@example.org":    "a***@example.org",
		"nope":              "***",
	} {
		if got := MaskEmail(input); got != want {
			t.Fatalf("MaskEmail(%q)=%q want %q", input, got, want)
		}
	}
}

func TestLogSenderMasksAddress(t *testing.T) {
	var buffer bytes.Buffer
	sender := Log{Logger: slog.New(slog.NewTextHandler(&buffer, nil))}
	if err := sender.SendCode(context.Background(), Message{To: "alice@example.org", Code: "246810"}); err != nil {
		t.Fatal(err)
	}
	output := buffer.String()
	if !strings.Contains(output, "email code for a***e@example.org: 246810") || strings.Contains(output, "alice@") {
		t.Fatalf("unexpected log output: %s", output)
	}
}

// TestSMTPPlainDelivery drives the client against a minimal in-process SMTP
// server without TLS or authentication.
func TestSMTPPlainDelivery(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		write := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
		write("220 test ESMTP")
		var data strings.Builder
		inData := false
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					write("250 queued")
					continue
				}
				data.WriteString(line)
				continue
			}
			command := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(command, "EHLO"):
				write("250-test")
				write("250 8BITMIME")
			case strings.HasPrefix(command, "MAIL"), strings.HasPrefix(command, "RCPT"):
				write("250 ok")
			case command == "DATA":
				inData = true
				write("354 go")
			case command == "QUIT":
				write("221 bye")
				received <- data.String()
				return
			default:
				write("250 ok")
			}
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	portNumber, _ := strconv.Atoi(port)
	sender, err := NewSMTP(Config{Host: "127.0.0.1", Port: portNumber, From: "no-reply@example.org", TLS: TLSNone})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sender.SendCode(ctx, Message{To: "lin@example.org", Code: "135790", Locale: "zh-CN"}); err != nil {
		t.Fatal(err)
	}
	select {
	case raw := <-received:
		decoded, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(raw)))
		if !strings.Contains(raw, "To: lin@example.org") || !strings.Contains(string(decoded), "135790") ||
			!strings.Contains(raw, "multipart/alternative") {
			t.Fatalf("unexpected message: %s", raw)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("message not received")
	}
}

func TestSMTPAuthRefusedWithoutTLS(t *testing.T) {
	sender, err := NewSMTP(Config{Host: "127.0.0.1", Port: 1, From: "a@example.org", TLS: TLSNone, Username: "u", Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.SendCode(context.Background(), Message{To: "b@example.org", Code: "1"}); err == nil {
		t.Fatal("expected a connection failure")
	}
}

func TestAccountNotice(t *testing.T) {
	for _, locale := range []string{"zh-CN", "en-US"} {
		subject, text, htmlBody := Compose(Message{Locale: locale, Instance: "<bad>", InvitationURL: "https://localhost/invite/a?x=1&y=2"})
		if !strings.Contains(text, "https://localhost/invite/a?x=1&y=2") || !strings.Contains(htmlBody, `href="https://localhost/invite/a?x=1&amp;y=2"`) || strings.Contains(htmlBody, "<bad>") {
			t.Error("missing link or unescaped invitation")
		}
		changed, _, body := Compose(Message{Locale: locale, EmailChanged: true})
		if changed == subject || strings.Contains(body, "href=") || (!strings.Contains(body, "administrator") && !strings.Contains(body, "管理员")) {
			t.Error("unexpected address notice")
		}
		_, _, unsafe := Compose(Message{Locale: locale, InvitationURL: "javascript:void(0)"})
		if strings.Contains(unsafe, "href=") {
			t.Error("unexpected active link")
		}
	}
}

func TestCodeEmailsIdentifyTheRequestedOperation(t *testing.T) {
	for _, tc := range []struct{ action, locale, want string }{
		{"account.current_code", "zh-CN", "当前邮箱"},
		{"account.email_code", "en", "new sign-in email"},
		{"account.erase_code", "zh-CN", "注销账号"},
		{"account.erase_code", "en", "account deletion"},
		{"instance.setup_code", "en", "server owner"},
		{"auth.reauthenticate_email_code", "zh-CN", "身份确认"},
	} {
		subject, plain, htmlBody := Compose(Message{Purpose: tc.action, Locale: tc.locale})
		for _, part := range []string{subject, plain, htmlBody} {
			if !strings.Contains(part, tc.want) || strings.Contains(part, tc.action) {
				t.Errorf("incorrect wording for %s", tc.action)
			}
		}
	}
}
