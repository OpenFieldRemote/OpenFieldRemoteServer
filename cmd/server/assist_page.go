package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
)

// The public /a/<ID> page (wireframe W05 with the W01/W12 look). It is
// server-rendered; /assist.css and /assist.js come from the embedded web
// assets because the CSP allows only same-origin styles and scripts. The
// page works without JavaScript: the six digit boxes post as repeated "d"
// fields and the language switch is a plain link.

type assistLang struct {
	Tag, Other, OtherLabel, OtherName                         string
	Title, Lead, DeviceLabel, OpenApp, NoResponse, InviteID   string
	ExpiresIn, BrowserTitle, BrowserLead, CodeLegend, Digit   string
	AssistBrowser, Working, InstallTitle, InstallLead         string
	MacTitle, MacBody, AndroidTitle, AndroidBody, InstallNote string
	Footer, Brand, PageTitle, Retry, NewInvite, Chip          string
	StateExpired, StateExpiredBody, StateLocked               string
	StateLockedBody, StateLimited, StateLimitedBody           string
	StateOffline, StateOfflineBody, WrongCode, BadCode        string
}

var assistLangs = map[string]assistLang{
	"zh-CN": {
		Tag: "zh-CN", Other: "en", OtherLabel: "English", OtherName: "Switch to English",
		Brand: "开野远程", PageTitle: "远程协助 · 开野远程", Chip: "远程协助",
		Title: "有人邀请你远程协助", Lead: "用开野远程 App 打开这个邀请，对方同意后即可看到并操作对方的电脑。",
		DeviceLabel: "对方设备", OpenApp: "在开野远程 App 中打开",
		NoResponse: "没有反应？可能还没有安装开野远程，请看下方的安装说明，或直接在浏览器中协助。",
		InviteID:   "邀请编号", ExpiresIn: "约 %d 分钟后失效",
		BrowserTitle: "在浏览器中协助", BrowserLead: "输入对方告诉你的 6 位验证码。对方确认后开始。",
		CodeLegend: "6 位验证码", Digit: "第 %d 位", AssistBrowser: "在浏览器中协助", Working: "正在验证…",
		InstallTitle: "还没有安装？", InstallLead: "安装开野远程 App 后，回到这个页面点“在开野远程 App 中打开”。",
		MacTitle: "macOS", MacBody: "macOS 14 及以上，Apple 芯片。既能协助别人，也能被协助。",
		AndroidTitle: "安卓", AndroidBody: "Android 8 及以上。用手机协助别人。",
		InstallNote: "第一期暂不提供应用商店下载，安装包请向邀请你的人或这台服务器的管理员索取。",
		Footer:      "画面和操作端到端加密，服务器无法查看。", Retry: "重新检查", NewInvite: "请让对方在开野远程里点“刷新”，再把新的链接和验证码发给你。",
		StateExpired: "这个邀请已失效", StateExpiredBody: "邀请可能已过期、已被使用，或对方刷新了验证码。",
		StateLocked: "验证码错误次数过多", StateLockedBody: "为了安全，这个邀请已作废。",
		StateLimited: "尝试太频繁", StateLimitedBody: "请过几分钟再试。",
		StateOffline: "对方设备当前不在线", StateOfflineBody: "请确认对方的电脑已开机并打开了开野远程，然后重新检查。",
		WrongCode: "验证码不正确，还可以再试 %d 次。", BadCode: "请输入完整的 6 位数字验证码。",
	},
	"en": {
		Tag: "en", Other: "zh-CN", OtherLabel: "中文", OtherName: "切换到中文",
		Brand: "OpenFieldRemote", PageTitle: "Remote assistance · OpenFieldRemote", Chip: "Remote assistance",
		Title: "You're invited to help remotely", Lead: "Open this invite in the OpenFieldRemote app. Once the other person allows it, you can see and control their computer.",
		DeviceLabel: "Their device", OpenApp: "Open in OpenFieldRemote",
		NoResponse: "Nothing happened? The app may not be installed yet. See the install notes below, or assist in your browser.",
		InviteID:   "Invite ID", ExpiresIn: "Expires in about %d min",
		BrowserTitle: "Assist in your browser", BrowserLead: "Enter the 6-digit code you were given. The session starts after they allow it.",
		CodeLegend: "6-digit code", Digit: "Digit %d", AssistBrowser: "Assist in browser", Working: "Checking…",
		InstallTitle: "Don't have the app yet?", InstallLead: "Install OpenFieldRemote, then come back to this page and tap “Open in OpenFieldRemote”.",
		MacTitle: "macOS", MacBody: "macOS 14 or later, Apple silicon. Help others or get help.",
		AndroidTitle: "Android", AndroidBody: "Android 8 or later. Help others from your phone.",
		InstallNote: "There are no app store downloads yet. Ask the person who invited you, or this server's administrator, for the installer.",
		Footer:      "Screen and input are end-to-end encrypted; the server cannot see them.", Retry: "Check again", NewInvite: "Ask them to tap “Refresh” in OpenFieldRemote and send you the new link and code.",
		StateExpired: "This invite is no longer valid", StateExpiredBody: "It may have expired, been used, or the code was refreshed.",
		StateLocked: "Too many wrong codes", StateLockedBody: "For safety, this invite has been cancelled.",
		StateLimited: "Too many attempts", StateLimitedBody: "Please wait a few minutes and try again.",
		StateOffline: "Their device is offline", StateOfflineBody: "Make sure their computer is on and OpenFieldRemote is open, then check again.",
		WrongCode: "That code is incorrect. %d attempts left.", BadCode: "Enter all 6 digits of the code.",
	},
}

// assistPageLanguage: explicit ?lang= wins, else the browser's first
// preference; anything that is not Chinese gets English.
func assistPageLanguage(r *http.Request) string {
	if lang := r.URL.Query().Get("lang"); lang == "zh-CN" || lang == "en" {
		return lang
	}
	best, bestQ := "", -1.0
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		q := 1.0
		for _, f := range fields[1:] {
			if v, ok := strings.CutPrefix(strings.TrimSpace(f), "q="); ok {
				if parsed, err := strconv.ParseFloat(v, 64); err == nil {
					q = parsed
				}
			}
		}
		if fields[0] != "" && q > bestQ {
			best, bestQ = strings.ToLower(fields[0]), q
		}
	}
	if strings.HasPrefix(best, "zh") {
		return "zh-CN"
	}
	return "en"
}

type assistPage struct {
	T          assistLang
	ID         string
	GroupedID  string
	DeviceName string
	ExpiresIn  string
	AppLink    template.URL
	Action     string
	OtherLink  string
	Error      string
	Digits     []string // aria labels
	// State is "" for a live invite, else expired, locked, limited, offline.
	State, StateTitle, StateBody string
	ShowNewInvite                bool
}

var assistPageTemplate = template.Must(template.New("assist").Parse(`<!doctype html>
<html lang="{{.T.Tag}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>{{.T.PageTitle}}</title>
<link rel="icon" href="/openfield-logo-192.png">
<link rel="stylesheet" href="/assist.css">
<script src="/assist.js" defer></script>
</head>
<body>
<header class="top">
  <span class="brand"><img src="/openfield-logo-192.png" alt="" width="32" height="32"><span class="brand-name">开野远程</span><span class="brand-latin">OpenFieldRemote</span></span>
  <a class="lang" href="{{.OtherLink}}" hreflang="{{.T.Other}}" lang="{{.T.Other}}" data-locale="{{.T.Other}}" aria-label="{{.T.OtherName}}">{{.T.OtherLabel}}</a>
</header>
<main>
{{if .State}}
  <section class="card state state-{{.State}}" aria-labelledby="state-title">
    <span class="state-icon" aria-hidden="true">{{if eq .State "offline"}}<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>{{else if eq .State "limited"}}<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>{{else}}<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v6M12 16.5v.5"/></svg>{{end}}</span>
    <h1 id="state-title">{{.StateTitle}}</h1>
    <p class="lead">{{.StateBody}}</p>
    {{if .ShowNewInvite}}<p class="lead">{{.T.NewInvite}}</p>{{end}}
    {{if or (eq .State "offline") (eq .State "limited")}}<a class="btn btn-secondary" href="{{.Action}}">{{.T.Retry}}</a>{{end}}
  </section>
{{else}}
  <section class="card hero" aria-labelledby="title">
    <span class="chip">{{.T.Chip}}</span>
    <h1 id="title">{{.T.Title}}</h1>
    {{if .DeviceName}}<p class="device"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg><span><span class="device-label">{{.T.DeviceLabel}}</span><strong>{{.DeviceName}}</strong></span></p>{{end}}
    <p class="lead">{{.T.Lead}}</p>
    <a class="btn btn-primary" id="open-app" href="{{.AppLink}}">{{.T.OpenApp}}</a>
    <p class="hint" id="open-hint" hidden>{{.T.NoResponse}}</p>
    <p class="meta"><span>{{.T.InviteID}} <code>{{.GroupedID}}</code></span>{{if .ExpiresIn}}<span>{{.ExpiresIn}}</span>{{end}}</p>
  </section>
  <section class="card panel" aria-labelledby="browser-title">
    <h2 id="browser-title">{{.T.BrowserTitle}}</h2>
    <p class="lead">{{.T.BrowserLead}}</p>
    {{if .Error}}<p class="alert" role="alert" id="code-error">{{.Error}}</p>{{end}}
    <form method="post" action="{{.Action}}" id="code-form" data-working="{{.T.Working}}" novalidate>
      <fieldset>
        <legend class="sr-only">{{.T.CodeLegend}}</legend>
        <div class="digits">{{range $i, $label := .Digits}}<input name="d" type="text" inputmode="numeric" pattern="[0-9]" maxlength="1" aria-label="{{$label}}"{{if eq $i 0}} autocomplete="one-time-code" autofocus{{else}} autocomplete="off"{{end}}{{if $.Error}} aria-invalid="true" aria-describedby="code-error"{{end}}>{{end}}</div>
      </fieldset>
      <button class="btn btn-secondary" type="submit">{{.T.AssistBrowser}}</button>
    </form>
  </section>
{{end}}
  <section class="install" aria-labelledby="install-title">
    <h2 id="install-title">{{.T.InstallTitle}}</h2>
    <p>{{.T.InstallLead}}</p>
    <div class="platforms">
      <div class="platform"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg><div><h3>{{.T.MacTitle}}</h3><p>{{.T.MacBody}}</p></div></div>
      <div class="platform"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18.5h2"/></svg><div><h3>{{.T.AndroidTitle}}</h3><p>{{.T.AndroidBody}}</p></div></div>
    </div>
    <p class="note">{{.T.InstallNote}}</p>
  </section>
</main>
<footer><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>{{.T.Footer}}</footer>
</body>
</html>
`))

func requestOriginURL(r *http.Request) string {
	scheme := "http"
	if secureRequest(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func groupInviteID(id string) string {
	if len(id) != protocol.AssistInviteIDLength {
		return id
	}
	return id[:4] + " " + id[4:]
}

// assistPageCode reads either the six "d" boxes or a single "code" field.
func assistPageCode(r *http.Request) string {
	if boxes := r.PostForm["d"]; len(boxes) > 0 {
		return protocol.NormalizeAssistanceCodeInput(strings.Join(boxes, ""))
	}
	return protocol.NormalizeAssistanceCodeInput(r.PostForm.Get("code"))
}

// GET /a/<ID> renders the invite; POST /a/<ID> redeems a code and hands the
// browser the existing guest fragment link.
func assistPageHandler(hub assistRedeemer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		raw := strings.TrimPrefix(r.URL.Path, "/a/")
		id := protocol.NormalizeAssistInviteID(raw)
		if id == "" {
			http.NotFound(w, r)
			return
		}
		lang := assistPageLanguage(r)
		if id != raw && r.Method == http.MethodGet {
			target := "/a/" + id
			if q := r.URL.Query().Get("lang"); q != "" {
				target += "?lang=" + url.QueryEscape(lang)
			}
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		t := assistLangs[lang]
		page := assistPage{
			T: t, ID: id, GroupedID: groupInviteID(id),
			AppLink:   template.URL("openfieldremote://a/" + id + "?origin=" + url.QueryEscape(requestOriginURL(r))),
			Action:    "/a/" + id + "?lang=" + lang,
			OtherLink: "/a/" + id + "?lang=" + t.Other,
		}
		for i := 1; i <= 6; i++ {
			page.Digits = append(page.Digits, strings.Replace(t.Digit, "%d", strconv.Itoa(i), 1))
		}
		status := http.StatusOK
		var stateErr error
		switch r.Method {
		case http.MethodGet:
		case http.MethodPost:
			if !assistPreflight(w, r) {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1024)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			code := assistPageCode(r)
			if code == "" {
				status, page.Error = http.StatusBadRequest, t.BadCode
				break
			}
			result, err := hub.RedeemAssistInvite(id, code, requestRemoteIP(r))
			if err == nil {
				wrapper, _ := json.Marshal(struct {
					Version int                      `json:"version"`
					Code    string                   `json:"code"`
					Share   protocol.AssistanceShare `json:"share"`
				}{2, code, result.Share})
				// The code travels only in the fragment, which the browser never
				// sends back to the server; the web client clears it at once.
				w.Header().Set("Location", "/#assist="+base64.RawURLEncoding.EncodeToString(wrapper))
				w.WriteHeader(http.StatusSeeOther)
				return
			}
			var wrong *relay.AssistInviteCodeError
			if errors.As(err, &wrong) {
				status = http.StatusUnauthorized
				page.Error = strings.Replace(t.WrongCode, "%d", strconv.Itoa(wrong.AttemptsLeft), 1)
			} else {
				status, _ = assistRedeemError(err)
				stateErr = err
			}
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if stateErr == nil {
			info, err := hub.LookupAssistInvite(id, requestRemoteIP(r))
			switch {
			case err == nil:
				page.DeviceName = info.DeviceName
				if minutes := int(time.Until(info.ExpiresAt).Round(time.Minute) / time.Minute); minutes > 0 {
					page.ExpiresIn = strings.Replace(t.ExpiresIn, "%d", strconv.Itoa(minutes), 1)
				}
			case page.Error != "" && errors.Is(err, relay.ErrAssistInviteNotFound):
				// The last wrong code just burned the invite.
				stateErr, page.Error = relay.ErrAssistInviteLocked, ""
			default:
				stateErr = err
				if status == http.StatusOK {
					status, _ = assistRedeemError(err)
				}
			}
		}
		if stateErr != nil {
			switch {
			case errors.Is(stateErr, relay.ErrDeviceOffline):
				page.State, page.StateTitle, page.StateBody = "offline", t.StateOffline, t.StateOfflineBody
			case errors.Is(stateErr, relay.ErrAssistInviteLocked):
				page.State, page.StateTitle, page.StateBody, page.ShowNewInvite = "locked", t.StateLocked, t.StateLockedBody, true
			case errors.Is(stateErr, relay.ErrAssistInviteRateLimited):
				page.State, page.StateTitle, page.StateBody = "limited", t.StateLimited, t.StateLimitedBody
			default:
				page.State, page.StateTitle, page.StateBody, page.ShowNewInvite = "expired", t.StateExpired, t.StateExpiredBody, true
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Language", lang)
		w.Header().Set("Vary", "Accept-Language")
		w.WriteHeader(status)
		_ = assistPageTemplate.Execute(w, page)
	}
}
