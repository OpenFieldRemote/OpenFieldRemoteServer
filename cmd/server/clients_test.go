package main

import (
	"context"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serveridentity"
)

func TestClientInstallersAndIdentity(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	owner, member, anon := env.client(t), env.client(t), env.client(t)
	env.login(t, owner, "owner@example.org")
	env.login(t, member, "other@example.org")
	path := t.TempDir()
	signer, err := loadDefaultSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadDefaultSigner(path)
	if err != nil || second.Fingerprint() != signer.Fingerprint() {
		t.Fatal("unstable signer")
	}
	instance, _, err := env.database.EnsureInstance(context.Background(), "Test")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	catalog := clientCatalog{db: env.database, directory: env.directory, signer: signer, path: path, lineage: instance.LineageID, fingerprint: serverFingerprint(signer, nil)}
	catalog.register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	const clients = "/api/v1/clients"
	request := func(client *http.Client, part string, want int) *http.Response {
		t.Helper()
		res, err := client.Get(srv.URL + clients + part)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		if res.StatusCode != want {
			t.Fatalf("%s returned %d", part, res.StatusCode)
		}
		return res
	}
	request(anon, "/card", 401)
	request(member, "/card", 403)
	request(owner, "/card", 409)
	if err := env.database.SetSettings(context.Background(), map[string]string{"server.origin": "https://fixture.example.org"}); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(request(owner, "/card", 200).Body)
	if err != nil {
		t.Fatal(err)
	}
	card, err := serveridentity.ParseIdentityCard(data)
	if err != nil || card.Origin != "https://fixture.example.org" || card.Fingerprint != signer.Fingerprint() {
		t.Fatal("invalid signed card")
	}
	if _, err = png.Decode(request(anon, "/qr", 200).Body); err != nil {
		t.Fatal(err)
	}
	request(anon, "/server-identity.key", 404)
	for name, suffix := range map[string]string{"macos": ".dmg", "macos-intel": "-x86_64.dmg", "android": ".apk"} {
		request(anon, "/"+name, 404)
		if err = os.WriteFile(filepath.Join(path, "OpenFieldRemote-"+version+suffix), []byte("test installer"+suffix), 0600); err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(request(anon, "/"+name, 200).Body)
		if string(body) != "test installer"+suffix {
			t.Fatal("installer content")
		}
	}
	status, body := getJSON(t, anon, srv, clients)
	if catalog.fingerprint == "" || body["fingerprint"] != serverFingerprint(second, nil) {
		t.Fatal("missing or unstable signing fingerprint without local TLS")
	}
	if status != 200 || body["macOS"] != true || body["macOSIntel"] != true || body["android"] != true || body["card"] != true {
		t.Fatal("client metadata")
	}
}

func TestClientUpdateCatalog(t *testing.T) {
	const release = "5.2.1-rc.2+10"
	t.Setenv("OPENFIELD_AVAILABLE_VERSION", release)
	t.Setenv("OPENFIELD_RELEASE_NOTES", "Release notes")
	env := newEmailAuthTestServer(t, "")
	client := env.client(t)
	status, info := getJSON(t, client, env.server, "/api/v1/server-info")
	if status != 200 || info["version"] != version || info["availableVersion"] != release || info["releaseNotes"] != "Release notes" {
		t.Fatal("missing published update")
	}

	dir := t.TempDir()
	catalog := clientCatalog{path: dir, publicOrigin: "https://fixture.example.org"}
	mux := http.NewServeMux()
	catalog.register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	check := func(path string, want int, body string) {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/clients"+path, nil))
		if w.Code != want || (want == 200 && w.Body.String() != body) {
			t.Fatalf("%s returned status %d or unexpected installer", path, w.Code)
		}
	}
	for _, name := range []string{version + ".dmg", release + ".dmg", "5.2.0.dmg"} {
		if err := os.WriteFile(filepath.Join(dir, "OpenFieldRemote-"+name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	q := "?version=" + url.QueryEscape(release)
	status, data := getJSON(t, client, srv, "/api/v1/clients"+q)
	if status != 200 || data["version"] != release || data["macOS"] != true || data["macOSIntel"] != false {
		t.Fatal("catalog does not reflect this release")
	}
	check("/macos", 200, version+".dmg")
	check("/macos?version="+version, 200, version+".dmg")
	check("/macos"+q, 200, release+".dmg")
	check("/macos-intel"+q, 404, "")
	if err := os.WriteFile(filepath.Join(dir, "OpenFieldRemote-"+release+"-x86_64.dmg"), []byte("intel"), 0600); err != nil {
		t.Fatal(err)
	}
	check("/macos-intel"+q, 200, "intel")
	for _, invalid := range []string{"5.2.0", "", "../5.2.0", version + "&version=5.2.0", "%zz"} {
		check("/macos?version="+invalid, 404, "")
	}
	t.Setenv("OPENFIELD_AVAILABLE_VERSION", "../5.2.0")
	check("/macos"+q, 404, "")
	check("/macos?version=../5.2.0", 404, "")
	status, info = getJSON(t, client, env.server, "/api/v1/server-info")
	if status != 200 || info["availableVersion"] != "" || info["releaseNotes"] != "" {
		t.Fatal("invalid channel advertised")
	}
}
