package webui

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestMVPPersistentBrowserStorageHasAnExplicitNonSessionSecretAllowlist(t *testing.T) {
	payload, err := os.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	storageCalls := regexp.MustCompile(`(?m)^.*(?:localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\([^\n]*$`).FindAllString(source, -1)
	if len(storageCalls) != 10 {
		t.Fatalf("Web Storage call count=%d want=10; every new persistent field requires an MVP privacy review", len(storageCalls))
	}
	allowed := []string{
		`sessionStorage.setItem(nativeHandoffStorageKey, JSON.stringify({ id, capturedAt: Date.now() }))`,
		`sessionStorage.removeItem(nativeHandoffStorageKey)`,
		`sessionStorage.getItem(nativeHandoffStorageKey)`,
		`localStorage.setItem(accountContextStorageKey, JSON.stringify(message))`,
		`localStorage.removeItem(accountContextStorageKey)`,
		`localStorage.getItem(` + "`openfield.deviceKey.${deviceID}`" + `)`,
		`localStorage.setItem(` + "`openfield.deviceKey.${deviceID}`, publicKey" + `)`,
		// The pre-login language choice ("auto", "zh-CN" or "en") is not session material.
		`localStorage.getItem(loginLocaleKey)`,
		`localStorage.setItem(loginLocaleKey, elements.loginLanguage.value)`,
		`localStorage.removeItem(loginLocaleKey)`,
	}
	for _, fragment := range allowed {
		found := false
		for _, call := range storageCalls {
			if strings.Contains(call, fragment) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("allowed Web Storage call is missing: %s", fragment)
		}
	}
	for _, call := range storageCalls {
		for _, forbidden := range []string{
			"password", "assistance", "elements.code", "sessionKey", "screenKey", "controlKey",
			"sharedSecret", "privateKey", "ciphertext", "plaintext", "unlock",
		} {
			if strings.Contains(call, forbidden) {
				t.Fatalf("Web Storage call persists forbidden session material %q: %s", forbidden, call)
			}
		}
	}

	storePattern := regexp.MustCompile(`createObjectStore\("([a-z-]+)"`)
	matches := storePattern.FindAllStringSubmatch(source, -1)
	stores := make([]string, 0, len(matches))
	for _, match := range matches {
		stores = append(stores, match[1])
	}
	sort.Strings(stores)
	want := []string{"file-download-chunks", "file-downloads", "file-resumes", "keys", "terminal-resumes"}
	if strings.Join(stores, ",") != strings.Join(want, ",") {
		t.Fatalf("IndexedDB stores=%v want=%v; every new store requires an MVP privacy review", stores, want)
	}
	if strings.Count(source, `identityRecord("put"`) != 1 ||
		!strings.Contains(source, `record = { slot, privateKey: keyPair.privateKey, publicKey: keyPair.publicKey, name: "Web 控制台" }`) ||
		!strings.Contains(source, `crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"])`) {
		t.Fatal("persistent Viewer identity is no longer a single non-exportable identity record")
	}
	for _, forbidden := range []string{
		`createObjectStore("session`, `createObjectStore("screen`, `createObjectStore("control`,
		`identityRecord("put", slot, context`, `identityRecord("put", slot, state.secure`,
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("IndexedDB persists forbidden remote-session material: %s", forbidden)
		}
	}
}
