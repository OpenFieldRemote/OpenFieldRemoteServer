package main

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serveridentity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/skip2/go-qrcode"
)

// Unconfigured instances get a stable signing identity alongside the DB.
// Never replace a damaged key or a configured operator key on startup.
func loadDefaultSigner(dir string) (*serveridentity.Signer, error) {
	path := filepath.Join(dir, "server-identity.key")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if _, err := serveridentity.GenerateKey(path, time.Now()); err != nil {
			return nil, err
		}
	}
	return serveridentity.LoadSigner(path)
}

type clientCatalog struct {
	db                                       *store.Store
	directory                                *identity.Directory
	signer                                   *serveridentity.Signer
	chain                                    *serveridentity.RotationChain
	path, lineage, fingerprint, publicOrigin string
}

func (c clientCatalog) register(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/clients", getOnly(c.serve))
	mux.HandleFunc("/api/v1/clients/", getOnly(c.serve))
}

// The release is used in both a filesystem path and a Content-Disposition header.
var clientVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

func availableClientVersion() string {
	v := os.Getenv("OPENFIELD_AVAILABLE_VERSION")
	if len(v) > 64 || !clientVersionPattern.MatchString(v) {
		return ""
	}
	return v
}

func (c clientCatalog) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	item := strings.TrimPrefix(r.URL.Path, "/api/v1/clients")
	installers := map[string]string{"/macos": ".dmg", "/macos-intel": "-x86_64.dmg", "/android": ".apk"}
	// Existing links refer to the server build. Update links select an exact
	// published version so a stale link cannot silently download a different one.
	release := version
	if item == "" || installers[item] != "" {
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if values, ok := query["version"]; ok {
			release = query.Get("version")
			if len(values) != 1 || release == "" || (release != version && release != availableClientVersion()) {
				http.NotFound(w, r)
				return
			}
		}
	}
	// Only fixed, version-matched files may be served. Do not expose
	// the directory or follow symlinks into the rest of the instance data.
	available := func(suffix string) string {
		path := filepath.Join(c.path, "OpenFieldRemote-"+release+suffix)
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			return path
		}
		return ""
	}
	if suffix, ok := installers[item]; ok {
		path := available(suffix)
		if path == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(path)+`"`)
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeFile(w, r, path)
		return
	}
	origin := c.publicOrigin
	if origin == "" {
		var err error
		origin, _, err = c.db.Setting(r.Context(), "server.origin")
		if err != nil {
			w.WriteHeader(500)
			return
		}
	}
	revision := uint64(1)
	if c.chain != nil {
		origin, revision = c.chain.Origin(), c.chain.Revision()
	}
	// Never let untrusted Host headers determine what the server signs.
	canSign := origin != "" && c.signer != nil
	if origin == "" {
		origin = "https://" + r.Host
		if !secureRequest(r) {
			origin = "http://" + r.Host
		}
	}
	origin, err := serveridentity.ValidateOrigin(origin)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid_origin"})
		return
	}
	switch item {
	case "":
		writeJSON(w, 200, map[string]any{
			"origin": origin, "fingerprint": c.fingerprint, "version": release, "card": canSign,
			"macOS": available(installers["/macos"]) != "", "macOSIntel": available(installers["/macos-intel"]) != "",
			"android": available(installers["/android"]) != "",
		})
	case "/qr":
		if c.fingerprint == "" {
			http.NotFound(w, r)
			return
		}
		query := url.Values{"origin": {origin}, "fingerprint": {c.fingerprint}}
		data, err := qrcode.Encode("openfieldremote://server?"+query.Encode(), qrcode.Medium, 384)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(data)
	case "/card":
		if _, ok := requireConsoleRole(c.directory, w, r, "owner", "admin"); !ok {
			return
		}
		if !canSign {
			writeJSON(w, 409, map[string]string{"error": "configure_origin"})
			return
		}
		data, err := serveridentity.MarshalIdentityCard(c.signer, origin, c.lineage, revision)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="OpenFieldRemote.server.json"`)
		_, _ = w.Write(data)
	default:
		http.NotFound(w, r)
	}
}
