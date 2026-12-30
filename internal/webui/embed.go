package webui

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed static/*
var assets embed.FS

type representation struct {
	body []byte
	hash string
}

func represent(data []byte) representation {
	sum := sha256.Sum256(data)
	return representation{body: data, hash: hex.EncodeToString(sum[:])}
}

type asset struct {
	raw, compressed representation
	contentType     string
}

// Build the two representations once per process. Only the embedded HTML
// references carry versions. A stale or arbitrary query string never grants
// immutable caching to a changing resource.
var embeddedFiles = sync.OnceValue(func() map[string]asset {
	files := map[string]asset{}
	if err := fs.WalkDir(assets, "static", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := assets.ReadFile(name)
		if err != nil {
			return err
		}
		contentType := mime.TypeByExtension(path.Ext(name))
		switch path.Ext(name) {
		case ".webmanifest":
			contentType = "application/manifest+json; charset=utf-8"
		case ".js":
			contentType = "text/javascript; charset=utf-8"
		case ".svg":
			contentType = "image/svg+xml"
		}
		files[strings.TrimPrefix(name, "static")] = asset{raw: represent(data), contentType: contentType}
		return nil
	}); err != nil {
		panic(err)
	}

	refs := regexp.MustCompile(`(?:src|href)="(/[a-zA-Z0-9_./-]+\.(?:css|js|svg|png))"`)
	var buffer bytes.Buffer
	compressor, _ := gzip.NewWriterLevel(&buffer, gzip.BestSpeed)
	for name, file := range files {
		if path.Ext(name) == ".html" {
			html := refs.ReplaceAllFunc(file.raw.body, func(ref []byte) []byte {
				url := string(refs.FindSubmatch(ref)[1])
				if linked, ok := files[url]; ok {
					return []byte(strings.TrimSuffix(string(ref), `"`) + "?v=" + linked.raw.hash + `"`)
				}
				return ref
			})
			file.raw = represent(html)
		}
		if len(file.raw.body) > 512 && path.Ext(name) != ".png" {
			buffer.Reset()
			compressor.Reset(&buffer)
			_, _ = compressor.Write(file.raw.body)
			_ = compressor.Close()
			if buffer.Len() < len(file.raw.body) {
				file.compressed = represent(bytes.Clone(buffer.Bytes()))
			}
		}
		files[name] = file
	}
	return files
})

func pageAsset(urlPath string) string {
	clean := strings.TrimSuffix(urlPath, "/")
	switch clean {
	case "", "/login", "/login/code", "/devices", "/assist", "/session", "/account", "/account/email", "/account/sessions", "/history", "/download":
		return "/index.html"
	case "/admin", "/admin/setup", "/admin/setup/check", "/admin/members", "/admin/devices", "/admin/sessions", "/admin/logs", "/admin/network", "/admin/security", "/admin/clients", "/admin/maintenance", "/admin/about":
		return "/admin/index.html"
	}
	switch path.Dir(clean) {
	case "/devices", "/session", "/invite":
		return "/index.html"
	case "/admin/members", "/admin/devices":
		return "/admin/index.html"
	}
	return urlPath
}

func acceptsGzip(header string) bool {
	wildcard := false
	for _, entry := range strings.Split(header, ",") {
		coding, parameters, _ := strings.Cut(entry, ";")
		coding = strings.ToLower(strings.TrimSpace(coding))
		if coding != "gzip" && coding != "*" {
			continue
		}
		allowed := true
		for _, parameter := range strings.Split(parameters, ";") {
			name, value, _ := strings.Cut(parameter, "=")
			if strings.EqualFold(strings.TrimSpace(name), "q") {
				q, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				allowed = err == nil && q > 0 && q <= 1
			}
		}
		if coding == "gzip" {
			return allowed
		}
		wildcard = allowed
	}
	return wildcard
}

func Handler() http.Handler {
	files := embeddedFiles()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := pageAsset(r.URL.Path)
		file, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		cache := "no-cache"
		switch name {
		case "/openfield-pwa.svg", "/openfield-pwa-192.png", "/openfield-pwa-512.png":
			cache = "public, max-age=3600"
		}
		if path.Ext(name) != ".html" && r.URL.RawQuery == "v="+file.raw.hash {
			cache = "public, max-age=31536000, immutable"
		}
		h := w.Header()
		h.Set("Cache-Control", cache)
		h.Set("Content-Type", file.contentType)
		data := file.raw
		if file.compressed.body != nil {
			h.Add("Vary", "Accept-Encoding")
			if r.Header.Get("Range") == "" && acceptsGzip(strings.Join(r.Header.Values("Accept-Encoding"), ",")) {
				data = file.compressed
				h.Set("Content-Encoding", "gzip")
				h.Set("Content-Length", strconv.Itoa(len(data.body)))
			}
		}
		h.Set("ETag", `"`+data.hash+`"`)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data.body))
	})
}
