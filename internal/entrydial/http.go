package entrydial

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The transport only consumes idle or already authenticated sockets. This
// lets us choose the matching Host and Origin *before* the HTTP request is
// written, even if the official browser alias wins the race.
type socketKey struct{}

var errCold = errors.New("no idle entry connection")

func transport() *http.Transport {
	return &http.Transport{
		MaxResponseHeaderBytes: 64 << 10,
		IdleConnTimeout:        60 * time.Second,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			ch, _ := ctx.Value(socketKey{}).(chan net.Conn)
			select {
			case conn := <-ch:
				return conn, nil
			default:
				return nil, errCold
			}
		},
	}
}

func (d *dialer) request(ctx context.Context, tr *http.Transport, roots *x509.CertPool, u *url.URL, cookie string, body []byte, use purpose) (*http.Response, error) {
	send := func(ctx context.Context, authority string) (*http.Response, error) {
		endpoint := *u
		endpoint.Host = authority
		method := http.MethodGet
		if body != nil {
			method = http.MethodPost
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Origin", "https://"+authority)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		return tr.RoundTrip(req) // never follow redirects
	}
	key := address(u.Host)
	preferred := u.Host
	if key == d.primary {
		if d.cache.get(key).Alias {
			preferred = d.alias
		} else if d.direct != "" {
			preferred = d.direct
		}
	}
	if resp, err := send(ctx, preferred); !errors.Is(err, errCold) {
		return resp, err
	}

	conn, authority, err := d.dial(ctx, u.Host, roots, use)
	if err != nil {
		return nil, err
	}
	ready := make(chan net.Conn, 1)
	ready <- conn
	resp, err := send(context.WithValue(ctx, socketKey{}, ready), authority)
	select {
	case spare := <-ready:
		_ = spare.Close() // another idle socket became available
	default:
	}
	return resp, err
}

// PostJSON is the native controller's enrollment and invitation preflight.
func PostJSON(ctx context.Context, roots *x509.CertPool, endpoint, cookie string, body []byte) (*http.Response, error) {
	u, err := apiURL(endpoint)
	if err != nil {
		return nil, err
	}
	tr := transport()
	tr.DisableKeepAlives = true
	return native.request(ctx, tr, roots, u, cookie, body, web)
}

func apiURL(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || !strings.HasPrefix(u.Path, "/api/v1/") {
		return nil, errors.New("invalid API endpoint")
	}
	return u, nil
}

type apiRequest struct {
	URL      string `json:"url"`
	Cookie   string `json:"cookie"`
	Body     []byte `json:"body"`
	Pin      []byte `json:"pin"`
	LabRoot  []byte `json:"labRoot"`
	CacheDir string `json:"cacheDir"`
}

type apiReply struct {
	Status     int      `json:"status,omitempty"`
	Body       []byte   `json:"body,omitempty"`
	Cookies    []string `json:"cookies,omitempty"`
	RetryAfter string   `json:"retryAfter,omitempty"`
	Leaf       []byte   `json:"leaf,omitempty"`
	Error      string   `json:"error,omitempty"`
}

type poolKey struct {
	authority string
	pin, lab  [32]byte
}

var pools = struct {
	sync.Mutex
	m map[poolKey]*http.Transport
}{m: make(map[poolKey]*http.Transport)}

// Transport reuse never crosses origins or a trust change. Cookies are
// supplied per request by the owning native Directory, not stored in Go.
func pool(key poolKey) *http.Transport {
	pools.Lock()
	defer pools.Unlock()
	if tr := pools.m[key]; tr != nil {
		return tr
	}
	if len(pools.m) >= 32 {
		for k, tr := range pools.m {
			delete(pools.m, k)
			tr.CloseIdleConnections()
			break
		}
	}
	tr := transport()
	pools.m[key] = tr
	return tr
}

// Exchange implements the Swift / JNI Directory contract using JSON, with
// byte slices (body and DER) encoded as base64. Never log the input or reply.
func Exchange(input []byte) []byte {
	var req apiRequest
	if json.Unmarshal(input, &req) != nil {
		return []byte(`{"error":"network"}`)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	reply, _ := json.Marshal(native.exchange(ctx, req))
	return reply
}

func (d *dialer) exchange(ctx context.Context, req apiRequest) apiReply {
	failed := apiReply{Error: "network"}
	u, err := apiURL(req.URL)
	if err != nil {
		return failed
	}
	key := address(u.Host)
	var roots *x509.CertPool
	if req.Pin != nil || req.LabRoot != nil {
		if key == official || (req.Pin != nil && req.LabRoot != nil) {
			return failed
		}
		raw := req.Pin
		if raw == nil {
			raw = req.LabRoot
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return failed
		}
		if req.Pin != nil {
			roots = LeafPool(cert)
		} else {
			roots = x509.NewCertPool()
			roots.AddCert(cert)
		}
	}
	info := u.Path == "/api/v1/server-info" && req.Body == nil
	use := web
	var tr *http.Transport
	if info && req.CacheDir == "" {
		use = probe
		tr = transport()
		tr.DisableKeepAlives = true
	} else {
		d.cache.attach(key, req.CacheDir)
		tr = pool(poolKey{key, sha256.Sum256(req.Pin), sha256.Sum256(req.LabRoot)})
	}
	resp, err := d.request(ctx, tr, roots, u, req.Cookie, req.Body, use)
	if err != nil {
		var trust *trustError
		if errors.As(err, &trust) {
			failed.Leaf = trust.leaf
			failed.Error = "untrusted"
			if req.Pin != nil {
				failed.Error = "pinMismatch"
			}
		}
		return failed
	}
	defer resp.Body.Close()
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return failed
	}
	if len(data) > limit {
		return apiReply{Error: "tooLarge"}
	}
	if resp.StatusCode == 200 && info && use == web {
		var hints struct {
			Addresses []string `json:"entryAddresses"`
		}
		if json.Unmarshal(data, &hints) == nil && hints.Addresses != nil {
			d.cache.remember(key, "", false, hints.Addresses)
		}
	}
	// Official sign-in skips the self-host confirmation request. Refresh
	// bootstrap addresses once per process after a successful API call,
	// off the critical path and without any credentials.
	if !info && key == d.primary && roots == nil && resp.StatusCode/100 == 2 && req.CacheDir != "" {
		d.refresh.Do(func() {
			go func(dir string) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				d.exchange(ctx, apiRequest{URL: "https://" + d.primary + "/api/v1/server-info", CacheDir: dir})
			}(req.CacheDir)
		})
	}
	return apiReply{Status: resp.StatusCode, Body: data, Cookies: resp.Header.Values("Set-Cookie"), RetryAfter: resp.Header.Get("Retry-After"), Leaf: resp.TLS.PeerCertificates[0].Raw}
}

// GetJSON is the native controller's account read through the same entry path.
func GetJSON(ctx context.Context, roots *x509.CertPool, endpoint, cookie string) (*http.Response, error) {
	u, err := apiURL(endpoint)
	if err != nil {
		return nil, err
	}
	tr := transport()
	tr.DisableKeepAlives = true
	return native.request(ctx, tr, roots, u, cookie, nil, web)
}
