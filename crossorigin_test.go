package forta

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// APL-246: a page on any *.appleby.cloud subdomain is same-site with the
// shared session cookie, so a "simple" POST from it carries the visitor's
// session. Protected must refuse such a write before the handler runs, while
// leaving the service's own pages, trusted origins, Bearer callers and
// non-browser callers alone.

const serviceURL = "https://svc.appleby.cloud/things"

type crossOriginHarness struct {
	c        *Client
	failures []AuthFailure
	logs     []string
	mu       sync.Mutex
	upstream atomic.Int32 // requests that reached the Forta API stub
}

func newCrossOriginHarness(t *testing.T, mutate func(*Config)) *crossOriginHarness {
	t.Helper()
	h := &crossOriginHarness{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h.upstream.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(api.Close)
	h.c = testClient(t, func(cfg *Config) {
		cfg.APIDomain = api.URL
		cfg.JWTSigningKey = testHMACKey
		cfg.OnAuthFailure = func(_ *http.Request, f AuthFailure) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.failures = append(h.failures, f)
		}
		cfg.Logf = func(format string, args ...any) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.logs = append(h.logs, fmt.Sprintf(format, args...))
		}
		if mutate != nil {
			mutate(cfg)
		}
	})
	return h
}

// serve runs r through Protected and reports the status and whether the
// handler ran.
func (h *crossOriginHarness) serve(r *http.Request) (int, bool) {
	ran := false
	rw := httptest.NewRecorder()
	h.c.Protected(func(w http.ResponseWriter, _ *http.Request) {
		ran = true
		w.WriteHeader(http.StatusOK)
	})(rw, r)
	return rw.Code, ran
}

type reqOpts struct {
	method, origin, site string
	accessCookie         bool
	refreshCookie        bool
	authorization        string
}

func browserRequest(t *testing.T, o reqOpts) *http.Request {
	t.Helper()
	if o.method == "" {
		o.method = http.MethodPost
	}
	r := httptest.NewRequest(o.method, serviceURL, strings.NewReader(`{"name":"x"}`))
	r.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	if o.accessCookie {
		r.AddCookie(&http.Cookie{Name: cookieAccessToken, Value: signHS512(t, newTestClaims("7"), []byte(testHMACKey))})
	}
	if o.refreshCookie {
		r.AddCookie(&http.Cookie{Name: cookieRefreshToken, Value: "refresh-token"})
	}
	if o.origin != "" {
		r.Header.Set("Origin", o.origin)
	}
	if o.site != "" {
		r.Header.Set("Sec-Fetch-Site", o.site)
	}
	if o.authorization != "" {
		r.Header.Set("Authorization", o.authorization)
	}
	return r
}

const sitesOrigin = "https://someones-site.appleby.cloud"

func TestProtected_RefusesCrossOriginCookieWrites(t *testing.T) {
	cases := []struct {
		name string
		opts reqOpts
	}{
		{"Sites page, same-site POST", reqOpts{origin: sitesOrigin, site: "same-site", accessCookie: true}},
		{"same-site POST, no Origin", reqOpts{site: "same-site", accessCookie: true}},
		{"cross-site POST", reqOpts{origin: "https://evil.example", site: "cross-site", accessCookie: true}},
		{"same-site PUT", reqOpts{method: http.MethodPut, origin: sitesOrigin, site: "same-site", accessCookie: true}},
		{"same-site PATCH", reqOpts{method: http.MethodPatch, origin: sitesOrigin, site: "same-site", accessCookie: true}},
		{"same-site DELETE", reqOpts{method: http.MethodDelete, origin: sitesOrigin, site: "same-site", accessCookie: true}},
		{"old browser, untrusted Origin", reqOpts{origin: sitesOrigin, accessCookie: true}},
		{"trusted host, wrong scheme", reqOpts{origin: "http://app.appleby.cloud", site: "same-site", accessCookie: true}},
		{"trusted host, wrong port", reqOpts{origin: "https://app.appleby.cloud:8443", site: "same-site", accessCookie: true}},
		{"lookalike of a trusted host", reqOpts{origin: "https://app.appleby.cloud.evil.example", site: "cross-site", accessCookie: true}},
		{"Bearer placeholder falls back to the cookie", reqOpts{origin: sitesOrigin, site: "same-site", accessCookie: true, authorization: "Bearer undefined"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCrossOriginHarness(t, func(cfg *Config) {
				cfg.TrustedOrigins = []string{"https://app.appleby.cloud"}
			})
			code, ran := h.serve(browserRequest(t, tc.opts))
			if code != http.StatusForbidden || ran {
				t.Fatalf("status = %d, handler ran = %v; want 403 and not run", code, ran)
			}
			if len(h.failures) != 1 || h.failures[0].Reason != ReasonCrossOrigin || h.failures[0].Status != http.StatusForbidden {
				t.Fatalf("OnAuthFailure = %+v, want one %s/403", h.failures, ReasonCrossOrigin)
			}
		})
	}
}

// Only the refresh cookie (the access cookie has expired out of the jar):
// the refusal comes first, so a forged request does not even rotate the
// victim's session.
func TestProtected_RefusesBeforeSpendingTheRefreshCookie(t *testing.T) {
	h := newCrossOriginHarness(t, nil)
	code, ran := h.serve(browserRequest(t, reqOpts{origin: sitesOrigin, site: "same-site", refreshCookie: true}))
	if code != http.StatusForbidden || ran {
		t.Fatalf("status = %d, handler ran = %v; want 403", code, ran)
	}
	if n := h.upstream.Load(); n != 0 {
		t.Fatalf("%d request(s) reached Forta; the refresh must not be attempted", n)
	}
}

func TestProtected_AllowsSameOriginTrustedAndNonBrowserWrites(t *testing.T) {
	cases := []struct {
		name string
		opts reqOpts
	}{
		{"same-origin", reqOpts{origin: "https://svc.appleby.cloud", site: "same-origin", accessCookie: true}},
		{"old browser, own Origin", reqOpts{origin: "https://svc.appleby.cloud", accessCookie: true}},
		{"trusted origin, same-site", reqOpts{origin: "https://app.appleby.cloud", site: "same-site", accessCookie: true}},
		{"trusted origin, old browser", reqOpts{origin: "https://app.appleby.cloud", accessCookie: true}},
		{"user-initiated (none)", reqOpts{site: "none", accessCookie: true}},
		{"server or CLI with the cookie, no browser headers", reqOpts{accessCookie: true}},
		{"GET from a Sites page", reqOpts{method: http.MethodGet, origin: sitesOrigin, site: "same-site", accessCookie: true}},
		{"HEAD from a Sites page", reqOpts{method: http.MethodHead, origin: sitesOrigin, site: "same-site", accessCookie: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCrossOriginHarness(t, func(cfg *Config) {
				cfg.TrustedOrigins = []string{"https://app.appleby.cloud"}
			})
			code, ran := h.serve(browserRequest(t, tc.opts))
			if code != http.StatusOK || !ran {
				t.Fatalf("status = %d, handler ran = %v; want 200", code, ran)
			}
		})
	}
}

// A browser cannot attach Authorization cross-origin without a preflight the
// service's CORS refuses, so a Bearer request is never checked, whatever
// browser-looking headers ride along.
func TestProtected_BearerIsNotChecked(t *testing.T) {
	h := newCrossOriginHarness(t, nil)
	tok := signHS512(t, newTestClaims("7"), []byte(testHMACKey))
	r := browserRequest(t, reqOpts{origin: "https://evil.example", site: "cross-site", authorization: "Bearer " + tok})
	if code, ran := h.serve(r); code != http.StatusOK || !ran {
		t.Fatalf("status = %d, handler ran = %v; want 200", code, ran)
	}
}

// With no credential at all the response stays the 401 it always was.
func TestProtected_NoCredentialStill401(t *testing.T) {
	h := newCrossOriginHarness(t, nil)
	code, ran := h.serve(browserRequest(t, reqOpts{origin: sitesOrigin, site: "same-site"}))
	if code != http.StatusUnauthorized || ran {
		t.Fatalf("status = %d, handler ran = %v; want 401", code, ran)
	}
}

func TestProtected_EnforceCrossOriginKillSwitch(t *testing.T) {
	off, on := false, true

	h := newCrossOriginHarness(t, func(cfg *Config) { cfg.EnforceCrossOrigin = &off })
	code, ran := h.serve(browserRequest(t, reqOpts{origin: sitesOrigin, site: "same-site", accessCookie: true}))
	if code != http.StatusOK || !ran {
		t.Fatalf("enforcement off: status = %d, handler ran = %v; want 200", code, ran)
	}
	if len(h.failures) != 0 {
		t.Fatalf("enforcement off reported a failure: %+v", h.failures)
	}
	var startup, logged bool
	for _, l := range h.logs {
		startup = startup || strings.Contains(l, "NOT enforced")
		logged = logged || (strings.Contains(l, "allowed, EnforceCrossOrigin is false") && strings.Contains(l, sitesOrigin))
	}
	if !startup || !logged {
		t.Fatalf("want a startup warning and a per-request log line, got %q", h.logs)
	}

	h = newCrossOriginHarness(t, func(cfg *Config) { cfg.EnforceCrossOrigin = &on })
	if code, ran := h.serve(browserRequest(t, reqOpts{origin: sitesOrigin, site: "same-site", accessCookie: true})); code != http.StatusForbidden || ran {
		t.Fatalf("enforcement on: status = %d, handler ran = %v; want 403", code, ran)
	}
}

func TestTrustedOriginsInvalidEntryFailsSetup(t *testing.T) {
	for _, origin := range []string{"app.appleby.cloud", "https://app.appleby.cloud/path", "://bad"} {
		t.Run(origin, func(t *testing.T) {
			_, err := newClient(Config{
				APIDomain: "https://api.forta.test", LoginDomain: "https://forta.test",
				ClientID: "c", ClientSecret: "s",
				TrustedOrigins: []string{origin},
			})
			if err == nil || !strings.Contains(err.Error(), "TrustedOrigins") {
				t.Fatalf("err = %v, want a TrustedOrigins error", err)
			}
		})
	}
}

// proxy-api's /gate/verify answers an nginx auth_request subrequest, which
// carries the guarded browser request's method, Origin and Sec-Fetch-Site.
// ProtectedAllowCrossOrigin authenticates it exactly like Protected but
// without the cross-origin refusal; everything else still applies.
func TestProtectedAllowCrossOrigin(t *testing.T) {
	serveOpt := func(h *crossOriginHarness, r *http.Request) (int, bool) {
		ran := false
		rw := httptest.NewRecorder()
		h.c.ProtectedAllowCrossOrigin(func(w http.ResponseWriter, _ *http.Request) {
			ran = true
			w.WriteHeader(http.StatusOK)
		})(rw, r)
		return rw.Code, ran
	}

	t.Run("cross-origin cookie write is authenticated, not refused", func(t *testing.T) {
		h := newCrossOriginHarness(t, nil)
		for _, opts := range []reqOpts{
			{origin: sitesOrigin, site: "same-site", accessCookie: true},
			{origin: "https://evil.example", site: "cross-site", accessCookie: true},
			{method: http.MethodDelete, origin: sitesOrigin, accessCookie: true},
		} {
			if code, ran := serveOpt(h, browserRequest(t, opts)); code != http.StatusOK || !ran {
				t.Fatalf("%+v: status = %d, handler ran = %v; want 200", opts, code, ran)
			}
		}
		if len(h.failures) != 0 {
			t.Fatalf("reported failures: %+v", h.failures)
		}
	})

	t.Run("authentication still applies", func(t *testing.T) {
		h := newCrossOriginHarness(t, nil)
		code, ran := serveOpt(h, browserRequest(t, reqOpts{origin: sitesOrigin, site: "same-site"}))
		if code != http.StatusUnauthorized || ran {
			t.Fatalf("no credential: status = %d, handler ran = %v; want 401", code, ran)
		}
		r := browserRequest(t, reqOpts{origin: sitesOrigin, site: "same-site"})
		r.AddCookie(&http.Cookie{Name: cookieAccessToken, Value: signHS512(t, newTestClaims("7"), []byte("wrong-key"))})
		if code, ran := serveOpt(h, r); code != http.StatusUnauthorized || ran {
			t.Fatalf("bad token: status = %d, handler ran = %v; want 401", code, ran)
		}
	})

	t.Run("Protected on the same client still refuses", func(t *testing.T) {
		h := newCrossOriginHarness(t, nil)
		if code, ran := h.serve(browserRequest(t, reqOpts{origin: sitesOrigin, site: "same-site", accessCookie: true})); code != http.StatusForbidden || ran {
			t.Fatalf("status = %d, handler ran = %v; want 403", code, ran)
		}
	})
}
