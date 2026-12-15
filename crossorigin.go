package forta

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Cross-origin protection for cookie-authenticated writes (APL-246).
//
// Forta's session cookies are usually Domain=.appleby.cloud, SameSite=Lax, so
// every *.appleby.cloud page is same-site and its requests carry them. CORS
// only stops such a page READING a response: a "simple" POST (text/plain,
// form-encoded or multipart body, no custom header, so no preflight) still
// RUNS with the visitor's session. Any Site under <name>.appleby.cloud, or an
// XSS in any appleby.cloud app, could make a signed-in user's browser perform
// writes on every go-forta service.
//
// Protected therefore runs Go's http.CrossOriginProtection when the credential
// comes from a Forta cookie (not a Bearer header). It refuses a POST, PUT,
// PATCH or DELETE whose Sec-Fetch-Site is same-site or cross-site, or (older
// browsers without Fetch Metadata) whose Origin is not this host, unless the
// Origin is in Config.TrustedOrigins. Same-origin requests, safe methods
// (GET, HEAD, OPTIONS) and requests with neither header (servers, CLIs) pass.
//
// Bearer requests are never checked: a browser cannot attach an Authorization
// header to a cross-origin request without a CORS preflight, which the
// service's CORS policy refuses. This mirrors forta-api's own guard
// (forta-api#29, #30).

// errCrossOriginRefused is the AuthFailure.Err for ReasonCrossOrigin.
var errCrossOriginRefused = errors.New("go-forta: cross-origin cookie-authenticated request refused")

type crossOriginGuard struct {
	cop     *http.CrossOriginProtection
	enforce bool
}

// newCrossOriginGuard builds the guard from the config. An origin that
// http.CrossOriginProtection cannot parse is a configuration error: silently
// ignoring it would turn a typo into 403s for the app it was meant to trust.
func newCrossOriginGuard(cfg Config) (*crossOriginGuard, error) {
	g := &crossOriginGuard{
		cop:     http.NewCrossOriginProtection(),
		enforce: cfg.EnforceCrossOrigin == nil || *cfg.EnforceCrossOrigin,
	}
	for _, o := range cfg.TrustedOrigins {
		if err := g.cop.AddTrustedOrigin(o); err != nil {
			return nil, fmt.Errorf("go-forta: Config.TrustedOrigins: %w", err)
		}
	}
	return g, nil
}

// hasBearer reports whether the request authenticates with an Authorization
// Bearer credential that Protected will actually use. A placeholder such as
// "Bearer undefined" is ignored by extractToken, which then falls back to the
// cookie, so it does not exempt the request.
func hasBearer(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	candidate := strings.TrimPrefix(auth, "Bearer ")
	return IsAPIToken(candidate) || strings.Count(candidate, ".") == 2
}

// hasFortaCookie reports whether the request carries either Forta session
// cookie. Protected authenticates from the access cookie, or spends the
// refresh cookie when the access cookie is absent or expired.
func hasFortaCookie(r *http.Request) bool {
	for _, name := range []string{cookieAccessToken, cookieRefreshToken} {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			return true
		}
	}
	return false
}

// allowCrossOrigin reports whether Protected may go on with r, writing the 403
// itself when it may not. Only cookie-authenticated requests are checked; a
// request with no credential at all is left to fail with the usual 401.
func (c *Client) allowCrossOrigin(w http.ResponseWriter, r *http.Request) bool {
	if c.crossOrigin == nil || hasBearer(r) || !hasFortaCookie(r) {
		return true
	}
	err := c.crossOrigin.cop.Check(r)
	if err == nil {
		return true
	}
	origin := truncate(r.Header.Get("Origin"), 200)
	site := truncate(r.Header.Get("Sec-Fetch-Site"), 32)
	if !c.crossOrigin.enforce {
		c.logf("go-forta: cross-origin cookie request allowed, EnforceCrossOrigin is false (method=%s path=%q origin=%q sec-fetch-site=%q)%s",
			r.Method, r.URL.Path, origin, site, c.requestSuffix(r))
		return true
	}
	c.logf("go-forta: cross-origin cookie request refused (method=%s path=%q origin=%q sec-fetch-site=%q)%s",
		r.Method, r.URL.Path, origin, site, c.requestSuffix(r))
	c.fail(w, r, http.StatusForbidden, "cross-origin request refused", ReasonCrossOrigin, errCrossOriginRefused)
	return false
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
