/* Copyright 2022 Zinc Labs Inc. and Contributors
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
*     http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
 */

package routes

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"

	"github.com/zincsearch/zincsearch/pkg/auth"
	"github.com/zincsearch/zincsearch/pkg/config"
	corehandler "github.com/zincsearch/zincsearch/pkg/handlers/core"
	"github.com/zincsearch/zincsearch/pkg/meta"
)

func fullRouter(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	SetRoutes(r)
	return r
}

// recorder adds CloseNotify, which gin's writer calls when proxying and the stock recorder lacks.
type recorder struct{ *httptest.ResponseRecorder }

func (recorder) CloseNotify() <-chan bool { return make(chan bool) }

func request(r http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := recorder{httptest.NewRecorder()}
	r.ServeHTTP(w, req)
	return w.ResponseRecorder
}

func apiUser(t *testing.T, id string) map[string]string {
	t.Helper()
	auth.ZINC_CACHED_USERS.Set(id, &meta.User{ID: id, Name: id, Role: "admin"})
	t.Cleanup(func() {
		auth.ZINC_CACHED_USERS.Delete(id)
		_ = auth.DeleteUserTokens(id)
	})
	sess, err := auth.ZINC_SESSIONS.Create(id, time.Hour)
	assert.NoError(t, err)
	return map[string]string{"Cookie": auth.SessionCookieName + "=" + sess, "X-Requested-With": "KubeSearch", "Content-Type": "application/json"}
}

func bearer(secret string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + secret}
}

func TestTokenEndpoints(t *testing.T) {
	r := fullRouter(t)
	session := apiUser(t, "apiowner")

	w := request(r, http.MethodPost, "/api/tokens", `{"name":"cli","scope":"read","ttl_hours":24}`, session)
	assert.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	var created struct {
		Token string        `json:"token"`
		Info  meta.APIToken `json:"info"`
	}
	assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	assert.True(t, strings.HasPrefix(created.Token, "ksat_"))
	assert.Empty(t, created.Info.Hash)

	t.Run("a read token is not allowed to manage tokens at all", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden, request(r, http.MethodGet, "/api/tokens", "", bearer(created.Token)).Code)
	})

	t.Run("the token itself authenticates", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, request(r, http.MethodGet, "/api/status", "", bearer(created.Token)).Code)
	})

	t.Run("listing through the session", func(t *testing.T) {
		w := request(r, http.MethodGet, "/api/tokens", "", session)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.NotContains(t, w.Body.String(), created.Token)
		assert.NotContains(t, w.Body.String(), "\"hash\"")
		assert.Contains(t, w.Body.String(), created.Info.ID)
	})

	t.Run("a token cannot mint another token", func(t *testing.T) {
		w := request(r, http.MethodPost, "/api/tokens", `{"name":"x","scope":"read"}`, bearer(created.Token))
		assert.Equal(t, http.StatusForbidden, w.Code)
	})

	t.Run("bad requests", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, request(r, http.MethodPost, "/api/tokens", `{"name":"x","scope":"root"}`, session).Code)
		assert.Equal(t, http.StatusBadRequest, request(r, http.MethodPost, "/api/tokens", `{"name":"","scope":"read"}`, session).Code)
		assert.Equal(t, http.StatusBadRequest, request(r, http.MethodPost, "/api/tokens", `{"name":"x","scope":"read","ttl_hours":-1}`, session).Code)
		assert.Equal(t, http.StatusBadRequest, request(r, http.MethodPost, "/api/tokens", `not json`, session).Code)
	})

	t.Run("revoke", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, request(r, http.MethodDelete, "/api/tokens/"+created.Info.ID, "", session).Code)
		assert.Equal(t, http.StatusUnauthorized, request(r, http.MethodGet, "/api/status", "", bearer(created.Token)).Code)
		assert.Equal(t, http.StatusNotFound, request(r, http.MethodDelete, "/api/tokens/"+created.Info.ID, "", session).Code)
	})
}

func TestTokenScopeIsEnforced(t *testing.T) {
	r := fullRouter(t)
	session := apiUser(t, "scopeowner")
	mk := func(scope string) string {
		w := request(r, http.MethodPost, "/api/tokens", `{"name":"t","scope":"`+scope+`"}`, session)
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.Token
	}
	read, ingest := mk("read"), mk("ingest")

	assert.Equal(t, http.StatusOK, request(r, http.MethodGet, "/api/status", "", bearer(read)).Code)
	assert.Equal(t, http.StatusOK, request(r, http.MethodGet, "/api/index", "", bearer(read)).Code)
	assert.Equal(t, http.StatusForbidden, request(r, http.MethodPost, "/api/_bulk", "", bearer(read)).Code, "read cannot ingest")
	assert.Equal(t, http.StatusForbidden, request(r, http.MethodGet, "/api/user", "", bearer(read)).Code, "read cannot list users")
	assert.Equal(t, http.StatusForbidden, request(r, http.MethodPost, "/api/v1/approvals/x/approve", "", bearer(read)).Code, "read cannot approve")

	assert.Equal(t, http.StatusForbidden, request(r, http.MethodGet, "/api/status", "", bearer(ingest)).Code, "ingest cannot read status")
	assert.Equal(t, http.StatusForbidden, request(r, http.MethodPost, "/api/anyindex/_search", "", bearer(ingest)).Code, "ingest cannot search")
	assert.Equal(t, http.StatusOK, request(r, http.MethodPost, "/api/_bulk", "", bearer(ingest)).Code, "ingest can write")
}

func TestSessionReportsMethodAndTokenScope(t *testing.T) {
	r := fullRouter(t)
	session := apiUser(t, "whoami")
	w := request(r, http.MethodGet, "/api/session", "", session)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"method":"session"`)
	assert.NotContains(t, w.Body.String(), `"scope"`)

	w = request(r, http.MethodPost, "/api/tokens", `{"name":"who","scope":"approve"}`, session)
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	w = request(r, http.MethodGet, "/api/session", "", bearer(out.Token))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"method":"token"`)
	assert.Contains(t, w.Body.String(), `"scope":"approve"`)
	assert.NotContains(t, w.Body.String(), out.Token)
}

func TestCorePermissionMapping(t *testing.T) {
	cases := []struct{ method, path, want string }{
		{"GET", "/api/v1/alerts", "core.Read"},
		{"GET", "/api/v1/approvals/42", "core.Read"},
		{"POST", "/api/v1/ask", "core.Ask"},
		{"POST", "/api/v1/summarize", "core.Ask"},
		{"POST", "/api/v1/approvals/42/approve", "core.Approve"},
		{"POST", "/api/v1/approvals/42/reject", "core.Approve"},
		{"POST", "/api/v1/ingest/trivy", "core.Ingest"},
		{"POST", "/api/v1/ingest/cyclonedx", "core.Ingest"},
		{"POST", "/api/v1/agents/heartbeat", "core.Ingest"},
		{"POST", "/api/v1/agents/heartbeat/x", "core.Write"},
		{"POST", "/api/v1/risk/enrichment", "core.Ingest"},
		{"POST", "/api/v1/risk/pending", "core.Ingest"},
		{"GET", "/api/v1/risk/pending", "core.Read"},
		{"POST", "/api/v1/risk/other", "core.Write"},
		{"PUT", "/api/v1/security/exposure", "core.Approve"},
		{"GET", "/api/v1/security/overview", "core.Read"},
		{"POST", "/api/v1/agents", "core.Write"},
		{"POST", "/api/v1/integrations/keep/test", "core.Write"},
		{"GET", "/api/v1/integrations", "core.Read"},
		{"POST", "/api/v1/approvals", "core.Write"},
		{"DELETE", "/api/v1/alerts/1", "core.Write"},
		{"PUT", "/api/v1/runbooks/1", "core.Write"},
		{"POST", "/api/v1/approvals/42/approve/extra", "core.Write"},
		{"POST", "/api/v1/ingest", "core.Write"},
		{"POST", "/api/v1/ingest/trivy/extra", "core.Write"},
		{"POST", "/api/v1/ingest/../approvals/42/approve", "core.Write"},
		{"POST", "/api/v1/ingest/./trivy", "core.Write"},
		{"POST", "/api/v1/ingest//trivy", "core.Write"},
		{"GET", "/api/v1/alerts/../approvals", "core.Write"},
		{"GET", "/api/v1/tools", "core.Read"},
		{"GET", "/api/v1/governance", "core.Read"},
		{"POST", "/api/v1/governance/7/approve", "core.Approve"},
		{"POST", "/api/v1/governance/7/reject", "core.Approve"},
		{"POST", "/api/v1/governance/7/revoke", "core.Approve"},
		{"POST", "/api/v1/inventory/retire", "core.Approve"},
		{"POST", "/api/v1/inventory/retire/extra", "core.Write"},
		{"GET", "/api/v1/inventory", "core.Read"},
		{"POST", "/api/v1/governance/7/approve/extra", "core.Write"},
		{"POST", "/api/v1/governance", "core.Write"},
		{"PUT", "/api/v1/tools/trivy/version", "core.Ingest"},
		{"PUT", "/api/v1/tools/trivy", "core.Write"},
		{"POST", "/api/v1/risk-acceptances", "core.Write"},
		{"POST", "/api/v1/tools/cosign/upgrade-request", "core.Write"},
		{"POST", "/api/v1/tools/check", "core.Write"},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, corePermissionForTest(c.method, c.path), c.method+" "+c.path)
	}
}

func TestCorePathsMustBeCanonical(t *testing.T) {
	good := []string{"/api/v1/alerts", "/api/v1/alerts/", "/api/v1/ingest/trivy", "/api/v1/approvals/42/approve"}
	bad := []string{"/api/v1/ingest/../x", "/api/v1/./alerts", "/api/v1//alerts", "/api/v1/alerts/..", "/api/v1/a\\b", "/api/v1/a\x00b", "/api/v1/a\nb"}
	for _, p := range good {
		assert.True(t, corehandler.Canonical(p), p)
	}
	for _, p := range bad {
		assert.False(t, corehandler.Canonical(p), p)
	}

	// End to end: an ingest-scoped token must not be able to reach another route by traversal.
	var seen upstreamSeen
	up := upstream(t, &seen)
	withCore(t, up.URL, "s")
	r := fullRouter(t)
	session := apiUser(t, "pathowner")
	w := request(r, http.MethodPost, "/api/tokens", `{"name":"i","scope":"ingest"}`, session)
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	for _, p := range []string{
		"/api/v1/ingest/../approvals/7/approve",
		"/api/v1/ingest/%2e%2e/approvals/7/approve",
		"/api/v1/ingest/%2E%2E/approvals/7/approve",
		"/api/v1//approvals/7/approve",
	} {
		seen = upstreamSeen{}
		w := request(r, http.MethodPost, p, `{}`, bearer(out.Token))
		assert.GreaterOrEqual(t, w.Code, 400, p)
		assert.Empty(t, seen.path, "nothing may reach the core service: "+p)
	}
	w = request(r, http.MethodPost, "/api/v1/ingest/trivy", `{}`, bearer(out.Token))
	assert.Equal(t, http.StatusOK, w.Code, "the legitimate ingest path still works")
	assert.Equal(t, "/v1/ingest/trivy", seen.path)
}

func TestSBOMEndpoint(t *testing.T) {
	r := fullRouter(t)
	session := apiUser(t, "sbomuser")
	w := request(r, http.MethodGet, "/api/sbom", "", session)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Content-Type"), "application/vnd.cyclonedx+json")
	assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
	var bom map[string]interface{}
	assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &bom))
	assert.Equal(t, "CycloneDX", bom["bomFormat"])
	assert.Equal(t, "1.7", bom["specVersion"])
	assert.Equal(t, http.StatusOK, request(r, http.MethodGet, "/api/sbom/signature", "", session).Code)
	assert.Contains(t, request(r, http.MethodGet, "/api/sbom/key", "", session).Body.String(), "BEGIN PUBLIC KEY")
	assert.Equal(t, http.StatusUnauthorized, request(r, http.MethodGet, "/api/sbom", "", nil).Code)
}

func TestStatusEndpoint(t *testing.T) {
	r := fullRouter(t)
	session := apiUser(t, "statususer")
	w := request(r, http.MethodGet, "/api/status", "", session)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	var body map[string]interface{}
	assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.Contains(t, []string{"ok", "degraded", "critical"}, body["status"])
	assert.Contains(t, body, "ingest")
	assert.Equal(t, "not_configured", body["core"].(map[string]interface{})["state"])
}

// ---- proxy

type upstreamSeen struct {
	path, identity, signature, auth, cookie, forged, body string
	method                                                string
}

func upstream(t *testing.T, seen *upstreamSeen) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*seen = upstreamSeen{
			path: r.URL.Path, method: r.Method, identity: r.Header.Get(auth.HeaderIdentity), signature: r.Header.Get(auth.HeaderSignature),
			auth: r.Header.Get("Authorization"), cookie: r.Header.Get("Cookie"), forged: r.Header.Get("X-KS-Role"), body: string(b),
		}
		http.SetCookie(w, &http.Cookie{Name: "leak", Value: "1"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(s.Close)
	return s
}

func withCore(t *testing.T, url, secret string) {
	t.Helper()
	oldURL, oldSecret := config.Global.CoreURL, config.Global.CoreSharedSecret
	config.Global.CoreURL, config.Global.CoreSharedSecret = url, secret
	t.Cleanup(func() { config.Global.CoreURL, config.Global.CoreSharedSecret = oldURL, oldSecret })
}

func TestCoreProxy(t *testing.T) {
	var seen upstreamSeen
	up := upstream(t, &seen)
	withCore(t, up.URL, "proxy-test-secret")
	r := fullRouter(t)
	session := apiUser(t, "proxyuser")

	w := request(r, http.MethodGet, "/api/v1/alerts?severity=high", "", map[string]string{
		"Cookie": session["Cookie"], "X-KS-Role": "forged-admin", "X-KS-Identity": "user=root;role=admin;scope=-;method=basic;ts=1",
	})
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.JSONEq(t, `{"ok":true}`, w.Body.String())
	assert.Empty(t, w.Header().Get("Set-Cookie"), "the core service cannot set cookies on the console")

	assert.Equal(t, "/v1/alerts", seen.path)
	assert.Empty(t, seen.auth, "credentials are not forwarded")
	assert.Empty(t, seen.cookie, "the session cookie is not forwarded")
	assert.Empty(t, seen.forged, "caller-supplied x-ks-* headers are dropped")
	id, ok := auth.VerifyIdentity([]byte("proxy-test-secret"), seen.identity, seen.signature, time.Now())
	assert.True(t, ok)
	assert.Equal(t, "proxyuser", id.User)
	assert.Equal(t, "session", id.Method)

	t.Run("token callers are forwarded with their scope", func(t *testing.T) {
		tok, _, err := auth.CreateToken("proxyuser", "t", auth.ScopeApprove, time.Hour)
		assert.NoError(t, err)
		w := request(r, http.MethodPost, "/api/v1/approvals/7/approve", `{"reason":"ok"}`, bearer(tok))
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "/v1/approvals/7/approve", seen.path)
		assert.JSONEq(t, `{"reason":"ok"}`, seen.body)
		id, ok := auth.VerifyIdentity([]byte("proxy-test-secret"), seen.identity, seen.signature, time.Now())
		assert.True(t, ok)
		assert.Equal(t, "approve", id.Scope)
		assert.Equal(t, "token", id.Method)
	})

	t.Run("unauthenticated callers never reach the core service", func(t *testing.T) {
		seen = upstreamSeen{}
		assert.Equal(t, http.StatusUnauthorized, request(r, http.MethodGet, "/api/v1/alerts", "", nil).Code)
		assert.Empty(t, seen.path)
	})
}

func TestCoreProxyNotConfiguredOrDown(t *testing.T) {
	r := fullRouter(t)
	session := apiUser(t, "proxydown")

	withCore(t, "", "")
	assert.Equal(t, http.StatusServiceUnavailable, request(r, http.MethodGet, "/api/v1/alerts", "", session).Code)

	withCore(t, "http://127.0.0.1:1", "s")
	w := request(r, http.MethodGet, "/api/v1/alerts", "", session)
	assert.Equal(t, http.StatusBadGateway, w.Code)
	assert.JSONEq(t, `{"error":"core service unavailable"}`, w.Body.String())

	withCore(t, "ftp://nope", "s")
	assert.Equal(t, http.StatusServiceUnavailable, request(r, http.MethodGet, "/api/v1/alerts", "", session).Code)

	withCore(t, "http://127.0.0.1:1", "")
	assert.Equal(t, http.StatusServiceUnavailable, request(r, http.MethodGet, "/api/v1/alerts", "", session).Code, "a secret is required")
}

func TestCoreProxyLimitsBodySize(t *testing.T) {
	var seen upstreamSeen
	up := upstream(t, &seen)
	withCore(t, up.URL, "s")
	r := fullRouter(t)
	session := apiUser(t, "proxybig")
	big := bytes.Repeat([]byte("a"), 65<<20)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/trivy", bytes.NewReader(big))
	for k, v := range session {
		req.Header.Set(k, v)
	}
	w := recorder{httptest.NewRecorder()}
	r.ServeHTTP(w, req)
	assert.NotEqual(t, http.StatusOK, w.Code)
}

func TestAboutEndpoints(t *testing.T) {
	r := fullRouter(t)
	session := apiUser(t, "aboutadmin")

	w := request(r, http.MethodGet, "/api/about", "", session)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		Version struct {
			Version string `json:"version"`
		} `json:"version"`
		Update struct {
			State          string `json:"state"`
			Source         string `json:"source"`
			FeedConfigured bool   `json:"feed_configured"`
			Frequency      string `json:"frequency"`
		} `json:"update"`
		Options []string `json:"frequency_options"`
	}
	assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.Equal(t, meta.Version, body.Version.Version)
	assert.Equal(t, "up_to_date", body.Update.State, "no remote feed: compared with the releases built in")
	assert.Equal(t, "embedded", body.Update.Source)
	assert.False(t, body.Update.FeedConfigured)
	assert.Equal(t, []string{"daily", "monthly"}, body.Options)

	t.Run("the schedule is daily or monthly, nothing else", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, request(r, http.MethodPut, "/api/about/updates", `{"frequency":"monthly"}`, session).Code)
		w := request(r, http.MethodGet, "/api/about", "", session)
		assert.Contains(t, w.Body.String(), `"frequency":"monthly"`)
		for _, bad := range []string{`{"frequency":"hourly"}`, `{"frequency":""}`, `{}`, `not json`} {
			assert.Equal(t, http.StatusBadRequest, request(r, http.MethodPut, "/api/about/updates", bad, session).Code, bad)
		}
		assert.Equal(t, http.StatusOK, request(r, http.MethodPut, "/api/about/updates", `{"frequency":"daily"}`, session).Code)
	})

	t.Run("checking now with no feed configured says so", func(t *testing.T) {
		assert.Equal(t, http.StatusConflict, request(r, http.MethodPost, "/api/about/updates/check", "", session).Code)
	})

	t.Run("a read token can read it but cannot change it", func(t *testing.T) {
		w := request(r, http.MethodPost, "/api/tokens", `{"name":"about","scope":"read","ttl_hours":1}`, session)
		var created struct {
			Token string `json:"token"`
		}
		assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
		assert.Equal(t, http.StatusOK, request(r, http.MethodGet, "/api/about", "", bearer(created.Token)).Code)
		assert.Equal(t, http.StatusForbidden, request(r, http.MethodPut, "/api/about/updates", `{"frequency":"daily"}`, bearer(created.Token)).Code)
	})

	t.Run("a user who is not an administrator cannot change it", func(t *testing.T) {
		auth.ZINC_CACHED_USERS.Set("aboutviewer", &meta.User{ID: "aboutviewer", Name: "v", Role: "viewer"})
		defer auth.ZINC_CACHED_USERS.Delete("aboutviewer")
		sess, _ := auth.ZINC_SESSIONS.Create("aboutviewer", time.Hour)
		h := map[string]string{"Cookie": auth.SessionCookieName + "=" + sess, "X-Requested-With": "KubeSearch", "Content-Type": "application/json"}
		assert.Equal(t, http.StatusForbidden, request(r, http.MethodPut, "/api/about/updates", `{"frequency":"monthly"}`, h).Code)
	})

	t.Run("anonymous callers are refused", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, request(r, http.MethodGet, "/api/about", "", nil).Code)
	})
}

func TestLoginIsThrottledAfterRepeatedFailures(t *testing.T) {
	r := fullRouter(t)
	auth.LoginThrottle.Reset()
	t.Cleanup(auth.LoginThrottle.Reset)
	bad := `{"_id":"nobody","password":"wrong"}`
	for i := 0; i < 10; i++ {
		w := request(r, http.MethodPost, "/api/login", bad, map[string]string{"Content-Type": "application/json"})
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), `"validated":false`)
	}
	w := request(r, http.MethodPost, "/api/login", bad, map[string]string{"Content-Type": "application/json"})
	assert.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
	assert.NotEmpty(t, w.Header().Get("Retry-After"))
	// the same address is blocked for a different user too
	w = request(r, http.MethodPost, "/api/login", `{"_id":"admin","password":"Complexpass#123"}`, map[string]string{"Content-Type": "application/json"})
	assert.Equal(t, http.StatusTooManyRequests, w.Code)
}
