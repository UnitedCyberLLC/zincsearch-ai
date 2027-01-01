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

// Package core forwards authenticated /api/v1 requests to the KubeSearch core
// service (alerts, findings, approvals, the agent). Authentication stays here:
// the core service trusts only a signed identity header from this server.
package core

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	pathpkg "path"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"

	"github.com/zincsearch/zincsearch/pkg/auth"
	"github.com/zincsearch/zincsearch/pkg/config"
	"github.com/zincsearch/zincsearch/pkg/meta"
)

// maxBody bounds a proxied request body (scanner reports can be large).
const maxBody = 64 << 20

// Permissions guarding the core API.
const (
	PermRead    = "core.Read"
	PermAsk     = "core.Ask"
	PermApprove = "core.Approve"
	PermIngest  = "core.Ingest"
	PermWrite   = "core.Write"
)

// Permissions lists every core permission so they can be registered with the role system.
func Permissions() []string {
	return []string{PermRead, PermAsk, PermApprove, PermIngest, PermWrite}
}

// Canonical reports whether a request path is already in its normal form. The
// permission decision and the forwarded request must see the same path, so a
// path with dot segments, empty segments, a backslash or a control character is
// refused rather than cleaned: the core service might resolve "/ingest/../x"
// differently from the check done here.
func Canonical(path string) bool {
	if strings.ContainsAny(path, "\\\x00\r\n\t") {
		return false
	}
	trimmed := strings.TrimSuffix(path, "/")
	if trimmed == "" {
		return false
	}
	return pathpkg.Clean(trimmed) == trimmed
}

// RequireCanonicalPath rejects non-canonical core API paths before authentication.
func RequireCanonicalPath() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !Canonical(c.Request.URL.Path) {
			c.AbortWithStatusJSON(http.StatusBadRequest, meta.HTTPResponseError{Error: "non-canonical path"})
			return
		}
		c.Next()
	}
}

// Permission maps a core API request to the permission it needs.
// Anything it does not recognise needs core.Write, which no token scope grants.
func Permission(method, path string) string {
	if !Canonical(path) {
		return PermWrite
	}
	p := strings.TrimPrefix(path, "/api/v1")
	p = strings.Trim(p, "/")
	segs := strings.Split(p, "/")
	switch {
	case method == http.MethodGet || method == http.MethodHead:
		return PermRead
	case method == http.MethodPost && len(segs) == 1 && (segs[0] == "ask" || segs[0] == "summarize"):
		return PermAsk
	case method == http.MethodPost && len(segs) == 3 && segs[0] == "approvals" && (segs[2] == "approve" || segs[2] == "reject"):
		return PermApprove
	case method == http.MethodPost && len(segs) == 3 && segs[0] == "governance" && (segs[2] == "approve" || segs[2] == "reject" || segs[2] == "revoke"):
		return PermApprove // risk acceptances and tool-upgrade requests are decided like approvals: by someone other than the requester
	case method == http.MethodPost && len(segs) == 2 && segs[0] == "inventory" && segs[1] == "retire":
		return PermApprove // retiring an image asserts a fact about the cluster and closes findings: decided like an approval
	case method == http.MethodPut && len(segs) == 3 && segs[0] == "tools" && segs[2] == "version":
		return PermIngest // whatever runs a scanner can report its version with an ingest token
	case method == http.MethodPost && len(segs) == 2 && segs[0] == "ingest":
		return PermIngest
	case method == http.MethodPost && len(segs) == 2 && segs[0] == "risk" && (segs[1] == "enrichment" || segs[1] == "pending"):
		return PermIngest // the host-side job that fetches KEV and Vulnrichment data holds an ingest token; pending is a lookup sent as POST so that scope can call it
	case method == http.MethodPut && len(segs) == 2 && segs[0] == "security" && segs[1] == "exposure":
		return PermApprove // declaring an image public changes how fast its vulnerabilities must be fixed: decided like an approval
	case method == http.MethodPost && len(segs) == 2 && segs[0] == "agents" && segs[1] == "heartbeat":
		return PermIngest // a log-shipping agent holds an ingest token and nothing else
	}
	return PermWrite
}

var transport = &http.Transport{
	Proxy:                 nil, // never through an environment proxy: the core service is in-cluster
	MaxIdleConns:          16,
	IdleConnTimeout:       60 * time.Second,
	ResponseHeaderTimeout: 10 * time.Minute, // a CPU-only model can take minutes to answer
}

// Handler returns the proxy handler for the configured core service. It is
// mounted behind AuthMiddleware, which has already authenticated the caller.
func Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		target, secret := config.Global.CoreURL, []byte(config.Global.CoreSharedSecret)
		if target == "" || len(secret) == 0 {
			c.JSON(http.StatusServiceUnavailable, meta.HTTPResponseError{Error: "core service is not configured (ZINC_CORE_URL and ZINC_CORE_SHARED_SECRET)"})
			return
		}
		base, err := url.Parse(target)
		if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
			c.JSON(http.StatusServiceUnavailable, meta.HTTPResponseError{Error: "ZINC_CORE_URL is not a valid http(s) URL"})
			return
		}
		v, ok := c.Get(auth.CtxIdentity)
		id, isID := v.(auth.Identity)
		if !ok || !isID || id.User == nil {
			c.JSON(http.StatusUnauthorized, meta.HTTPResponseError{Error: "not authenticated"})
			return
		}
		value, sig, err := auth.SignIdentity(secret, auth.TrustedIdentity{User: id.User.ID, Role: id.User.Role, Scope: id.Scope, Method: id.Method}, time.Now())
		if err != nil {
			log.Error().Err(err).Msg("core proxy: identity not signable")
			c.JSON(http.StatusForbidden, meta.HTTPResponseError{Error: "identity cannot be forwarded"})
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBody)

		rp := &httputil.ReverseProxy{
			Transport: transport,
			Director: func(r *http.Request) {
				r.URL.Scheme, r.URL.Host = base.Scheme, base.Host
				r.URL.Path = "/v1" + strings.TrimPrefix(r.URL.Path, "/api/v1")
				r.URL.RawPath = ""
				r.Host = base.Host
				// The core service never sees the caller's credentials, only the signed identity.
				r.Header.Del("Authorization")
				r.Header.Del("Cookie")
				for k := range r.Header {
					if strings.HasPrefix(strings.ToLower(k), "x-ks-") {
						r.Header.Del(k)
					}
				}
				r.Header.Set(auth.HeaderIdentity, value)
				r.Header.Set(auth.HeaderSignature, sig)
			},
			ModifyResponse: func(resp *http.Response) error {
				resp.Header.Del("Set-Cookie")
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				log.Error().Err(err).Msg("core proxy")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"core service unavailable"}`))
			},
		}
		rp.ServeHTTP(c.Writer, c.Request)
	}
}
