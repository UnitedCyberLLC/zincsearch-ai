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

// Permission maps a core API request to the permission it needs.
func Permission(method, path string) string {
	p := strings.TrimPrefix(path, "/api/v1")
	p = strings.Trim(p, "/")
	segs := strings.Split(p, "/")
	switch {
	case method == http.MethodGet || method == http.MethodHead:
		return PermRead
	case method == http.MethodPost && len(segs) == 1 && segs[0] == "ask":
		return PermAsk
	case method == http.MethodPost && len(segs) == 3 && segs[0] == "approvals" && (segs[2] == "approve" || segs[2] == "reject"):
		return PermApprove
	case method == http.MethodPost && len(segs) >= 1 && segs[0] == "ingest":
		return PermIngest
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
