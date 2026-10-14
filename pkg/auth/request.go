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

package auth

import (
	"net/http"
	"strings"

	"github.com/zincsearch/zincsearch/pkg/meta"
)

// Methods by which a request can authenticate.
const (
	MethodBasic   = "basic"
	MethodSession = "session"
	MethodToken   = "token"
)

// CtxIdentity is the gin context key under which AuthMiddleware stores the caller's Identity.
const CtxIdentity = "ks.identity"

// Identity is who a request is, and how it proved it.
type Identity struct {
	User      *meta.User // nil when a credential was supplied but is invalid or expired
	Method    string
	Scope     string // set for API tokens only
	Presented bool   // whether any credential was supplied
}

// AuthenticateRequest resolves the caller. A Bearer API token or HTTP Basic
// credentials (API clients, Fluent Bit) take precedence over the console's
// session cookie.
func AuthenticateRequest(r *http.Request) Identity {
	if header := r.Header.Get("Authorization"); header != "" {
		if scheme, value, ok := strings.Cut(header, " "); ok && strings.EqualFold(scheme, "Bearer") {
			u, tok, valid := VerifyToken(strings.TrimSpace(value))
			if !valid {
				return Identity{Method: MethodToken, Presented: true}
			}
			return Identity{User: u, Method: MethodToken, Scope: tok.Scope, Presented: true}
		}
	}
	if id, password, ok := r.BasicAuth(); ok {
		u, valid := VerifyCredentials(id, password)
		if !valid {
			return Identity{Method: MethodBasic, Presented: true}
		}
		return Identity{User: u, Method: MethodBasic, Presented: true}
	}
	if cookie, err := r.Cookie(SessionCookieName); err == nil && cookie.Value != "" {
		u, valid := UserForSession(cookie.Value)
		if !valid {
			return Identity{Method: MethodSession, Presented: true}
		}
		return Identity{User: u, Method: MethodSession, Presented: true}
	}
	return Identity{}
}
