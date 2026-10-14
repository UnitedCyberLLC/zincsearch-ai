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

	"github.com/zincsearch/zincsearch/pkg/meta"
)

// Methods by which a request can authenticate.
const (
	MethodBasic   = "basic"
	MethodSession = "session"
)

// AuthenticateRequest resolves the caller. HTTP Basic credentials (API
// clients, Fluent Bit) take precedence over the console's session cookie.
//
// presented reports whether any credential was supplied; user is nil when a
// credential was supplied but is invalid or expired.
func AuthenticateRequest(r *http.Request) (user *meta.User, method string, presented bool) {
	if id, password, ok := r.BasicAuth(); ok {
		u, valid := VerifyCredentials(id, password)
		if !valid {
			return nil, MethodBasic, true
		}
		return u, MethodBasic, true
	}
	if cookie, err := r.Cookie(SessionCookieName); err == nil && cookie.Value != "" {
		u, valid := UserForSession(cookie.Value)
		if !valid {
			return nil, MethodSession, true
		}
		return u, MethodSession, true
	}
	return nil, "", false
}
