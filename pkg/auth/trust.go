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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Headers carrying the caller's identity from this server to the core service.
const (
	HeaderIdentity  = "X-KS-Identity"
	HeaderSignature = "X-KS-Signature"
	// IdentityMaxAge bounds replay of a captured identity header.
	IdentityMaxAge = 60 * time.Second
)

// TrustedIdentity is what the core service learns about a caller.
type TrustedIdentity struct {
	User   string
	Role   string
	Scope  string // "-" when the caller did not use an API token
	Method string
}

// SignIdentity builds the identity header value and its HMAC-SHA256 signature.
// The core service must not be reachable except through this server; the
// signature is a second barrier if a pod in the cluster can reach it anyway.
//
// Format: "user=<id>;role=<role>;scope=<scope>;method=<method>;ts=<unix seconds>".
// Values never contain ';' or '=': user ids and roles come from this server's own
// user store, scope and method from fixed sets; anything else is refused.
func SignIdentity(secret []byte, id TrustedIdentity, now time.Time) (value, signature string, err error) {
	scope := id.Scope
	if scope == "" {
		scope = "-"
	}
	for _, v := range []string{id.User, id.Role, scope, id.Method} {
		if v == "" || strings.ContainsAny(v, ";=\n\r ") {
			return "", "", fmt.Errorf("identity value %q is not signable", v)
		}
	}
	value = fmt.Sprintf("user=%s;role=%s;scope=%s;method=%s;ts=%d", id.User, id.Role, scope, id.Method, now.Unix())
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(value))
	return value, hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyIdentity checks a signed identity header (used by tests and by any Go consumer).
func VerifyIdentity(secret []byte, value, signature string, now time.Time) (TrustedIdentity, bool) {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(value))
	want := mac.Sum(nil)
	got, err := hex.DecodeString(signature)
	if err != nil || !hmac.Equal(want, got) {
		return TrustedIdentity{}, false
	}
	fields := map[string]string{}
	for _, part := range strings.Split(value, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return TrustedIdentity{}, false
		}
		fields[k] = v
	}
	ts, err := strconv.ParseInt(fields["ts"], 10, 64)
	if err != nil {
		return TrustedIdentity{}, false
	}
	age := now.Sub(time.Unix(ts, 0))
	if age > IdentityMaxAge || age < -IdentityMaxAge {
		return TrustedIdentity{}, false
	}
	return TrustedIdentity{User: fields["user"], Role: fields["role"], Scope: fields["scope"], Method: fields["method"]}, true
}
