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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

var trustNow = time.Unix(1792000000, 0)

func TestSignAndVerifyIdentity(t *testing.T) {
	secret := []byte("test-secret-not-real")
	id := TrustedIdentity{User: "alice", Role: "admin", Scope: "approve", Method: MethodToken}
	value, sig, err := SignIdentity(secret, id, trustNow)
	assert.NoError(t, err)
	assert.Equal(t, "user=alice;role=admin;scope=approve;method=token;ts=1792000000", value)

	got, ok := VerifyIdentity(secret, value, sig, trustNow.Add(10*time.Second))
	assert.True(t, ok)
	assert.Equal(t, id, got)

	t.Run("no scope is a dash", func(t *testing.T) {
		v, s, _ := SignIdentity(secret, TrustedIdentity{User: "bob", Role: "admin", Method: MethodSession}, trustNow)
		got, ok := VerifyIdentity(secret, v, s, trustNow)
		assert.True(t, ok)
		assert.Equal(t, "-", got.Scope)
	})

	t.Run("tampering, wrong key and stale headers fail", func(t *testing.T) {
		_, ok := VerifyIdentity(secret, "user=alice;role=viewer;scope=-;method=basic;ts=1792000000", sig, trustNow)
		assert.False(t, ok)
		_, ok = VerifyIdentity([]byte("other"), value, sig, trustNow)
		assert.False(t, ok)
		_, ok = VerifyIdentity(secret, value, sig, trustNow.Add(IdentityMaxAge+time.Second))
		assert.False(t, ok)
		_, ok = VerifyIdentity(secret, value, sig, trustNow.Add(-IdentityMaxAge-time.Second))
		assert.False(t, ok)
		_, ok = VerifyIdentity(secret, value, "zz", trustNow)
		assert.False(t, ok)
	})

	t.Run("values that could forge fields are refused", func(t *testing.T) {
		for _, bad := range []TrustedIdentity{
			{User: "a;role=admin", Role: "viewer", Method: MethodBasic},
			{User: "a", Role: "x=y", Method: MethodBasic},
			{User: "", Role: "admin", Method: MethodBasic},
			{User: "a", Role: "admin\n", Method: MethodBasic},
		} {
			_, _, err := SignIdentity(secret, bad, trustNow)
			assert.Error(t, err)
		}
	})

	// The Python core service must produce the same signature for this vector.
	t.Run("shared test vector", func(t *testing.T) {
		_, s, _ := SignIdentity([]byte("vector-secret"), TrustedIdentity{User: "alice", Role: "admin", Scope: "read", Method: MethodToken}, trustNow)
		assert.Equal(t, "f5f163dd27494ac51920ea83ab2a3fb1dcc89490d8999b92124aff2a1b6fb40b", s)
	})
}
