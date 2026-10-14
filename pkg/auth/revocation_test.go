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
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// A deleted user must stop authenticating at once, by password and by session.
// This goes through DeleteUser itself, not through the cache helpers.
func TestDeleteUserRevokesAccess(t *testing.T) {
	_, err := CreateUser("revokeme", "Revoke Me", "Sup3rSecret#1", "admin")
	assert.NoError(t, err)

	_, ok := VerifyCredentials("revokeme", "Sup3rSecret#1")
	assert.True(t, ok, "user can authenticate before deletion")
	token, err := ZINC_SESSIONS.Create("revokeme", time.Hour)
	assert.NoError(t, err)
	_, ok = UserForSession(token)
	assert.True(t, ok)

	assert.NoError(t, DeleteUser("revokeme"))

	_, ok = VerifyCredentials("revokeme", "Sup3rSecret#1")
	assert.False(t, ok, "password login must fail after deletion")
	_, ok = UserForSession(token)
	assert.False(t, ok, "session must fail after deletion")
	_, cached := ZINC_CACHED_USERS.Get("revokeme")
	assert.False(t, cached)
}

func TestPasswordChangeEndsSessions(t *testing.T) {
	_, err := CreateUser("rotateme", "Rotate Me", "OldPassw0rd#1", "admin")
	assert.NoError(t, err)
	defer func() { _ = DeleteUser("rotateme") }()
	token, _ := ZINC_SESSIONS.Create("rotateme", time.Hour)

	_, err = CreateUser("rotateme", "Rotate Me", "NewPassw0rd#2", "admin")
	assert.NoError(t, err)

	_, ok := UserForSession(token)
	assert.False(t, ok, "old sessions end when the password changes")
	_, ok = VerifyCredentials("rotateme", "OldPassw0rd#1")
	assert.False(t, ok)
	_, ok = VerifyCredentials("rotateme", "NewPassw0rd#2")
	assert.True(t, ok)
}

// Wrong guesses reach GeneratePassword, so the cache must stay bounded.
func TestPasswordCacheIsBounded(t *testing.T) {
	old := maxPasswordCacheEntries
	maxPasswordCacheEntries = 64
	defer func() { maxPasswordCacheEntries = old }()
	for i := 0; i < maxPasswordCacheEntries+50; i++ {
		_ = GeneratePassword(fmt.Sprintf("guess-%d", i), "salt")
	}
	passwordCache.Lock()
	n := len(passwordCache.entries)
	passwordCache.Unlock()
	assert.LessOrEqual(t, n, maxPasswordCacheEntries)

	// Results stay correct and deterministic across cache resets.
	a := GeneratePassword("same", "salt")
	passwordCache.Lock()
	passwordCache.entries = map[[32]byte]string{}
	passwordCache.Unlock()
	assert.Equal(t, a, GeneratePassword("same", "salt"))
	assert.NotEqual(t, a, GeneratePassword("same", "other-salt"))
}

func TestPasswordCacheDoesNotHoldPlaintext(t *testing.T) {
	const secret = "plaintext-must-not-appear"
	_ = GeneratePassword(secret, "salt")
	passwordCache.Lock()
	defer passwordCache.Unlock()
	for k := range passwordCache.entries {
		assert.NotContains(t, string(k[:]), secret)
	}
}
