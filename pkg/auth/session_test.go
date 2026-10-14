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

	"github.com/zincsearch/zincsearch/pkg/meta"
)

func newTestStore() *sessionStore {
	return &sessionStore{sessions: map[[32]byte]session{}}
}

func TestSessionStore(t *testing.T) {
	t.Run("create and lookup", func(t *testing.T) {
		s := newTestStore()
		token, err := s.Create("Alice", time.Hour)
		assert.NoError(t, err)
		assert.GreaterOrEqual(t, len(token), 43) // 32 bytes, base64url
		id, ok := s.Lookup(token)
		assert.True(t, ok)
		assert.Equal(t, "alice", id)
	})

	t.Run("tokens are unique and unknown tokens fail", func(t *testing.T) {
		s := newTestStore()
		a, _ := s.Create("alice", time.Hour)
		b, _ := s.Create("alice", time.Hour)
		assert.NotEqual(t, a, b)
		_, ok := s.Lookup("not-a-token")
		assert.False(t, ok)
		_, ok = s.Lookup("")
		assert.False(t, ok)
	})

	t.Run("only a hash is stored", func(t *testing.T) {
		s := newTestStore()
		token, _ := s.Create("alice", time.Hour)
		for k := range s.sessions {
			assert.NotEqual(t, []byte(token), k[:])
		}
		assert.Len(t, s.sessions, 1)
	})

	t.Run("expiry", func(t *testing.T) {
		s := newTestStore()
		token, _ := s.Create("alice", -time.Second)
		_, ok := s.Lookup(token)
		assert.False(t, ok)
		assert.Len(t, s.sessions, 0)
	})

	t.Run("destroy and destroy user", func(t *testing.T) {
		s := newTestStore()
		a, _ := s.Create("alice", time.Hour)
		b, _ := s.Create("alice", time.Hour)
		c, _ := s.Create("bob", time.Hour)
		s.Destroy(a)
		_, ok := s.Lookup(a)
		assert.False(t, ok)
		s.DestroyUser("ALICE")
		_, ok = s.Lookup(b)
		assert.False(t, ok)
		_, ok = s.Lookup(c)
		assert.True(t, ok)
	})

	t.Run("per-user cap drops the oldest", func(t *testing.T) {
		s := newTestStore()
		first, _ := s.Create("alice", time.Hour)
		for i := 0; i < maxSessionsPerUser; i++ {
			_, _ = s.Create("alice", time.Hour)
		}
		_, ok := s.Lookup(first)
		assert.False(t, ok)
		n := 0
		for _, v := range s.sessions {
			if v.userID == "alice" {
				n++
			}
		}
		assert.Equal(t, maxSessionsPerUser, n)
	})
}

func TestUserForSession(t *testing.T) {
	ZINC_CACHED_USERS.Set("sessuser", &meta.User{ID: "sessuser", Name: "S", Role: "admin"})
	defer ZINC_CACHED_USERS.Delete("sessuser")

	token, err := ZINC_SESSIONS.Create("sessuser", time.Hour)
	assert.NoError(t, err)

	u, ok := UserForSession(token)
	assert.True(t, ok)
	assert.Equal(t, "admin", u.Role)

	// A role change is visible immediately.
	ZINC_CACHED_USERS.Set("sessuser", &meta.User{ID: "sessuser", Name: "S", Role: "viewer"})
	u, ok = UserForSession(token)
	assert.True(t, ok)
	assert.Equal(t, "viewer", u.Role)

	// Deleting the user invalidates the session.
	ZINC_CACHED_USERS.Delete("sessuser")
	_, ok = UserForSession(token)
	assert.False(t, ok)
	_, ok = ZINC_SESSIONS.Lookup(token)
	assert.False(t, ok)
}
