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
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"
	"time"

	"github.com/zincsearch/zincsearch/pkg/meta"
)

// SessionCookieName is the HttpOnly cookie that carries a console login
// session. The browser never sees the user's password after login, and
// JavaScript never sees the session token.
const SessionCookieName = "ks_session"

// maxSessionsPerUser bounds memory: when exceeded, the oldest session of that
// user is dropped.
const maxSessionsPerUser = 50

type session struct {
	userID  string
	created time.Time
	expires time.Time
}

// sessionStore keeps login sessions in memory, keyed by the SHA-256 of the
// token so that a memory dump does not reveal usable tokens. Sessions are lost
// on restart, which signs everyone out; that is the intended failure mode.
type sessionStore struct {
	lock     sync.Mutex
	sessions map[[32]byte]session
}

var ZINC_SESSIONS = &sessionStore{sessions: map[[32]byte]session{}}

func hashToken(token string) [32]byte {
	return sha256.Sum256([]byte(token))
}

// Create starts a session for userID and returns the opaque token (256 bits of
// crypto/rand entropy).
func (s *sessionStore) Create(userID string, ttl time.Duration) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	userID = strings.ToLower(userID)
	now := time.Now()

	s.lock.Lock()
	defer s.lock.Unlock()

	var oldestKey [32]byte
	var oldest time.Time
	count := 0
	for k, v := range s.sessions {
		if now.After(v.expires) {
			delete(s.sessions, k)
			continue
		}
		if v.userID == userID {
			count++
			if oldest.IsZero() || v.created.Before(oldest) {
				oldest, oldestKey = v.created, k
			}
		}
	}
	if count >= maxSessionsPerUser {
		delete(s.sessions, oldestKey)
	}

	s.sessions[hashToken(token)] = session{userID: userID, created: now, expires: now.Add(ttl)}
	return token, nil
}

// Lookup returns the user ID for a live session token.
func (s *sessionStore) Lookup(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	key := hashToken(token)

	s.lock.Lock()
	defer s.lock.Unlock()

	sess, ok := s.sessions[key]
	if !ok {
		return "", false
	}
	if time.Now().After(sess.expires) {
		delete(s.sessions, key)
		return "", false
	}
	return sess.userID, true
}

// Destroy ends one session (logout).
func (s *sessionStore) Destroy(token string) {
	if token == "" {
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	delete(s.sessions, hashToken(token))
}

// DestroyUser ends every session of a user (password change, user deletion).
func (s *sessionStore) DestroyUser(userID string) {
	userID = strings.ToLower(userID)
	s.lock.Lock()
	defer s.lock.Unlock()
	for k, v := range s.sessions {
		if v.userID == userID {
			delete(s.sessions, k)
		}
	}
}

// UserForSession resolves a session token to the current user record. The user
// is re-read on every call, so a role change takes effect immediately and a
// deleted user's session stops working.
func UserForSession(token string) (*meta.User, bool) {
	userID, ok := ZINC_SESSIONS.Lookup(token)
	if !ok {
		return nil, false
	}
	user, ok := ZINC_CACHED_USERS.Get(userID)
	if !ok {
		ZINC_SESSIONS.Destroy(token)
		return nil, false
	}
	return user, true
}
