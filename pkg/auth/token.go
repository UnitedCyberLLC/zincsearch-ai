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
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zincsearch/zincsearch/pkg/config"
	"github.com/zincsearch/zincsearch/pkg/meta"
	"github.com/zincsearch/zincsearch/pkg/metadata"
)

// Token scopes. A token acts as its owner, narrowed to the permissions its
// scope names, so it can never do more than the owner's role allows.
const (
	ScopeRead    = "read"    // search, list, status, SBOM, read the core API
	ScopeApprove = "approve" // read + ask the agent + approve or reject proposals
	ScopeIngest  = "ingest"  // write log documents and scanner reports
)

const (
	tokenPrefix       = "ksat_"
	maxTokensPerUser  = 20
	maxTokenNameBytes = 80
)

var (
	ErrInvalidToken = errors.New("invalid token request")
	ErrTokenLimit   = errors.New("token limit reached for this user")
	ErrNoSuchToken  = errors.New("no such token")
)

var readPermissions = []string{
	"index.List", "index.IndexNameList", "index.Get", "index.Exists", "index.GetMapping", "index.GetSettings",
	"search.SearchV1", "search.SearchDSL", "search.MultipleSearch", "document.Get",
	"status.Get", "sbom.Get", "about.Get", "core.Read",
}

var scopePermissions = map[string]map[string]struct{}{
	ScopeRead:    toSet(readPermissions),
	ScopeApprove: toSet(append(append([]string{}, readPermissions...), "core.Ask", "core.Approve")),
	ScopeIngest:  toSet([]string{"document.Bulk", "document.Multi", "document.Create", "core.Ingest"}),
}

func toSet(items []string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, i := range items {
		m[i] = struct{}{}
	}
	return m
}

// ValidScope reports whether s names a token scope.
func ValidScope(s string) bool {
	_, ok := scopePermissions[s]
	return ok
}

// Scopes lists the valid scope names.
func Scopes() []string {
	out := make([]string, 0, len(scopePermissions))
	for s := range scopePermissions {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// ScopeAllows reports whether a token scope may use the permission.
func ScopeAllows(scope, permission string) bool {
	_, ok := scopePermissions[scope][permission]
	return ok
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

var lastUsed sync.Map // token id -> time.Time, in memory only

// CreateToken issues a token for userID. The returned string is the only time the
// secret is available; only its SHA-256 is stored (the secret is 256 random bits,
// so a fast hash is sufficient).
func CreateToken(userID, name, scope string, ttl time.Duration) (string, *meta.APIToken, error) {
	userID = strings.ToLower(userID)
	name = strings.TrimSpace(name)
	if name == "" || len(name) > maxTokenNameBytes {
		return "", nil, fmt.Errorf("%w: name must be 1 to %d bytes", ErrInvalidToken, maxTokenNameBytes)
	}
	if !ValidScope(scope) {
		return "", nil, fmt.Errorf("%w: scope must be one of %s", ErrInvalidToken, strings.Join(Scopes(), ", "))
	}
	maxTTL, defTTL := config.Global.TokenMaxTTL, config.Global.TokenDefaultTTL
	if maxTTL <= 0 {
		maxTTL = 365 * 24 * time.Hour
	}
	if defTTL <= 0 || defTTL > maxTTL {
		defTTL = maxTTL
	}
	if ttl == 0 {
		ttl = defTTL
	}
	if ttl < 0 || ttl > maxTTL {
		return "", nil, fmt.Errorf("%w: lifetime must be between 1s and %s", ErrInvalidToken, maxTTL)
	}
	if _, ok := ZINC_CACHED_USERS.Get(userID); !ok {
		return "", nil, fmt.Errorf("%w: unknown user", ErrInvalidToken)
	}
	existing, err := ListTokens(userID)
	if err != nil {
		return "", nil, err
	}
	now := time.Now()
	live := 0
	for _, t := range existing {
		if now.Before(t.ExpiresAt) {
			live++
		}
	}
	if live >= maxTokensPerUser {
		return "", nil, ErrTokenLimit
	}

	idRaw, secretRaw := make([]byte, 8), make([]byte, 32)
	if _, err := rand.Read(idRaw); err != nil {
		return "", nil, err
	}
	if _, err := rand.Read(secretRaw); err != nil {
		return "", nil, err
	}
	id := hex.EncodeToString(idRaw)
	secret := base64.RawURLEncoding.EncodeToString(secretRaw)
	tok := meta.APIToken{
		ID: id, Name: name, UserID: userID, Scope: scope, Hash: hashSecret(secret),
		CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	if err := metadata.Token.Set(id, tok); err != nil {
		return "", nil, err
	}
	tok.Hash = ""
	return tokenPrefix + id + "." + secret, &tok, nil
}

// VerifyToken resolves a presented token to its live owner and its record.
func VerifyToken(presented string) (*meta.User, *meta.APIToken, bool) {
	if !strings.HasPrefix(presented, tokenPrefix) {
		return nil, nil, false
	}
	id, secret, ok := strings.Cut(strings.TrimPrefix(presented, tokenPrefix), ".")
	if !ok || id == "" || secret == "" {
		return nil, nil, false
	}
	tok, err := metadata.Token.Get(id)
	if err != nil || tok == nil {
		return nil, nil, false
	}
	if subtle.ConstantTimeCompare([]byte(hashSecret(secret)), []byte(tok.Hash)) != 1 {
		return nil, nil, false
	}
	if time.Now().After(tok.ExpiresAt) {
		return nil, nil, false
	}
	// The owner is re-read each time, so deleting a user or changing their role takes effect at once.
	user, ok := ZINC_CACHED_USERS.Get(tok.UserID)
	if !ok {
		return nil, nil, false
	}
	lastUsed.Store(id, time.Now())
	tok.Hash = ""
	return user, tok, true
}

// ListTokens returns the tokens of one user, oldest first, without secrets or hashes.
func ListTokens(userID string) ([]*meta.APIToken, error) {
	all, err := AllTokens()
	if err != nil {
		return nil, err
	}
	userID = strings.ToLower(userID)
	out := make([]*meta.APIToken, 0)
	for _, t := range all {
		if t.UserID == userID {
			out = append(out, t)
		}
	}
	return out, nil
}

// AllTokens returns every token, oldest first, without secrets or hashes.
func AllTokens() ([]*meta.APIToken, error) {
	list, err := metadata.Token.List(0, 0)
	if err != nil {
		return nil, err
	}
	for _, t := range list {
		t.Hash = ""
		if v, ok := lastUsed.Load(t.ID); ok {
			ts := v.(time.Time)
			t.LastUsedAt = &ts
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.Before(list[j].CreatedAt) })
	return list, nil
}

// RevokeToken deletes a token. A non-admin caller may revoke only their own.
func RevokeToken(id, callerID string, callerIsAdmin bool) error {
	tok, err := metadata.Token.Get(id)
	if err != nil || tok == nil {
		return ErrNoSuchToken
	}
	if !callerIsAdmin && tok.UserID != strings.ToLower(callerID) {
		return ErrNoSuchToken // do not reveal other users' token ids
	}
	lastUsed.Delete(id)
	return metadata.Token.Delete(id)
}

// DeleteUserTokens revokes every token of a user (user deletion).
func DeleteUserTokens(userID string) error {
	list, err := ListTokens(userID)
	if err != nil {
		return err
	}
	for _, t := range list {
		lastUsed.Delete(t.ID)
		if err := metadata.Token.Delete(t.ID); err != nil {
			return err
		}
	}
	return nil
}
