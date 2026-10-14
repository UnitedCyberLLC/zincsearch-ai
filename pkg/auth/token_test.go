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
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/zincsearch/zincsearch/pkg/config"
	"github.com/zincsearch/zincsearch/pkg/meta"
	"github.com/zincsearch/zincsearch/pkg/metadata"
)

func tokenUser(t *testing.T, id string) {
	t.Helper()
	ZINC_CACHED_USERS.Set(id, &meta.User{ID: id, Name: id, Role: "admin"})
	t.Cleanup(func() {
		ZINC_CACHED_USERS.Delete(id)
		_ = DeleteUserTokens(id)
	})
}

func TestCreateAndVerifyToken(t *testing.T) {
	tokenUser(t, "tokuser")

	secret, info, err := CreateToken("TokUser", "ci laptop", ScopeRead, time.Hour)
	assert.NoError(t, err)
	assert.True(t, strings.HasPrefix(secret, "ksat_"))
	assert.Empty(t, info.Hash, "the returned record never carries the hash")
	assert.Equal(t, "tokuser", info.UserID)

	u, tok, ok := VerifyToken(secret)
	assert.True(t, ok)
	assert.Equal(t, "tokuser", u.ID)
	assert.Equal(t, ScopeRead, tok.Scope)

	stored, err := metadata.Token.Get(info.ID)
	assert.NoError(t, err)
	assert.NotContains(t, stored.Hash, secret, "only a hash of the secret is stored")
	assert.Len(t, stored.Hash, 64)
}

func TestVerifyTokenRejects(t *testing.T) {
	tokenUser(t, "tokrej")
	secret, info, err := CreateToken("tokrej", "t", ScopeApprove, time.Hour)
	assert.NoError(t, err)
	id, sec, _ := strings.Cut(strings.TrimPrefix(secret, "ksat_"), ".")

	for name, presented := range map[string]string{
		"empty":        "",
		"no prefix":    id + "." + sec,
		"no separator": "ksat_" + id + sec,
		"wrong secret": "ksat_" + id + ".AAAA" + sec[4:],
		"unknown id":   "ksat_0000000000000000." + sec,
		"truncated":    secret[:len(secret)-3],
		"id only":      "ksat_" + id + ".",
	} {
		_, _, ok := VerifyToken(presented)
		assert.False(t, ok, name)
	}

	t.Run("expired", func(t *testing.T) {
		stored, _ := metadata.Token.Get(info.ID)
		stored.ExpiresAt = time.Now().Add(-time.Second)
		assert.NoError(t, metadata.Token.Set(info.ID, *stored))
		_, _, ok := VerifyToken(secret)
		assert.False(t, ok)
	})
}

func TestTokenLifetimeNameAndScopeValidation(t *testing.T) {
	tokenUser(t, "tokval")
	old := config.Global.TokenMaxTTL
	config.Global.TokenMaxTTL = 48 * time.Hour
	defer func() { config.Global.TokenMaxTTL = old }()

	_, _, err := CreateToken("tokval", "t", ScopeRead, 49*time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)
	_, _, err = CreateToken("tokval", "t", ScopeRead, -time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)
	_, _, err = CreateToken("tokval", "", ScopeRead, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)
	_, _, err = CreateToken("tokval", strings.Repeat("x", 81), ScopeRead, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)
	_, _, err = CreateToken("tokval", "t", "root", time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)
	_, _, err = CreateToken("nobody-here", "t", ScopeRead, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)

	_, info, err := CreateToken("tokval", "default ttl", ScopeRead, 0)
	assert.NoError(t, err)
	assert.WithinDuration(t, time.Now().Add(48*time.Hour), info.ExpiresAt, time.Minute, "the default lifetime is clamped to the maximum")
}

func TestTokenLimitPerUser(t *testing.T) {
	tokenUser(t, "toklimit")
	for i := 0; i < maxTokensPerUser; i++ {
		_, _, err := CreateToken("toklimit", "t", ScopeRead, time.Hour)
		assert.NoError(t, err)
	}
	_, _, err := CreateToken("toklimit", "one too many", ScopeRead, time.Hour)
	assert.ErrorIs(t, err, ErrTokenLimit)
}

func TestScopes(t *testing.T) {
	assert.True(t, ScopeAllows(ScopeRead, "search.SearchV1"))
	assert.True(t, ScopeAllows(ScopeRead, "status.Get"))
	assert.False(t, ScopeAllows(ScopeRead, "core.Approve"), "read must not approve")
	assert.False(t, ScopeAllows(ScopeRead, "document.Bulk"), "read must not ingest")
	assert.False(t, ScopeAllows(ScopeRead, "auth.CreateUpdateUser"))
	assert.True(t, ScopeAllows(ScopeApprove, "core.Approve"))
	assert.True(t, ScopeAllows(ScopeApprove, "core.Read"))
	assert.False(t, ScopeAllows(ScopeApprove, "document.Bulk"))
	assert.True(t, ScopeAllows(ScopeIngest, "document.Bulk"))
	assert.False(t, ScopeAllows(ScopeIngest, "search.SearchV1"), "ingest tokens cannot read logs back")
	assert.False(t, ScopeAllows(ScopeIngest, "core.Approve"))
	assert.False(t, ScopeAllows("nonsense", "search.SearchV1"))
	assert.ElementsMatch(t, []string{"approve", "ingest", "read"}, Scopes())
}

func TestRevokeToken(t *testing.T) {
	tokenUser(t, "tokrev")
	tokenUser(t, "tokother")
	secret, info, _ := CreateToken("tokrev", "t", ScopeRead, time.Hour)

	assert.ErrorIs(t, RevokeToken(info.ID, "tokother", false), ErrNoSuchToken, "another user cannot revoke it")
	_, _, ok := VerifyToken(secret)
	assert.True(t, ok)

	assert.NoError(t, RevokeToken(info.ID, "tokrev", false))
	_, _, ok = VerifyToken(secret)
	assert.False(t, ok)
	assert.ErrorIs(t, RevokeToken(info.ID, "tokrev", false), ErrNoSuchToken)

	secret2, info2, _ := CreateToken("tokrev", "t2", ScopeRead, time.Hour)
	assert.NoError(t, RevokeToken(info2.ID, "someadmin", true), "an admin can revoke any token")
	_, _, ok = VerifyToken(secret2)
	assert.False(t, ok)
}

func TestDeletingAUserRevokesTheirTokens(t *testing.T) {
	_, err := CreateUser("tokgone", "Tok Gone", "Sup3rSecret#1", "admin")
	assert.NoError(t, err)
	secret, _, err := CreateToken("tokgone", "t", ScopeRead, time.Hour)
	assert.NoError(t, err)
	_, _, ok := VerifyToken(secret)
	assert.True(t, ok)

	assert.NoError(t, DeleteUser("tokgone"))
	_, _, ok = VerifyToken(secret)
	assert.False(t, ok)
	list, _ := ListTokens("tokgone")
	assert.Empty(t, list)
}

func TestListTokensNeverExposesTheHash(t *testing.T) {
	tokenUser(t, "toklist")
	_, _, _ = CreateToken("toklist", "a", ScopeRead, time.Hour)
	_, _, _ = CreateToken("toklist", "b", ScopeIngest, time.Hour)
	list, err := ListTokens("toklist")
	assert.NoError(t, err)
	assert.Len(t, list, 2)
	for _, tok := range list {
		assert.Empty(t, tok.Hash)
	}
}

func TestAuthenticateRequestSchemes(t *testing.T) {
	tokenUser(t, "tokreq")
	secret, _, _ := CreateToken("tokreq", "t", ScopeApprove, time.Hour)

	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	id := AuthenticateRequest(r)
	assert.True(t, id.Presented)
	assert.Equal(t, MethodToken, id.Method)
	assert.Equal(t, ScopeApprove, id.Scope)
	assert.Equal(t, "tokreq", id.User.ID)

	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "bearer "+secret)
	assert.NotNil(t, AuthenticateRequest(r).User, "the scheme is case-insensitive")

	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer ksat_bad.token")
	id = AuthenticateRequest(r)
	assert.True(t, id.Presented)
	assert.Nil(t, id.User)

	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "ignored"})
	assert.Equal(t, MethodToken, AuthenticateRequest(r).Method)

	assert.False(t, AuthenticateRequest(httptest.NewRequest("GET", "/", nil)).Presented)
}
