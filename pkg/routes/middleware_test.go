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

package routes

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"

	"github.com/zincsearch/zincsearch/pkg/auth"
	"github.com/zincsearch/zincsearch/pkg/meta"
)

func authTestRouter() *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	ok := func(c *gin.Context) { c.String(http.StatusOK, "ok") }
	r.GET("/read", AuthMiddleware("test.Read"), ok)
	r.POST("/write", AuthMiddleware("test.Write"), ok)
	return r
}

func do(r *gin.Engine, method, path string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if mutate != nil {
		mutate(req)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestAuthMiddlewareSession(t *testing.T) {
	r := authTestRouter()
	auth.ZINC_CACHED_USERS.Set("mwadmin", &meta.User{ID: "mwadmin", Name: "A", Role: "admin"})
	defer auth.ZINC_CACHED_USERS.Delete("mwadmin")
	token, err := auth.ZINC_SESSIONS.Create("mwadmin", time.Hour)
	assert.NoError(t, err)
	withCookie := func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	}

	t.Run("no credentials", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, do(r, http.MethodGet, "/read", nil).Code)
	})

	t.Run("valid session can read", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, do(r, http.MethodGet, "/read", withCookie).Code)
	})

	t.Run("session write without CSRF header is refused", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden, do(r, http.MethodPost, "/write", withCookie).Code)
	})

	t.Run("session write with CSRF header is allowed", func(t *testing.T) {
		w := do(r, http.MethodPost, "/write", func(req *http.Request) {
			withCookie(req)
			req.Header.Set("X-Requested-With", "KubeSearch")
		})
		assert.Equal(t, http.StatusOK, w.Code)
	})

	t.Run("bad or expired token", func(t *testing.T) {
		w := do(r, http.MethodGet, "/read", func(req *http.Request) {
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "forged"})
		})
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("logout invalidates the token", func(t *testing.T) {
		auth.ZINC_SESSIONS.Destroy(token)
		assert.Equal(t, http.StatusUnauthorized, do(r, http.MethodGet, "/read", withCookie).Code)
	})

	t.Run("session of a role without permission is forbidden", func(t *testing.T) {
		auth.ZINC_CACHED_USERS.Set("mwnobody", &meta.User{ID: "mwnobody", Role: "norole"})
		defer auth.ZINC_CACHED_USERS.Delete("mwnobody")
		tok, _ := auth.ZINC_SESSIONS.Create("mwnobody", time.Hour)
		w := do(r, http.MethodGet, "/read", func(req *http.Request) {
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: tok})
		})
		assert.Equal(t, http.StatusForbidden, w.Code)
	})
}

func TestAuthMiddlewareBasicUnchanged(t *testing.T) {
	r := authTestRouter()
	t.Run("wrong basic credentials", func(t *testing.T) {
		w := do(r, http.MethodGet, "/read", func(req *http.Request) { req.SetBasicAuth("nobody", "nope") })
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})
	t.Run("basic writes need no CSRF header", func(t *testing.T) {
		// An unknown user still gets 401, not 403: the CSRF rule applies only to sessions.
		w := do(r, http.MethodPost, "/write", func(req *http.Request) { req.SetBasicAuth("nobody", "nope") })
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})
}
