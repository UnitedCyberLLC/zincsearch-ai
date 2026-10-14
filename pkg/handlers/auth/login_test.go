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
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/zincsearch/zincsearch/pkg/auth"
	"github.com/zincsearch/zincsearch/test/utils"
)

func TestLogin(t *testing.T) {
	type args struct {
		code   int
		data   map[string]interface{}
		result string
	}
	tests := []struct {
		name string
		args args
	}{
		{
			name: "normal",
			args: args{
				code: http.StatusOK,
				data: map[string]interface{}{
					"_id":      "admin",
					"password": "Complexpass#123",
				},
				result: "validated\":true",
			},
		},
		{
			name: "error",
			args: args{
				code: http.StatusOK,
				data: map[string]interface{}{
					"_id":      "user_not_exists",
					"password": "password",
				},
				result: "validated\":false",
			},
		},
		{
			name: "error",
			args: args{
				code: http.StatusBadRequest,
				data: map[string]interface{}{
					"_id":      1233,
					"password": "password",
				},
				result: "error",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, w := utils.NewGinContext()
			utils.SetGinRequestData(c, tt.args.data)
			Login(c)
			assert.Equal(t, tt.args.code, w.Code)
			assert.Contains(t, w.Body.String(), tt.args.result)
		})
	}
}

func TestLoginSessionCookie(t *testing.T) {
	c, w := utils.NewGinContext()
	utils.SetGinRequestData(c, map[string]interface{}{"_id": "admin", "password": "Complexpass#123"})
	Login(c)
	assert.Equal(t, http.StatusOK, w.Code)

	var session *http.Cookie
	for _, ck := range w.Result().Cookies() {
		if ck.Name == auth.SessionCookieName {
			session = ck
		}
	}
	if !assert.NotNil(t, session, "login must set the session cookie") {
		return
	}
	assert.True(t, session.HttpOnly, "JavaScript must not be able to read the session")
	assert.Equal(t, http.SameSiteStrictMode, session.SameSite)
	assert.Equal(t, "/", session.Path)
	assert.Greater(t, session.MaxAge, 0)
	assert.NotContains(t, w.Body.String(), session.Value, "token must not appear in the body")

	t.Run("session endpoint accepts the cookie", func(t *testing.T) {
		c, w := utils.NewGinContext()
		c.Request.AddCookie(session)
		Session(c)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), `"validated":true`)
		assert.Contains(t, w.Body.String(), `"_id":"admin"`)
	})

	t.Run("logout clears the cookie and ends the session", func(t *testing.T) {
		c, w := utils.NewGinContext()
		c.Request.AddCookie(session)
		Logout(c)
		assert.Equal(t, http.StatusOK, w.Code)
		cleared := false
		for _, ck := range w.Result().Cookies() {
			if ck.Name == auth.SessionCookieName && ck.MaxAge < 0 && ck.Value == "" {
				cleared = true
			}
		}
		assert.True(t, cleared)

		c2, w2 := utils.NewGinContext()
		c2.Request.AddCookie(session)
		Session(c2)
		assert.Equal(t, http.StatusUnauthorized, w2.Code)
		assert.Contains(t, w2.Body.String(), `"validated":false`)
	})
}

func TestLoginFailureSetsNoCookie(t *testing.T) {
	c, w := utils.NewGinContext()
	utils.SetGinRequestData(c, map[string]interface{}{"_id": "admin", "password": "wrong"})
	Login(c)
	assert.Contains(t, w.Body.String(), `"validated":false`)
	assert.Empty(t, w.Result().Cookies())
}

func TestSessionWithoutCredentials(t *testing.T) {
	c, w := utils.NewGinContext()
	Session(c)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}
