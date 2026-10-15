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
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"

	"github.com/zincsearch/zincsearch/pkg/auth"
	"github.com/zincsearch/zincsearch/pkg/config"
	"github.com/zincsearch/zincsearch/pkg/meta"
	"github.com/zincsearch/zincsearch/pkg/zutils"
)

func sessionTTL() time.Duration {
	if ttl := config.Global.SessionTTL; ttl > 0 {
		return ttl
	}
	return 12 * time.Hour
}

// secureRequest reports whether the browser reached us over HTTPS, directly or
// through a TLS-terminating proxy. A spoofed header can only add the Secure
// flag, which makes the cookie stricter, never weaker.
func secureRequest(c *gin.Context) bool {
	return c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
}

func setSessionCookie(c *gin.Context, token string, ttl time.Duration) {
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(auth.SessionCookieName, token, int(ttl.Seconds()), "/", "", secureRequest(c), true)
}

func clearSessionCookie(c *gin.Context) {
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(auth.SessionCookieName, "", -1, "/", "", secureRequest(c), true)
}

// @Id Login
// @Summary Login
// @Tags    User
// @Accept  json
// @Produce json
// @Param   login body LoginRequest true "Login credentials"
// @Success 200 {object} LoginResponse
// @Failure 400 {object} meta.HTTPResponseError
// @Router /api/login [post]
func Login(c *gin.Context) {
	// Read login input
	var loginInput LoginRequest
	if err := zutils.GinBindJSON(c, &loginInput); err != nil {
		c.JSON(http.StatusBadRequest, meta.HTTPResponseError{Error: err.Error()})
		return
	}

	ip := c.ClientIP()
	if blocked, wait := auth.LoginThrottle.Blocked(loginInput.ID, ip); blocked {
		secs := int(wait.Seconds()) + 1
		c.Header("Retry-After", strconv.Itoa(secs))
		c.JSON(http.StatusTooManyRequests, meta.HTTPResponseError{Error: "too many failed sign-in attempts; try again in " + strconv.Itoa(secs) + " seconds"})
		return
	}
	loggedInUser, validationResult := auth.VerifyCredentials(loginInput.ID, loginInput.Password)
	if validationResult {
		auth.LoginThrottle.Succeed(loginInput.ID)
	} else {
		auth.LoginThrottle.Fail(loginInput.ID, ip)
	}
	var resUser LoginUser
	if validationResult {
		resUser = LoginUser{
			ID:   loggedInUser.ID,
			Name: loggedInUser.Name,
			Role: loggedInUser.Role,
		}
		// The console authenticates with an HttpOnly session cookie, so the
		// password is never stored in the browser.
		if old, err := c.Cookie(auth.SessionCookieName); err == nil {
			auth.ZINC_SESSIONS.Destroy(old) // never carry a previous session over
		}
		ttl := sessionTTL()
		token, err := auth.ZINC_SESSIONS.Create(loggedInUser.ID, ttl)
		if err != nil {
			log.Error().Err(err).Msg("could not create login session")
			c.JSON(http.StatusInternalServerError, meta.HTTPResponseError{Error: "could not start a session"})
			return
		}
		setSessionCookie(c, token, ttl)
	}
	c.JSON(http.StatusOK, LoginResponse{
		Validated: validationResult,
		User:      resUser,
	})
}

// @Id Session
// @Summary Current session
// @Tags    User
// @Produce json
// @Success 200 {object} LoginResponse
// @Failure 401 {object} LoginResponse
// @Router /api/session [get]
func Session(c *gin.Context) {
	id := auth.AuthenticateRequest(c.Request)
	user := id.User
	if user == nil {
		c.JSON(http.StatusUnauthorized, LoginResponse{Validated: false})
		return
	}
	c.JSON(http.StatusOK, LoginResponse{
		Validated: true,
		User:      LoginUser{ID: user.ID, Name: user.Name, Role: user.Role},
		Method:    id.Method,
		Scope:     id.Scope,
	})
}

// @Id Logout
// @Summary Logout
// @Tags    User
// @Produce json
// @Success 200 {object} meta.HTTPResponse
// @Router /api/logout [post]
func Logout(c *gin.Context) {
	if token, err := c.Cookie(auth.SessionCookieName); err == nil {
		auth.ZINC_SESSIONS.Destroy(token)
	}
	clearSessionCookie(c)
	c.JSON(http.StatusOK, gin.H{"message": "ok"})
}

type LoginUser struct {
	ID   string `json:"_id"`
	Name string `json:"name"`
	Role string `json:"role"`
}

type LoginRequest struct {
	ID       string `json:"_id"`
	Password string `json:"password"`
}

type LoginResponse struct {
	Validated bool      `json:"validated"`
	User      LoginUser `json:"user"`
	// Method and Scope say how the caller authenticated and, for API tokens, what the token may do.
	// They are only set by GET /api/session.
	Method string `json:"method,omitempty"`
	Scope  string `json:"scope,omitempty"`
}
