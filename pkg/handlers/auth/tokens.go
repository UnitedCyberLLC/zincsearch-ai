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
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/zincsearch/zincsearch/pkg/auth"
	"github.com/zincsearch/zincsearch/pkg/meta"
	"github.com/zincsearch/zincsearch/pkg/zutils"
)

// CreateTokenRequest asks for a new API token for the caller.
type CreateTokenRequest struct {
	Name     string `json:"name"`
	Scope    string `json:"scope"`
	TTLHours int    `json:"ttl_hours"` // 0 uses the server default
}

// CreateTokenResponse carries the secret exactly once.
type CreateTokenResponse struct {
	Token string         `json:"token"`
	Info  *meta.APIToken `json:"info"`
}

func callerIdentity(c *gin.Context) (auth.Identity, bool) {
	v, ok := c.Get(auth.CtxIdentity)
	if !ok {
		return auth.Identity{}, false
	}
	id, ok := v.(auth.Identity)
	return id, ok && id.User != nil
}

// @Id CreateToken
// @Summary Create an API token
// @Description The secret is returned once. A token cannot be used to create another token.
// @Security BasicAuth
// @Tags    User
// @Accept  json
// @Produce json
// @Param   token body CreateTokenRequest true "Token"
// @Success 201 {object} CreateTokenResponse
// @Failure 400 {object} meta.HTTPResponseError
// @Router /api/tokens [post]
func CreateToken(c *gin.Context) {
	id, ok := callerIdentity(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, meta.HTTPResponseError{Error: "not authenticated"})
		return
	}
	if id.Method == auth.MethodToken {
		// Otherwise a leaked read-only token could mint a longer-lived one.
		c.JSON(http.StatusForbidden, meta.HTTPResponseError{Error: "an API token cannot create tokens; sign in with a password or the console"})
		return
	}
	var req CreateTokenRequest
	if err := zutils.GinBindJSON(c, &req); err != nil {
		c.JSON(http.StatusBadRequest, meta.HTTPResponseError{Error: err.Error()})
		return
	}
	if req.TTLHours < 0 {
		c.JSON(http.StatusBadRequest, meta.HTTPResponseError{Error: "ttl_hours must not be negative"})
		return
	}
	secret, info, err := auth.CreateToken(id.User.ID, req.Name, req.Scope, time.Duration(req.TTLHours)*time.Hour)
	switch {
	case errors.Is(err, auth.ErrInvalidToken):
		c.JSON(http.StatusBadRequest, meta.HTTPResponseError{Error: err.Error()})
		return
	case errors.Is(err, auth.ErrTokenLimit):
		c.JSON(http.StatusConflict, meta.HTTPResponseError{Error: err.Error()})
		return
	case err != nil:
		c.JSON(http.StatusInternalServerError, meta.HTTPResponseError{Error: "could not create the token"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, CreateTokenResponse{Token: secret, Info: info})
}

// @Id ListTokens
// @Summary List API tokens
// @Description Lists the caller's tokens. An admin may pass all=true to list everyone's. Secrets are never returned.
// @Security BasicAuth
// @Tags    User
// @Produce json
// @Param   all query bool false "admin only: every user's tokens"
// @Success 200 {array} meta.APIToken
// @Router /api/tokens [get]
func ListTokens(c *gin.Context) {
	id, ok := callerIdentity(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, meta.HTTPResponseError{Error: "not authenticated"})
		return
	}
	var (
		list []*meta.APIToken
		err  error
	)
	if c.Query("all") == "true" && id.User.Role == "admin" {
		list, err = auth.AllTokens()
	} else {
		list, err = auth.ListTokens(id.User.ID)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, meta.HTTPResponseError{Error: "could not list tokens"})
		return
	}
	c.JSON(http.StatusOK, list)
}

// @Id RevokeToken
// @Summary Revoke an API token
// @Security BasicAuth
// @Tags    User
// @Produce json
// @Param   id path string true "Token id"
// @Success 200 {object} meta.HTTPResponse
// @Failure 404 {object} meta.HTTPResponseError
// @Router /api/tokens/{id} [delete]
func RevokeToken(c *gin.Context) {
	id, ok := callerIdentity(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, meta.HTTPResponseError{Error: "not authenticated"})
		return
	}
	if err := auth.RevokeToken(c.Param("id"), id.User.ID, id.User.Role == "admin"); err != nil {
		c.JSON(http.StatusNotFound, meta.HTTPResponseError{Error: "no such token"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "revoked"})
}
