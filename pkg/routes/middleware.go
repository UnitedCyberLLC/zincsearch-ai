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
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/zincsearch/zincsearch/pkg/auth"
	"github.com/zincsearch/zincsearch/pkg/core"
)

func AuthMiddleware(permission string) func(c *gin.Context) {
	auth.AddPermission(permission)
	return authMiddleware(func(*gin.Context) string { return permission })
}

// AuthMiddlewareFor is AuthMiddleware where the needed permission depends on the request.
// Every permission it can return must be listed so the role editor offers it.
func AuthMiddlewareFor(all []string, resolve func(*gin.Context) string) func(c *gin.Context) {
	for _, p := range all {
		auth.AddPermission(p)
	}
	return authMiddleware(resolve)
}

func authMiddleware(resolve func(*gin.Context) string) func(c *gin.Context) {
	return func(c *gin.Context) {
		permission := resolve(c)
		id := auth.AuthenticateRequest(c.Request)
		if !id.Presented {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"auth": "Missing credentials"})
			return
		}
		if id.User == nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"auth": "Invalid credentials"})
			return
		}
		// Cookie sessions are ambient credentials, so state-changing requests
		// must also carry a header that a cross-site form or image cannot set.
		if id.Method == auth.MethodSession && !isSafeMethod(c.Request.Method) && c.GetHeader("X-Requested-With") == "" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Missing X-Requested-With header"})
			return
		}
		// An API token is limited to its scope even when its owner could do more.
		if id.Method == auth.MethodToken && !auth.ScopeAllows(id.Scope, permission) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Token scope " + id.Scope + " does not allow " + permission})
			return
		}
		if !auth.VerifyRoleHasPermission(id.User.Role, permission) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "No permission:" + permission})
			return
		}
		c.Set(auth.CtxIdentity, id)
		c.Next()
	}
}

func isSafeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func ESMiddleware(c *gin.Context) {
	// Some es clients will check header("X-elastic-product") == "Elasticsearch".
	// If not, it will not work, and show "The client noticed that the server is not Elasticsearch and we do not support this unknown product."
	c.Header("X-elastic-product", "Elasticsearch")
}

func IndexAliasMiddleware(c *gin.Context) {
	target := ""
	ix := 0

	for i, entry := range c.Params {
		if entry.Key == "target" {
			target = entry.Value
			ix = i
			break
		}
	}

	if target == "" {
		c.Next()
		return
	}

	indexes, ok := core.ZINC_INDEX_ALIAS_LIST.GetIndexesForAlias(target)
	if !ok {
		c.Next()
		return
	}

	newTarget := strings.Join(indexes, ",")

	if newTarget != "" {
		c.Params[ix].Value = newTarget // set target new value in the request context
	}
	c.Next()
}
