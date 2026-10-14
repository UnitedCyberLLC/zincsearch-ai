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
	"testing/fstest"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func TestIsConsoleRoute(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/ui/alerts", true},
		{"/ui/search", true},
		{"/ui/alerts/", true},
		{"/ui/", false},
		{"/ui", false},
		{"/ui/assets/index.abc123.js", false},
		{"/ui/assets/missing", false},
		{"/ui/favicon.ico", false},
		{"/ui/missing.js", false},
		{"/api/alerts", false},
		{"/", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			assert.Equal(t, tt.want, isConsoleRoute(tt.path))
		})
	}
}

func TestServeConsoleIndex(t *testing.T) {
	gin.SetMode(gin.ReleaseMode)
	front := fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>KubeSearch AI</title>")}}

	t.Run("serves index.html", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/ui/alerts", nil)
		assert.True(t, serveConsoleIndex(c, front))
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), "KubeSearch AI")
		assert.Equal(t, "no-cache", w.Header().Get("Cache-Control"))
		assert.Contains(t, w.Header().Get("Content-Type"), "text/html")
	})

	t.Run("no frontend", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/ui/alerts", nil)
		assert.False(t, serveConsoleIndex(c, nil))
		assert.False(t, serveConsoleIndex(c, fstest.MapFS{}))
	})
}
