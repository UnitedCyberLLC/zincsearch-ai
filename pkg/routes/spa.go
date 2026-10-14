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
	"io/fs"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// isConsoleRoute reports whether urlPath is a client-side route of the console
// (for example /ui/alerts) rather than a request for a static file that does
// not exist. Anything with a file extension, and everything under /ui/assets/,
// is treated as a file.
func isConsoleRoute(urlPath string) bool {
	rest, ok := strings.CutPrefix(urlPath, "/ui/")
	if !ok || rest == "" || strings.HasPrefix(rest, "assets/") {
		return false
	}
	last := rest[strings.LastIndex(rest, "/")+1:]
	return !strings.Contains(last, ".")
}

// serveConsoleIndex answers a deep link with the console's index.html so the
// browser-side router can render the page. It reports whether it responded.
func serveConsoleIndex(c *gin.Context, front fs.FS) bool {
	if front == nil {
		return false
	}
	index, err := fs.ReadFile(front, "index.html")
	if err != nil {
		return false
	}
	// index.html references hashed assets, so it must always be revalidated.
	c.Header("Cache-Control", "no-cache")
	c.Data(http.StatusOK, "text/html; charset=utf-8", index)
	return true
}
