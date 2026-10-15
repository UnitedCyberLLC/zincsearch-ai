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

	"github.com/gin-gonic/gin"

	"github.com/zincsearch/zincsearch"
	"github.com/zincsearch/zincsearch/pkg/meta"
)

// serveSBOM serves one embedded SBOM artifact.
//
// @Id SBOM
// @Summary Signed CycloneDX bill of materials (CISA 2026 minimum elements)
// @Security BasicAuth
// @Tags    Meta
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/sbom [get]
func serveSBOM(file, contentType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		data, err := zincsearch.SBOMFile(file)
		if err != nil {
			c.JSON(http.StatusNotFound, meta.HTTPResponseError{Error: "no SBOM embedded in this build"})
			return
		}
		c.Header("X-Content-Type-Options", "nosniff")
		c.Data(http.StatusOK, contentType, data)
	}
}

// serveAPIDoc serves one embedded API document.
//
// @Id APIDoc
// @Summary KubeSearch AI API description (OpenAPI 3.1) or guide (Markdown)
// @Tags    Meta
// @Router /api/openapi.json [get]
func serveAPIDoc(file, contentType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		data, err := zincsearch.APIDoc(file)
		if err != nil {
			c.JSON(http.StatusNotFound, meta.HTTPResponseError{Error: "no API description embedded in this build"})
			return
		}
		c.Header("X-Content-Type-Options", "nosniff")
		c.Data(http.StatusOK, contentType, data)
	}
}
