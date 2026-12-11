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
	"github.com/gin-gonic/gin"

	"github.com/zincsearch/zincsearch/pkg/config"
)

func Setup(app *gin.Engine) {
	// Recovery middleware recovers from any panics and writes a 500 if there was one.
	app.Use(gin.Recovery())
	setDebugRoutes(app)
	SetPrometheus(app) // Set up Prometheus.
	SetRoutes(app)     // Set up all API routes.
}

// setDebugRoutes adds the debug-mode access log and, only when asked for, the profiler.
func setDebugRoutes(app *gin.Engine) {
	// Debug for gin
	if gin.Mode() == gin.DebugMode {
		AccessLog(app)
	}
	// The profiler has no authentication and its heap dumps can hold tokens, so it is opt-in (ZINC_PROFILER).
	if config.Global.ProfilerEnable {
		SetPProf(app)
	}
}
