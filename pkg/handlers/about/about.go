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

// Package about serves GET /api/about: the running version, whether it is current, and the update schedule.
package about

import (
	"context"
	"net/http"
	"runtime"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/zincsearch/zincsearch/pkg/auth"
	"github.com/zincsearch/zincsearch/pkg/meta"
	"github.com/zincsearch/zincsearch/pkg/update"
)

// Checker is set once at start-up. A nil checker answers with the version alone.
var Checker *update.Checker

// Response is the body of GET /api/about.
type Response struct {
	Version struct {
		Version    string `json:"version"`
		Build      string `json:"build"`
		CommitHash string `json:"commit_hash"`
		Branch     string `json:"branch"`
		BuildDate  string `json:"build_date"`
		GoVersion  string `json:"go_version"`
		OS         string `json:"os"`
		Arch       string `json:"arch"`
	} `json:"version"`
	Update  *update.Snapshot `json:"update,omitempty"`
	Options []string         `json:"frequency_options"`
}

func build() Response {
	var r Response
	r.Version.Version, r.Version.Build, r.Version.CommitHash = meta.Version, meta.Build, meta.CommitHash
	r.Version.Branch, r.Version.BuildDate = meta.Branch, meta.BuildDate
	r.Version.GoVersion, r.Version.OS, r.Version.Arch = runtime.Version(), runtime.GOOS, runtime.GOARCH
	r.Options = []string{update.Daily, update.Monthly}
	if Checker != nil {
		s := Checker.Snapshot()
		r.Update = &s
	}
	return r
}

// Get answers GET /api/about.
//
// @Id About
// @Summary Version, update status and update schedule
// @Tags    Meta
// @Produce json
// @Success 200 {object} Response
// @Router /api/about [get]
func Get(c *gin.Context) {
	c.JSON(http.StatusOK, build())
}

func adminOnly(c *gin.Context) bool {
	v, _ := c.Get(auth.CtxIdentity)
	id, ok := v.(auth.Identity)
	if !ok || id.User == nil || id.User.Role != "admin" {
		c.JSON(http.StatusForbidden, meta.HTTPResponseError{Error: "only an administrator can change update settings"})
		return false
	}
	return true
}

type frequencyBody struct {
	Frequency string `json:"frequency"`
}

// SetFrequency saves how often updates are checked: daily or monthly.
//
// @Id AboutSetFrequency
// @Summary Set the update check frequency
// @Tags    Meta
// @Accept  json
// @Param   body body frequencyBody true "daily or monthly"
// @Success 200 {object} Response
// @Router /api/about/updates [put]
func SetFrequency(c *gin.Context) {
	if !adminOnly(c) || Checker == nil {
		return
	}
	var body frequencyBody
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<10)
	if err := c.ShouldBindJSON(&body); err != nil || Checker.SetFrequency(body.Frequency) != nil {
		c.JSON(http.StatusBadRequest, meta.HTTPResponseError{Error: "frequency must be daily or monthly"})
		return
	}
	c.JSON(http.StatusOK, build())
}

// CheckNow asks the release feed now. It is limited to one request a minute.
//
// @Id AboutCheck
// @Summary Check for updates now
// @Tags    Meta
// @Success 200 {object} Response
// @Router /api/about/updates/check [post]
func CheckNow(c *gin.Context) {
	if !adminOnly(c) || Checker == nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 25*time.Second)
	defer cancel()
	switch err := Checker.CheckNow(ctx, true); err {
	case nil:
	case update.ErrNoFeed:
		c.JSON(http.StatusConflict, meta.HTTPResponseError{Error: err.Error()})
		return
	case update.ErrTooSoon:
		c.JSON(http.StatusTooManyRequests, meta.HTTPResponseError{Error: err.Error()})
		return
	default: // the failure is recorded and shown on the page; the request itself worked
	}
	c.JSON(http.StatusOK, build())
}
