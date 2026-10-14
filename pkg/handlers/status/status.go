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

// Package status serves GET /api/status, the operator-facing health summary.
package status

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/zincsearch/zincsearch/pkg/config"
	"github.com/zincsearch/zincsearch/pkg/core"
	"github.com/zincsearch/zincsearch/pkg/meta"
	pkgstatus "github.com/zincsearch/zincsearch/pkg/status"
)

// Overall states, ordered by severity. The console maps them to the logo colour.
const (
	StateOK       = "ok"
	StateDegraded = "degraded"
	StateCritical = "critical"
)

// CoreStatus is the KubeSearch core service as seen from this server.
type CoreStatus struct {
	Configured bool   `json:"configured"`
	State      string `json:"state"` // ok | down | not_configured
	LatencyMS  int64  `json:"latency_ms,omitempty"`
}

// Response is the body of GET /api/status.
type Response struct {
	Status        string                   `json:"status"`
	Reasons       []string                 `json:"reasons"`
	Version       string                   `json:"version"`
	UptimeSeconds int64                    `json:"uptime_seconds"`
	Indexes       int                      `json:"indexes"`
	Ingest        pkgstatus.IngestSnapshot `json:"ingest"`
	Core          CoreStatus               `json:"core"`
}

var started = time.Now()

// coreProbe caches the core service's health for a few seconds so a busy
// console cannot turn status polling into load on it.
var coreProbe struct {
	mu   sync.Mutex
	at   time.Time
	last CoreStatus
}

const coreProbeTTL = 5 * time.Second

func probeCore(ctx context.Context, base string, client *http.Client) CoreStatus {
	coreProbe.mu.Lock()
	defer coreProbe.mu.Unlock()
	if time.Since(coreProbe.at) < coreProbeTTL && coreProbe.last.Configured {
		return coreProbe.last
	}
	res := CoreStatus{Configured: true, State: "down"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/healthz", nil)
	if err == nil {
		t0 := time.Now()
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				res.State = "ok"
			}
			res.LatencyMS = time.Since(t0).Milliseconds()
		}
	}
	coreProbe.at, coreProbe.last = time.Now(), res
	return res
}

// Build assembles the response. It is separate from the handler so it can be tested without HTTP.
func Build(ctx context.Context, now time.Time, ingest pkgstatus.IngestSnapshot, indexes int, coreURL string, client *http.Client) Response {
	r := Response{
		Status: StateOK, Reasons: []string{}, Version: meta.Version,
		UptimeSeconds: int64(now.Sub(started) / time.Second), Indexes: indexes, Ingest: ingest,
		Core: CoreStatus{State: "not_configured"},
	}
	if coreURL != "" {
		r.Core = probeCore(ctx, coreURL, client)
	}
	if ingest.State == pkgstatus.IngestStale {
		r.Status = StateCritical
		r.Reasons = append(r.Reasons, "no log or scanner data accepted for longer than the stale threshold")
	}
	if r.Core.Configured && r.Core.State != "ok" {
		if r.Status == StateOK {
			r.Status = StateDegraded
		}
		r.Reasons = append(r.Reasons, "core service (agent, findings, approvals) is unreachable")
	}
	return r
}

var coreClient = &http.Client{Timeout: 2 * time.Second}

// @Id Status
// @Summary Server status
// @Description ok, degraded (core service down) or critical (data dropout: ingest stopped).
// @Security BasicAuth
// @Tags    Meta
// @Produce json
// @Success 200 {object} Response
// @Router /api/status [get]
func Get(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, Build(
		c.Request.Context(), time.Now(),
		pkgstatus.Ingest.Snapshot(config.Global.IngestStaleAfter),
		core.ZINC_INDEX_LIST.Len(), config.Global.CoreURL, coreClient,
	))
}
