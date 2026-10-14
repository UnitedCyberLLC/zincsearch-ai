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

package status

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	pkgstatus "github.com/zincsearch/zincsearch/pkg/status"
)

func resetProbe() {
	coreProbe.mu.Lock()
	coreProbe.at, coreProbe.last = time.Time{}, CoreStatus{}
	coreProbe.mu.Unlock()
}

func snapshot(state pkgstatus.IngestState) pkgstatus.IngestSnapshot {
	return pkgstatus.IngestSnapshot{State: state, Indexes: []pkgstatus.IndexIngest{}}
}

func TestBuildOverallState(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/healthz", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer down.Close()
	client := &http.Client{Timeout: time.Second}
	ctx := context.Background()

	t.Run("a fresh server with no core service is ok", func(t *testing.T) {
		resetProbe()
		r := Build(ctx, time.Now(), snapshot(pkgstatus.IngestNever), 0, "", client)
		assert.Equal(t, StateOK, r.Status)
		assert.Equal(t, "not_configured", r.Core.State)
		assert.Empty(t, r.Reasons)
	})

	t.Run("ingest that has stopped is critical", func(t *testing.T) {
		resetProbe()
		r := Build(ctx, time.Now(), snapshot(pkgstatus.IngestStale), 3, "", client)
		assert.Equal(t, StateCritical, r.Status)
		assert.Len(t, r.Reasons, 1)
		assert.Equal(t, 3, r.Indexes)
	})

	t.Run("a healthy core service keeps it ok", func(t *testing.T) {
		resetProbe()
		r := Build(ctx, time.Now(), snapshot(pkgstatus.IngestOK), 1, up.URL, client)
		assert.Equal(t, StateOK, r.Status)
		assert.Equal(t, "ok", r.Core.State)
	})

	t.Run("an unhealthy core service is degraded, not critical", func(t *testing.T) {
		resetProbe()
		r := Build(ctx, time.Now(), snapshot(pkgstatus.IngestOK), 1, down.URL, client)
		assert.Equal(t, StateDegraded, r.Status)
		assert.Equal(t, "down", r.Core.State)
	})

	t.Run("an unreachable core service is degraded", func(t *testing.T) {
		resetProbe()
		r := Build(ctx, time.Now(), snapshot(pkgstatus.IngestNever), 0, "http://127.0.0.1:1", client)
		assert.Equal(t, StateDegraded, r.Status)
	})

	t.Run("critical wins over degraded and both reasons are listed", func(t *testing.T) {
		resetProbe()
		r := Build(ctx, time.Now(), snapshot(pkgstatus.IngestStale), 1, down.URL, client)
		assert.Equal(t, StateCritical, r.Status)
		assert.Len(t, r.Reasons, 2)
	})

	t.Run("core health is cached for a few seconds", func(t *testing.T) {
		resetProbe()
		hits := 0
		counting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
		defer counting.Close()
		for i := 0; i < 5; i++ {
			Build(ctx, time.Now(), snapshot(pkgstatus.IngestOK), 0, counting.URL, client)
		}
		assert.Equal(t, 1, hits)
	})
}
