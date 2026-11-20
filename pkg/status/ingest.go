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

// Package status tracks what the server can tell an operator about itself:
// whether data is still arriving and how long ago it last did.
package status

import (
	"sort"
	"sync"
	"time"
)

// IngestState is what the tracker concludes about the incoming data stream.
type IngestState string

const (
	// IngestNever means nothing has been accepted since the process started.
	// It is not a fault: a fresh server has not received anything yet.
	IngestNever IngestState = "never"
	IngestOK    IngestState = "ok"
	// IngestStale means writes arrived before but have stopped (data dropout).
	IngestStale IngestState = "stale"
)

type indexStat struct {
	last     time.Time
	accepted uint64
}

// IndexIngest is one index's write activity since start.
type IndexIngest struct {
	Name        string    `json:"name"`
	LastWriteAt time.Time `json:"last_write_at"`
	Accepted    uint64    `json:"accepted"`
}

// IngestSnapshot is the tracker's state at a point in time.
type IngestSnapshot struct {
	State       IngestState   `json:"state"`
	LastEventAt *time.Time    `json:"last_event_at,omitempty"`
	AgeSeconds  *int64        `json:"age_seconds,omitempty"`
	StaleAfterS int64         `json:"stale_after_seconds"`
	TotalAccept uint64        `json:"accepted_since_start"`
	Indexes     []IndexIngest `json:"indexes"`
	// Series is the accepted writes in each of the last SeriesSlots buckets of SeriesBucketS seconds, oldest first,
	// ending with the current bucket. It counts from the process start, so a bucket before the start reads 0.
	Series        []uint64 `json:"series"`
	SeriesBucketS int64    `json:"series_bucket_seconds"`
}

const (
	seriesBucket = 5 * time.Minute
	seriesSlots  = 12
)

// Tracker records successful writes. The zero value is not usable; use NewTracker.
type Tracker struct {
	mu      sync.Mutex
	now     func() time.Time
	indexes map[string]*indexStat
	total   uint64
	last    time.Time
	slots   map[int64]uint64 // accepted writes per seriesBucket, keyed by unix time / bucket; old buckets are dropped
}

func NewTracker() *Tracker {
	return &Tracker{now: time.Now, indexes: map[string]*indexStat{}, slots: map[int64]uint64{}}
}

// Ingest is the process-wide tracker that core.Index feeds.
var Ingest = NewTracker()

// Record notes one accepted write to the named index.
func (t *Tracker) Record(index string) {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.indexes[index]
	if st == nil {
		st = &indexStat{}
		t.indexes[index] = st
	}
	st.last = now
	st.accepted++
	t.total++
	t.last = now
	slot := now.Unix() / int64(seriesBucket/time.Second)
	t.slots[slot]++
	for k := range t.slots {
		if k <= slot-seriesSlots {
			delete(t.slots, k)
		}
	}
}

// Snapshot summarises activity. staleAfter <= 0 disables stale detection.
func (t *Tracker) Snapshot(staleAfter time.Duration) IngestSnapshot {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	snap := IngestSnapshot{State: IngestNever, StaleAfterS: int64(staleAfter / time.Second), TotalAccept: t.total, Indexes: []IndexIngest{}, SeriesBucketS: int64(seriesBucket / time.Second)}
	cur := now.Unix() / snap.SeriesBucketS
	snap.Series = make([]uint64, seriesSlots)
	for i := range snap.Series {
		snap.Series[i] = t.slots[cur-int64(seriesSlots-1-i)]
	}
	if t.total == 0 {
		return snap
	}
	last := t.last
	age := int64(now.Sub(last) / time.Second)
	snap.LastEventAt, snap.AgeSeconds = &last, &age
	snap.State = IngestOK
	if staleAfter > 0 && now.Sub(last) > staleAfter {
		snap.State = IngestStale
	}
	for name, st := range t.indexes {
		snap.Indexes = append(snap.Indexes, IndexIngest{Name: name, LastWriteAt: st.last, Accepted: st.accepted})
	}
	sort.Slice(snap.Indexes, func(i, j int) bool { return snap.Indexes[i].Name < snap.Indexes[j].Name })
	return snap
}
