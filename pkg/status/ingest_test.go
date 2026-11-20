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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func fakeClock(start time.Time) (*Tracker, *time.Time) {
	now := start
	t := NewTracker()
	t.now = func() time.Time { return now }
	return t, &now
}

func TestTracker(t *testing.T) {
	start := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)

	t.Run("a fresh server has not seen data and is not stale", func(t *testing.T) {
		tr, _ := fakeClock(start)
		s := tr.Snapshot(15 * time.Minute)
		assert.Equal(t, IngestNever, s.State)
		assert.Nil(t, s.LastEventAt)
		assert.Empty(t, s.Indexes)
	})

	t.Run("recent writes are ok and counted per index", func(t *testing.T) {
		tr, now := fakeClock(start)
		tr.Record("k8s-logs")
		tr.Record("k8s-logs")
		*now = start.Add(5 * time.Minute)
		tr.Record("security-trivy")
		s := tr.Snapshot(15 * time.Minute)
		assert.Equal(t, IngestOK, s.State)
		assert.Equal(t, uint64(3), s.TotalAccept)
		assert.Equal(t, int64(0), *s.AgeSeconds)
		assert.Equal(t, []string{"k8s-logs", "security-trivy"}, []string{s.Indexes[0].Name, s.Indexes[1].Name})
		assert.Equal(t, uint64(2), s.Indexes[0].Accepted)
	})

	t.Run("silence longer than the threshold is a data dropout", func(t *testing.T) {
		tr, now := fakeClock(start)
		tr.Record("k8s-logs")
		*now = start.Add(15 * time.Minute)
		assert.Equal(t, IngestOK, tr.Snapshot(15*time.Minute).State)
		*now = start.Add(15*time.Minute + time.Second)
		s := tr.Snapshot(15 * time.Minute)
		assert.Equal(t, IngestStale, s.State)
		assert.Equal(t, int64(901), *s.AgeSeconds)
	})

	t.Run("a zero threshold disables stale detection", func(t *testing.T) {
		tr, now := fakeClock(start)
		tr.Record("k8s-logs")
		*now = start.Add(48 * time.Hour)
		assert.Equal(t, IngestOK, tr.Snapshot(0).State)
	})

	t.Run("a new write clears a dropout", func(t *testing.T) {
		tr, now := fakeClock(start)
		tr.Record("k8s-logs")
		*now = start.Add(time.Hour)
		assert.Equal(t, IngestStale, tr.Snapshot(15*time.Minute).State)
		tr.Record("k8s-logs")
		assert.Equal(t, IngestOK, tr.Snapshot(15*time.Minute).State)
	})
}

func TestTrackerSeries(t *testing.T) {
	start := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	tr, now := fakeClock(start)

	s := tr.Snapshot(0)
	assert.Equal(t, int64(300), s.SeriesBucketS)
	assert.Equal(t, make([]uint64, 12), s.Series, "a fresh tracker reads zero in every bucket")

	tr.Record("a")
	tr.Record("a")
	*now = start.Add(10 * time.Minute)
	tr.Record("b")
	s = tr.Snapshot(0)
	assert.Len(t, s.Series, 12)
	assert.Equal(t, uint64(1), s.Series[11], "the current bucket")
	assert.Equal(t, uint64(2), s.Series[9], "two buckets earlier")
	assert.Equal(t, uint64(3), s.TotalAccept)

	*now = start.Add(2 * time.Hour)
	s = tr.Snapshot(0)
	assert.Equal(t, make([]uint64, 12), s.Series, "writes older than the window drop out of the series")
	assert.Equal(t, uint64(3), s.TotalAccept, "the running total keeps them")
}
