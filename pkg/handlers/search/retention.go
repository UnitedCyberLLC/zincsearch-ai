package search

import (
	"context"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/zincsearch/zincsearch/pkg/config"
	"github.com/zincsearch/zincsearch/pkg/core"
	"github.com/zincsearch/zincsearch/pkg/meta"
)

const (
	retentionBatch    = 5000             // documents deleted per search
	retentionMaxBatch = 40               // batches per pass, so one pass cannot run for long
	retentionEvery    = 15 * time.Minute // how often a pass runs
)

// PurgeOlderThan deletes documents of the index whose @timestamp is before the cutoff, in bounded batches.
// It returns how many it deleted. A document it cannot delete is counted in failed and left alone.
func PurgeOlderThan(indexName string, cutoff time.Time, batch, maxBatches int) (deleted, failed int, err error) {
	index, ok := core.GetIndex(indexName)
	if !ok {
		return 0, 0, nil // nothing to purge until the first log line creates the index
	}
	q := &meta.ZincQuery{
		Size: batch,
		Query: &meta.Query{Range: map[string]*meta.RangeQuery{
			"@timestamp": {LT: cutoff.UTC().Format(time.RFC3339)},
		}},
	}
	// Deletes reach the index asynchronously (through the WAL), so the next search can still return documents this
	// pass has already deleted. Remember them, and stop when a batch holds nothing new: the next pass picks up there.
	seen := make(map[string]struct{})
	for i := 0; i < maxBatches; i++ {
		resp, err := index.Search(q)
		if err != nil {
			return deleted, failed, err
		}
		fresh := 0
		for _, hit := range resp.Hits.Hits {
			if _, done := seen[hit.ID]; done {
				continue
			}
			seen[hit.ID] = struct{}{}
			fresh++
			if err := index.DeleteDocument(hit.ID); err != nil {
				failed++
			} else {
				deleted++
			}
		}
		if fresh == 0 {
			break
		}
	}
	return deleted, failed, nil
}

// StartRetention runs the log retention loop until ctx ends. It does nothing when retention is off (0 days).
func StartRetention(ctx context.Context) {
	days := config.Global.LogRetentionDays
	if days <= 0 {
		return
	}
	indexName := config.Global.LogRetentionIndex
	log.Info().Str("index", indexName).Int("days", days).Msg("log retention enabled")
	go func() {
		t := time.NewTicker(retentionEvery)
		defer t.Stop()
		for {
			cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
			deleted, failed, err := PurgeOlderThan(indexName, cutoff, retentionBatch, retentionMaxBatch)
			if err != nil {
				log.Error().Err(err).Str("index", indexName).Msg("log retention pass")
			} else if deleted > 0 || failed > 0 {
				log.Info().Str("index", indexName).Int("deleted", deleted).Int("failed", failed).Str("older_than", cutoff.Format(time.RFC3339)).Msg("log retention pass")
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}
