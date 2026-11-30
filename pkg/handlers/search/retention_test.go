package search

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/zincsearch/zincsearch/pkg/core"
	"github.com/zincsearch/zincsearch/pkg/meta"
)

func TestPurgeOlderThan(t *testing.T) {
	const name = "TestPurgeOlderThan.index_1"
	index, err := core.NewIndex(name, "", 1)
	assert.NoError(t, err)
	assert.NoError(t, core.StoreIndex(index))
	defer func() { _ = core.DeleteIndex(name) }()

	now := time.Now().UTC()
	put := func(id string, age time.Duration) {
		doc := map[string]interface{}{"@timestamp": now.Add(-age).Format(time.RFC3339), "msg": id}
		assert.NoError(t, index.CreateDocument(id, doc, true))
	}
	put("old1", 10*24*time.Hour)
	put("old2", 8*24*time.Hour)
	put("new1", 2*24*time.Hour)
	put("new2", time.Hour)

	time.Sleep(2 * time.Second) // documents become searchable when the WAL consumer has run

	deleted, failed, err := PurgeOlderThan(name, now.Add(-7*24*time.Hour), 100, 5)
	assert.NoError(t, err)
	assert.Equal(t, 2, deleted)
	assert.Equal(t, 0, failed)

	time.Sleep(2 * time.Second) // the deletes are applied the same way
	resp, err := index.Search(&meta.ZincQuery{Size: 10, Query: &meta.Query{MatchAll: &meta.MatchAllQuery{}}})
	assert.NoError(t, err)
	var left []string
	for _, h := range resp.Hits.Hits {
		left = append(left, h.ID)
	}
	assert.ElementsMatch(t, []string{"new1", "new2"}, left)

	// A missing index is not an error: nothing has been logged yet.
	d, f, err := PurgeOlderThan("TestPurgeOlderThan.absent", now, 100, 5)
	assert.NoError(t, err)
	assert.Zero(t, d+f)
}
