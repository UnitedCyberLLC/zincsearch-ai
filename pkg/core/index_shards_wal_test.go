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

package core

import (
	"fmt"
	"testing"
	"time"

	blugeindex "github.com/blugelabs/bluge/index"
	"github.com/stretchr/testify/assert"
	"github.com/zincsearch/zincsearch/pkg/config"
	"github.com/zincsearch/zincsearch/pkg/meta"
)

func Test_walMergeDocs_WriteTo(t *testing.T) {
	testData := []map[string]interface{}{
		{
			meta.IDFieldName:     "1",
			meta.ActionFieldName: meta.ActionTypeInsert,
			meta.ShardFieldName:  float64(0),
			meta.TimeFieldName:   float64(time.Now().Unix()),
			"name":               "test",
			"age":                float64(10),
		}, {
			meta.IDFieldName:     "2",
			meta.ActionFieldName: meta.ActionTypeInsert,
			meta.ShardFieldName:  float64(0),
			meta.TimeFieldName:   float64(time.Now().Unix()),
			"name":               "test",
			"age":                float64(10),
		},
	}

	var index *Index
	var shard *IndexShard
	var err error
	docs := make(walMergeDocs)
	t.Run("prepare", func(t *testing.T) {
		for _, d := range testData {
			docs.AddDocument(d)
		}

		index, err = NewIndex("Test_walMergeDocs_WriteTo.index_1", "", 2)
		assert.NoError(t, err)
		assert.NotNil(t, index)

		shard = index.GetShardByDocID("1")
		assert.NotNil(t, shard)

		mappings := meta.NewMappings()
		mappings.SetProperty("name", meta.NewProperty("text"))
		mappings.SetProperty("age", meta.NewProperty("numeric"))
		err = index.SetMappings(mappings)
		assert.NoError(t, err)

		err = StoreIndex(index)
		assert.NoError(t, err)
	})

	t.Run("writeTo", func(t *testing.T) {
		batch := blugeindex.NewBatch()
		err := docs.WriteTo(shard, batch, false)
		assert.NoError(t, err)
	})

	t.Run("rollback", func(t *testing.T) {
		batch := blugeindex.NewBatch()
		err := docs.WriteTo(shard, batch, true)
		assert.NoError(t, err)
	})

	t.Run("Cleanup", func(t *testing.T) {
		err := DeleteIndex("Test_walMergeDocs_WriteTo.index_1")
		assert.NoError(t, err)
	})
}

// An empty WAL entry (a gap in a segment) used to make ConsumeWAL fail on every pass, so the shard never indexed
// anything written after it.
func Test_ConsumeWAL_skipsEmptyEntries(t *testing.T) {
	const name = "Test_ConsumeWAL_skipsEmptyEntries.index_1"
	index, err := NewIndex(name, "", 1)
	assert.NoError(t, err)
	mappings := meta.NewMappings()
	mappings.SetProperty("name", meta.NewProperty("text"))
	assert.NoError(t, index.SetMappings(mappings))
	assert.NoError(t, StoreIndex(index))
	defer func() { assert.NoError(t, DeleteIndex(name)) }()

	shard := index.GetShardByDocID("1")
	assert.NotNil(t, shard)
	assert.NoError(t, shard.OpenWAL())

	doc := func(id string) []byte {
		return []byte(`{"@_action":"insert","@_id":"` + id + `","@_shard":0,"@_timestamp":` +
			"1700000000000000000" + `,"@_source":{"name":"x"},"name":"x"}`)
	}
	assert.NoError(t, shard.wal.Write(doc("a")))
	assert.NoError(t, shard.wal.Write([]byte{}))
	assert.NoError(t, shard.wal.Write([]byte{}))
	assert.NoError(t, shard.wal.Write(doc("b")))

	assert.True(t, shard.ConsumeWAL(), "an empty entry must not stop consumption")
	end, err := shard.wal.LastIndex()
	assert.NoError(t, err)
	_, committed, err := shard.readRedoLog(RedoActionWrite)
	assert.NoError(t, err)
	assert.Equal(t, end, committed, "every entry up to the last, including the empty ones, is committed")
}

func Test_olderThanRetention(t *testing.T) {
	old := config.Global.LogRetentionDays
	oldIdx := config.Global.LogRetentionIndex
	defer func() { config.Global.LogRetentionDays, config.Global.LogRetentionIndex = old, oldIdx }()
	config.Global.LogRetentionIndex = "k8s-logs"
	ns := func(age time.Duration) map[string]interface{} {
		return map[string]interface{}{meta.TimeFieldName: float64(time.Now().Add(-age).UnixNano())}
	}

	config.Global.LogRetentionDays = 0
	assert.False(t, olderThanRetention("k8s-logs", ns(30*24*time.Hour)), "retention off keeps everything")

	config.Global.LogRetentionDays = 7
	assert.True(t, olderThanRetention("k8s-logs", ns(8*24*time.Hour)))
	assert.False(t, olderThanRetention("k8s-logs", ns(6*24*time.Hour)))
	assert.False(t, olderThanRetention("security-findings", ns(30*24*time.Hour)), "other indexes are never trimmed")
	assert.False(t, olderThanRetention("k8s-logs", map[string]interface{}{"msg": "no timestamp"}), "no readable time: keep")
}

// With retention on, old entries are committed past without being indexed, so a backlog older than the retention
// period costs nothing and the recent entries behind it become searchable.
func Test_ConsumeWAL_dropsEntriesOlderThanRetention(t *testing.T) {
	const name = "Test_ConsumeWAL_dropsOld.index_1"
	old, oldIdx := config.Global.LogRetentionDays, config.Global.LogRetentionIndex
	config.Global.LogRetentionDays, config.Global.LogRetentionIndex = 7, name
	defer func() { config.Global.LogRetentionDays, config.Global.LogRetentionIndex = old, oldIdx }()

	index, err := NewIndex(name, "", 1)
	assert.NoError(t, err)
	mappings := meta.NewMappings()
	mappings.SetProperty("name", meta.NewProperty("text"))
	assert.NoError(t, index.SetMappings(mappings))
	assert.NoError(t, StoreIndex(index))
	defer func() { assert.NoError(t, DeleteIndex(name)) }()
	shard := index.GetShardByDocID("1")
	assert.NoError(t, shard.OpenWAL())

	entry := func(id string, age time.Duration) []byte {
		return []byte(fmt.Sprintf(`{"@_action":"insert","@_id":%q,"@_shard":0,"@timestamp":%d,"@_source":{"name":"x"},"name":"x"}`,
			id, time.Now().Add(-age).UnixNano()))
	}
	assert.NoError(t, shard.wal.Write(entry("old", 10*24*time.Hour)))
	assert.NoError(t, shard.wal.Write(entry("new", time.Hour)))

	assert.True(t, shard.ConsumeWAL())
	end, _ := shard.wal.LastIndex()
	_, committed, err := shard.readRedoLog(RedoActionWrite)
	assert.NoError(t, err)
	assert.Equal(t, end, committed, "both entries are committed, the old one without being indexed")

	time.Sleep(time.Second)
	resp, err := index.Search(&meta.ZincQuery{Size: 10, Query: &meta.Query{MatchAll: &meta.MatchAllQuery{}}})
	assert.NoError(t, err)
	var ids []string
	for _, h := range resp.Hits.Hits {
		ids = append(ids, h.ID)
	}
	assert.Equal(t, []string{"new"}, ids)
}
