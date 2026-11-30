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

package config

import (
	"os"
	"path"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/blugelabs/ice/compress"
	"github.com/docker/go-units"
	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

type config struct {
	GinMode                   string        `env:"GIN_MODE"`
	ServerPort                string        `env:"ZINC_SERVER_PORT,default=4080"`
	ServerAddress             string        `env:"ZINC_SERVER_ADDRESS"`
	ServerTLSCertificateFile  string        `env:"ZINC_SERVER_TLS_CERTIFICATE_FILE"`
	ServerTLSKeyFile          string        `env:"ZINC_SERVER_TLS_KEY_FILE"`
	ServerMode                string        `env:"ZINC_SERVER_MODE,default=node"`
	NodeID                    int           `env:"ZINC_NODE_ID,default=1"`
	DataPath                  string        `env:"ZINC_DATA_PATH,default=./data"`
	MetadataStorage           string        `env:"ZINC_METADATA_STORAGE,default=bolt"`
	IceCompressor             string        `env:"ZINC_ICE_COMPRESSOR,default=zstd"`
	SentryEnable              bool          `env:"ZINC_SENTRY,default=false"`
	SentryDSN                 string        `env:"ZINC_SENTRY_DSN,default="`
	ProfilerEnable            bool          `env:"ZINC_PROFILER,default=false"`
	ProfilerServer            string        `env:"ZINC_PROFILER_SERVER,default="`
	ProfilerAPIKey            string        `env:"ZINC_PROFILER_API_KEY,default="`
	ProfilerFriendlyProfileID string        `env:"ZINC_PROFILER_FRIENDLY_PROFILE_ID"`
	TelemetryEnable           bool          `env:"ZINC_TELEMETRY,default=false"`
	PrometheusEnable          bool          `env:"ZINC_PROMETHEUS_ENABLE,default=false"`
	EnableTextKeywordMapping  bool          `env:"ZINC_ENABLE_TEXT_KEYWORD_MAPPING,default=false"`
	BatchSize                 int           `env:"ZINC_BATCH_SIZE,default=1024"`
	LogRetentionDays          int           `env:"ZINC_LOG_RETENTION_DAYS,default=0"`         // delete documents older than this many days from the retention index; 0 keeps everything
	LogRetentionIndex         string        `env:"ZINC_LOG_RETENTION_INDEX,default=k8s-logs"` // the index the retention loop trims
	MaxResults                int           `env:"ZINC_MAX_RESULTS,default=10000"`
	AggregationTermsSize      int           `env:"ZINC_AGGREGATION_TERMS_SIZE,default=1000"`
	MaxDocumentSize           int           `env:"ZINC_MAX_DOCUMENT_SIZE,default=1m"`      // Max size for a single document . Default = 1 MB = 1024 * 1024
	WalSyncInterval           time.Duration `env:"ZINC_WAL_SYNC_INTERVAL,default=1s"`      // sync wal to disk, 1s, 10ms
	WalRedoLogNoSync          bool          `env:"ZINC_WAL_REDOLOG_NO_SYNC,default=false"` // control sync after every write
	ZincSwaggerEnable         bool          `env:"ZINC_SWAGGER_ENABLE,default=true"`
	SessionTTL                time.Duration `env:"ZINC_SESSION_TTL,default=12h"`         // lifetime of a console login session
	TokenMaxTTL               time.Duration `env:"ZINC_TOKEN_MAX_TTL,default=8760h"`     // longest lifetime an API token may be given (1 year)
	TokenDefaultTTL           time.Duration `env:"ZINC_TOKEN_DEFAULT_TTL,default=2160h"` // lifetime when none is requested (90 days)
	IngestStaleAfter          time.Duration `env:"ZINC_INGEST_STALE_AFTER,default=15m"`  // no accepted write for this long is reported as data dropout; 0 disables
	CoreURL                   string        `env:"ZINC_CORE_URL,default="`               // base URL of the KubeSearch core service; empty disables /api/v1
	CoreSharedSecret          string        `env:"ZINC_CORE_SHARED_SECRET,default="`     // HMAC key shared with the core service; required when ZINC_CORE_URL is set
	// UpdateFeedURL is an https release feed (feed.json, with feed.json.sig beside it). Empty: no outbound update check.
	UpdateFeedURL string `env:"ZINC_UPDATE_FEED_URL"`
	// UpdatePubKeyFile is the PEM public key that signs the feed. Empty: the key that signs the bill of materials.
	UpdatePubKeyFile string `env:"ZINC_UPDATE_PUBKEY_FILE"`
	LogLevel         string `env:"ZINC_LOG_LEVEL,default=info"`
	Cluster          cluster
	Shard            shard
	Etcd             etcd
	Plugin           plugin
}

type cluster struct {
	Name string `env:"ZINC_CLUSTER_NAME,default=ZincCluster"`
}

type shard struct {
	// control goroutine number for read
	GoroutineNum int `env:"ZINC_SHARD_GOROUTINE_NUM,default=3"`
	// DefaultNum is the default number of shards.
	Num int64 `env:"ZINC_SHARD_NUM,default=3"`
	// MaxSize is the maximum size limit for one shard, or will create a new shard.
	MaxSize uint64 `env:"ZINC_SHARD_MAX_SIZE,default=1073741824"`
}

type etcd struct {
	Endpoints []string `env:"ZINC_ETCD_ENDPOINTS"`
	Prefix    string   `env:"ZINC_ETCD_PREFIX,default=/zinc"`
	Username  string   `env:"ZINC_ETCD_USERNAME"`
	Password  string   `env:"ZINC_ETCD_PASSWORD"`
}

type plugin struct {
	ES  elasticsearch
	GSE gse
}

type elasticsearch struct {
	Version string `env:"ZINC_PLUGIN_ES_VERSION"`
}

type gse struct {
	Enable     bool   `env:"ZINC_PLUGIN_GSE_ENABLE,default=false"`
	EnableStop bool   `env:"ZINC_PLUGIN_GSE_ENABLE_STOP,default=true"`
	EnableHMM  bool   `env:"ZINC_PLUGIN_GSE_ENABLE_HMM,default=true"`
	DictEmbed  string `env:"ZINC_PLUGIN_GSE_DICT_EMBED,default=small"`
	DictPath   string `env:"ZINC_PLUGIN_GSE_DICT_PATH,default=./plugins/gse/dict"`
}

var Global = new(config)

func init() {
	err := godotenv.Load()
	if err != nil {
		log.Print(err.Error())
	}
	loadConfig(reflect.ValueOf(Global).Elem())

	// set the log level
	logLevel, logLevelErr := zerolog.ParseLevel(Global.LogLevel)
	if logLevelErr != nil {
		log.Error().Err(logLevelErr).Msg("ZINC_LOG_LEVEL is not valid")
	}
	zerolog.SetGlobalLevel(logLevel)

	// configure gin
	if Global.GinMode == "release" {
		gin.SetMode(gin.ReleaseMode)
	}

	// check data path
	testPath := path.Join(Global.DataPath, "_test_")
	if err := os.MkdirAll(testPath, 0o755); err != nil {
		log.Fatal().Err(err).Msg("ZINC_DATA_PATH is not writable")
	}
	if err := os.Remove(testPath); err != nil {
		log.Fatal().Err(err).Msg("ZINC_DATA_PATH is not writable")
	}

	// configure ice compress algorithm
	switch strings.ToUpper(Global.IceCompressor) {
	case "SNAPPY":
		compress.Algorithm = compress.SNAPPY
	case "S2":
		compress.Algorithm = compress.S2
	case "ZSTD":
		compress.Algorithm = compress.ZSTD
	}
}

func loadConfig(rv reflect.Value) {
	rt := rv.Type()
	for i := 0; i < rt.NumField(); i++ {
		fv := rv.Field(i)
		ft := rt.Field(i)
		if ft.Type.Kind() == reflect.Struct {
			loadConfig(fv)
			continue
		}
		if ft.Tag.Get("env") != "" {
			tag := ft.Tag.Get("env")
			setField(fv, tag)
		}
	}
}

func setField(field reflect.Value, tag string) {
	if tag == "" {
		return
	}
	tagColumn := strings.Split(tag, ",")
	v := os.Getenv(tagColumn[0])
	if v == "" {
		if len(tagColumn) > 1 {
			tv := strings.Join(tagColumn[1:], ",")
			if strings.HasPrefix(tv, "default=") {
				v = tv[8:]
			}
		}
	}
	if v == "" {
		return
	}
	switch field.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		_, ok := field.Interface().(time.Duration)
		var (
			vi  int64
			err error
		)
		switch ok {
		case true:
			d, e := time.ParseDuration(v)
			if e != nil && strings.Contains(e.Error(), "time: missing unit in duration") {
				vi, err = strconv.ParseInt(v, 10, 64)
			} else {
				vi, err = int64(d), e
			}

		default:
			vi, err = units.FromHumanSize(v)
		}
		if err != nil {
			log.Fatal().Err(err).Msgf("env %s is not int", tag)
		}

		field.SetInt(int64(vi))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		vi, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			log.Fatal().Err(err).Msgf("env %s is not uint", tag)
		}
		field.SetUint(uint64(vi))
	case reflect.Bool:
		vi, err := strconv.ParseBool(v)
		if err != nil {
			log.Fatal().Err(err).Msgf("env %s is not bool", tag)
		}
		field.SetBool(vi)
	case reflect.String:
		field.SetString(v)
	case reflect.Slice:
		vs := strings.Split(v, ",")
		field.Set(reflect.ValueOf(vs))
		field.SetLen(len(vs))
	}
}
