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
	"context"
	"os"
	"path/filepath"

	"github.com/rs/zerolog/log"

	"github.com/zincsearch/zincsearch"
	"github.com/zincsearch/zincsearch/pkg/config"
	abouthandler "github.com/zincsearch/zincsearch/pkg/handlers/about"
	"github.com/zincsearch/zincsearch/pkg/meta"
	"github.com/zincsearch/zincsearch/pkg/update"
)

// initUpdates prepares the update checker. With no ZINC_UPDATE_FEED_URL nothing leaves this server: the version is
// compared with the releases built into this binary only.
func initUpdates() {
	raw, err := zincsearch.ReleaseFeed()
	if err != nil {
		log.Error().Err(err).Msg("updates: no embedded release feed")
		return
	}
	baseline, err := update.ParseFeed(raw)
	if err != nil {
		log.Error().Err(err).Msg("updates: the embedded release feed is invalid")
		return
	}
	pub, _ := zincsearch.SBOMFile("cosign.pub")
	if f := config.Global.UpdatePubKeyFile; f != "" {
		if b, err := os.ReadFile(f); err == nil {
			pub = b
		} else {
			log.Error().Msg("updates: the feed public key file cannot be read; remote feeds will not verify")
			pub = nil
		}
	}
	c := update.NewChecker(meta.Version, baseline, config.Global.UpdateFeedURL, pub, filepath.Join(config.Global.DataPath, "kubesearch-updates.json"))
	abouthandler.Checker = c
	if config.Global.UpdateFeedURL != "" {
		go c.Run(context.Background())
	}
}
