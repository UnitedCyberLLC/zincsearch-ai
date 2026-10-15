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

package zincsearch

import "embed"

// The release feed this build knows about. A newer feed fetched at run time (ZINC_UPDATE_FEED_URL) can only add to it.
//
//go:embed releases/feed.json
var embedReleases embed.FS

// ReleaseFeed returns the embedded release feed.
func ReleaseFeed() ([]byte, error) {
	return embedReleases.ReadFile("releases/feed.json")
}
