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

// The signed bill of materials is embedded so a running server can always
// answer "what is in you" (CISA SBOM minimum elements: Distribution and Delivery).
//
//go:embed ai-bom/kubesearch-ai.cdx.json ai-bom/kubesearch-ai.cdx.json.sig ai-bom/cosign.pub
var embedSBOM embed.FS

// SBOMFile returns one of the embedded SBOM artifacts by its file name.
func SBOMFile(name string) ([]byte, error) {
	return embedSBOM.ReadFile("ai-bom/" + name)
}
