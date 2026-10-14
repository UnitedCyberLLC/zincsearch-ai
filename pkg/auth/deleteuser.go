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

package auth

import (
	"strings"

	"github.com/zincsearch/zincsearch/pkg/metadata"
)

func DeleteUser(id string) error {
	id = strings.ToLower(id)
	if err := metadata.User.Delete(id); err != nil {
		return err
	}
	// Authentication reads the in-memory cache, so the user must leave it too,
	// otherwise a deleted user could keep logging in until the next restart.
	ZINC_CACHED_USERS.Delete(id)
	ZINC_SESSIONS.DestroyUser(id)
	return DeleteUserTokens(id)
}
