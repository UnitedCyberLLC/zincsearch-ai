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

package metadata

import (
	"github.com/zincsearch/zincsearch/pkg/meta"
	"github.com/zincsearch/zincsearch/pkg/zutils/json"
)

type token struct{}

var Token = new(token)

func (t *token) List(offset, limit int) ([]*meta.APIToken, error) {
	data, err := db.List(t.key(""), offset, limit)
	if err != nil {
		return nil, err
	}
	out := make([]*meta.APIToken, 0, len(data))
	for _, d := range data {
		tok := new(meta.APIToken)
		if err := json.Unmarshal(d, tok); err != nil {
			return nil, err
		}
		out = append(out, tok)
	}
	return out, nil
}

func (t *token) Get(id string) (*meta.APIToken, error) {
	data, err := db.Get(t.key(id))
	if err != nil {
		return nil, err
	}
	tok := new(meta.APIToken)
	err = json.Unmarshal(data, tok)
	return tok, err
}

func (t *token) Set(id string, val meta.APIToken) error {
	data, err := json.Marshal(val)
	if err != nil {
		return err
	}
	return db.Set(t.key(id), data)
}

func (t *token) Delete(id string) error {
	return db.Delete(t.key(id))
}

func (t *token) key(id string) string {
	return "/token/" + id
}
