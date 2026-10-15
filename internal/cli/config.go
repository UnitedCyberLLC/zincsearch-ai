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

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zalando/go-keyring"
)

const keyringService = "kubesearch-ai"

// Context names a server. Credentials are never stored here: the config file holds only the URL and the
// TLS settings, and the API token lives in the operating system keyring.
type Context struct {
	Server   string `json:"server"`
	CAFile   string `json:"ca_file,omitempty"`
	Insecure bool   `json:"insecure,omitempty"`
	User     string `json:"user,omitempty"`
}

type Config struct {
	Current  string             `json:"current,omitempty"`
	Contexts map[string]Context `json:"contexts"`
}

func configPath(dir string) string { return filepath.Join(dir, "config.json") }

func LoadConfig(dir string) (*Config, error) {
	c := &Config{Contexts: map[string]Context{}}
	data, err := os.ReadFile(configPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("%s is not valid: %w", configPath(dir), err)
	}
	if c.Contexts == nil {
		c.Contexts = map[string]Context{}
	}
	return c, nil
}

func (c *Config) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := configPath(dir) + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, configPath(dir))
}

func (c *Config) Names() []string {
	names := make([]string, 0, len(c.Contexts))
	for n := range c.Contexts {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// contextName turns a server URL into a default context name.
func contextName(server string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(server, "https://"), "http://")
	s = strings.NewReplacer("/", "-", ":", "-").Replace(strings.Trim(s, "/"))
	if s == "" {
		return "default"
	}
	return s
}

// Keyring stores API tokens. The real one is the OS keyring; tests use a map.
type Keyring interface {
	Get(context string) (string, error)
	Set(context, token string) error
	Delete(context string) error
}

var errNoSecret = errors.New("no stored token")

type osKeyring struct{}

func (osKeyring) Get(ctx string) (string, error) {
	v, err := keyring.Get(keyringService, ctx)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", errNoSecret
	}
	return v, err
}
func (osKeyring) Set(ctx, token string) error { return keyring.Set(keyringService, ctx, token) }
func (osKeyring) Delete(ctx string) error {
	err := keyring.Delete(keyringService, ctx)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

// MemoryKeyring is an in-memory Keyring for tests.
type MemoryKeyring struct {
	M       map[string]string
	FailSet bool
}

func (k *MemoryKeyring) Get(ctx string) (string, error) {
	if v, ok := k.M[ctx]; ok {
		return v, nil
	}
	return "", errNoSecret
}
func (k *MemoryKeyring) Set(ctx, token string) error {
	if k.FailSet {
		return errors.New("keyring unavailable")
	}
	if k.M == nil {
		k.M = map[string]string{}
	}
	k.M[ctx] = token
	return nil
}
func (k *MemoryKeyring) Delete(ctx string) error { delete(k.M, ctx); return nil }
