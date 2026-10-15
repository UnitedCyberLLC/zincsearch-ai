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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// maxResponse bounds what the client will read from a server.
const maxResponse = 32 << 20

// Conn is everything needed to talk to one server.
type Conn struct {
	Server   string
	Token    string
	CAFile   string
	Insecure bool
	Timeout  time.Duration
}

// Client is a small authenticated HTTP client for the KubeSearch API.
type Client struct {
	conn Conn
	base *url.URL
	hc   *http.Client
}

func NewClient(c Conn) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(c.Server, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fail(ExitUsage, "server %q is not an http(s) URL", c.Server)
	}
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 10 * time.Second}
	if u.Scheme == "https" {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if c.CAFile != "" {
			pem, err := os.ReadFile(c.CAFile)
			if err != nil {
				return nil, fail(ExitUsage, "cannot read CA file: %v", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fail(ExitUsage, "CA file %s has no certificates", c.CAFile)
			}
			cfg.RootCAs = pool
		}
		if c.Insecure {
			cfg.InsecureSkipVerify = true // loud: see warnInsecure
		}
		tr.TLSClientConfig = cfg
	}
	return &Client{conn: c, base: u, hc: &http.Client{Transport: tr, Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Response is a completed request.
type Response struct {
	Status int
	Body   []byte
	Header http.Header
}

// Do sends a request. A non-2xx status is returned as a Response, not an error; transport failures are
// mapped to ExitUnreachable.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body any, extra map[string]string) (*Response, error) {
	u := *c.base
	u.Path = strings.TrimRight(u.Path, "/") + path
	u.RawQuery = query.Encode()
	var rdr io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		rdr, ct = bytes.NewReader(b), "application/json"
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		rdr, ct = bytes.NewReader(raw), "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rdr)
	if err != nil {
		return nil, err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	req.Header.Set("User-Agent", "kubesearch-cli")
	req.Header.Set("X-Requested-With", "KubeSearch")
	if c.conn.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.conn.Token)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, err
		}
		return nil, fail(ExitUnreachable, "cannot reach %s: %s", c.base.Host, shortNetErr(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, fail(ExitUnreachable, "reading response: %v", err)
	}
	if len(data) > maxResponse {
		return nil, fail(ExitError, "response from the server is larger than %d MiB", maxResponse>>20)
	}
	return &Response{Status: resp.StatusCode, Body: data, Header: resp.Header}, nil
}

func shortNetErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return Sanitize(err.Error())
}

// JSON runs a request and decodes a 2xx JSON answer into out; any other status becomes an ExitErr.
func (c *Client) JSON(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	r, err := c.Do(ctx, method, path, query, body, nil)
	if err != nil {
		return err
	}
	if err := statusError(r); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(r.Body, out); err != nil {
		return fail(ExitError, "the server sent something that is not JSON (is %s a KubeSearch server?)", c.base.Host)
	}
	return nil
}

// statusError converts an HTTP error status into a message and exit code. The server's own message is
// sanitized and shortened: it is untrusted text.
func statusError(r *Response) error {
	if r.Status >= 200 && r.Status < 300 {
		return nil
	}
	msg := serverMessage(r.Body)
	switch r.Status {
	case http.StatusUnauthorized:
		return fail(ExitUnauthorized, "not signed in or the token expired (401). Run: kubesearch login%s", suffix(msg))
	case http.StatusForbidden:
		return fail(ExitUnauthorized, "not allowed (403)%s", suffix(msg))
	case http.StatusNotFound:
		return fail(ExitNotFound, "not found (404)%s", suffix(msg))
	case http.StatusServiceUnavailable:
		return fail(ExitUnreachable, "the service is unavailable (503)%s", suffix(msg))
	case http.StatusBadGateway, http.StatusGatewayTimeout:
		return fail(ExitUnreachable, "the server could not reach the core service (%d)%s", r.Status, suffix(msg))
	}
	return fail(ExitError, "the server answered %d%s", r.Status, suffix(msg))
}

func suffix(msg string) string {
	if msg == "" {
		return ""
	}
	return ": " + msg
}

func serverMessage(body []byte) string {
	var m map[string]any
	if json.Unmarshal(body, &m) == nil {
		for _, k := range []string{"error", "detail", "auth", "message"} {
			if s, ok := m[k].(string); ok && s != "" {
				return Truncate(s, 200)
			}
		}
	}
	return ""
}

// warnInsecure is printed on every run that skips certificate verification.
func warnInsecure(w io.Writer) {
	fmt.Fprintln(w, "WARNING: TLS certificate verification is disabled (--insecure). Anyone on the network path can read and change this session.")
}
