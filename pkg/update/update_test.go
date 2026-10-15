package update

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const feedJSON = `{"product":"kubesearch-ai","minimum_supported":"0.2.0","releases":[
 {"version":"0.1.0","date":"2026-10-15","title":"first","notes":["a"]},
 {"version":"0.2.0","date":"2026-11-01","title":"second","notes":["b","c"]},
 {"version":"0.2.1","date":"2026-11-20","title":"fix","notes":["d"],"security":{"severity":"high","cves":["CVE-2026-12345"],"summary":"Fixes a path traversal."}}]}`

func TestVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{{"0.1.0", "0.1.0", 0}, {"v0.1.0", "0.1.0", 0}, {"0.1.0", "0.2.0", -1}, {"1.0.0", "0.9.9", 1}, {"0.1.0-rc1", "0.1.0", -1}, {"0.1.0-rc2", "0.1.0-rc1", 1}, {"0.10.0", "0.9.0", 1}, {"0.1.0+build5", "0.1.0", 0}}
	for _, c := range cases {
		a, ok1 := ParseVersion(c.a)
		b, ok2 := ParseVersion(c.b)
		require.True(t, ok1 && ok2, c.a+" "+c.b)
		assert.Equal(t, c.want, a.Compare(b), c.a+" vs "+c.b)
	}
	for _, bad := range []string{"", "1.2", "a.b.c", "1.2.3.4", "v0.0.0-dirty-abc", "1.-2.3", "99999999999.0.0"} {
		if bad == "v0.0.0-dirty-abc" {
			continue // a pre-release tag is allowed
		}
		_, ok := ParseVersion(bad)
		assert.False(t, ok, bad)
	}
}

func TestParseFeedRejectsAnythingUnexpected(t *testing.T) {
	_, err := ParseFeed([]byte(feedJSON))
	require.NoError(t, err)
	bad := map[string]string{
		"other product": `{"product":"x","minimum_supported":"0.1.0","releases":[{"version":"0.1.0","date":"d","title":"t","notes":[]}]}`,
		"unknown field": `{"product":"kubesearch-ai","minimum_supported":"0.1.0","releases":[{"version":"0.1.0","date":"d","title":"t","notes":[],"script":"x"}]}`,
		"bad version":   `{"product":"kubesearch-ai","minimum_supported":"0.1.0","releases":[{"version":"latest","date":"d","title":"t","notes":[]}]}`,
		"repeat":        `{"product":"kubesearch-ai","minimum_supported":"0.1.0","releases":[{"version":"0.1.0","date":"d","title":"t","notes":[]},{"version":"v0.1.0","date":"d","title":"t","notes":[]}]}`,
		"bad severity":  `{"product":"kubesearch-ai","minimum_supported":"0.1.0","releases":[{"version":"0.1.0","date":"d","title":"t","notes":[],"security":{"severity":"urgent","cves":["CVE-2026-1234"]}}]}`,
		"not a cve":     `{"product":"kubesearch-ai","minimum_supported":"0.1.0","releases":[{"version":"0.1.0","date":"d","title":"t","notes":[],"security":{"severity":"high","cves":["<script>"]}}]}`,
		"no releases":   `{"product":"kubesearch-ai","minimum_supported":"0.1.0","releases":[]}`,
		"bad minimum":   `{"product":"kubesearch-ai","minimum_supported":"soon","releases":[{"version":"0.1.0","date":"d","title":"t","notes":[]}]}`,
		"not json":      `<html>`,
	}
	for name, doc := range bad {
		_, err := ParseFeed([]byte(doc))
		assert.Error(t, err, name)
	}
}

func TestEvaluateStates(t *testing.T) {
	f, err := ParseFeed([]byte(feedJSON))
	require.NoError(t, err)
	assert.Equal(t, "0.2.1", f.Releases[0].Version, "newest first")

	sec := Evaluate("0.1.0", f)
	assert.Equal(t, StateSecurity, sec.State, "a newer release fixes CVEs: security wins over update_required")
	assert.True(t, sec.Security.Required)
	assert.Equal(t, []string{"CVE-2026-12345"}, sec.Security.CVEs)
	assert.Equal(t, "high", sec.Security.Severity)
	assert.Len(t, sec.Newer, 2)

	assert.Equal(t, StateSecurity, Evaluate("0.2.0", f).State, "supported, but 0.2.1 fixes a CVE")
	assert.Equal(t, StateUpToDate, Evaluate("0.2.1", f).State)
	// the same feed but the newest release carries no security block
	f2, _ := ParseFeed([]byte(`{"product":"kubesearch-ai","minimum_supported":"0.2.0","releases":[{"version":"0.1.0","date":"d","title":"t","notes":[]},{"version":"0.2.0","date":"d","title":"t","notes":[]}]}`))
	assert.Equal(t, StateRequired, Evaluate("0.1.0", f2).State, "below the minimum supported version")
	assert.Equal(t, StateUpToDate, Evaluate("0.2.0", f2).State)
	f3, _ := ParseFeed([]byte(`{"product":"kubesearch-ai","minimum_supported":"0.1.0","releases":[{"version":"0.1.0","date":"d","title":"t","notes":[]},{"version":"0.1.1","date":"d","title":"t","notes":[]}]}`))
	assert.Equal(t, StateAvailable, Evaluate("0.1.0", f3).State, "a newer release, no CVEs, still supported")
	assert.Equal(t, StateUpToDate, Evaluate("0.3.0", f2).State, "ahead of the feed is not an update")
	assert.Equal(t, StateUnknownVersion, Evaluate("dev", f2).State)
}

func TestMergeKeepsTheStricterMinimumAndTheNewerEntry(t *testing.T) {
	a, _ := ParseFeed([]byte(`{"product":"kubesearch-ai","minimum_supported":"0.1.0","releases":[{"version":"0.1.0","date":"d","title":"old","notes":[]}]}`))
	b, _ := ParseFeed([]byte(feedJSON))
	m := Merge(a, b)
	assert.Equal(t, "0.2.0", m.MinimumSupported)
	assert.Equal(t, "first", m.Releases[len(m.Releases)-1].Title, "the remote entry replaces the embedded one for 0.1.0")
	assert.Equal(t, "0.2.1", m.Releases[0].Version)
}

func keypair(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func sign(t *testing.T, k *ecdsa.PrivateKey, blob []byte) string {
	t.Helper()
	sum := sha256.Sum256(blob)
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(sig)
}

func TestVerifyCosignBlob(t *testing.T) {
	k, pub := keypair(t)
	blob := []byte("hello")
	assert.NoError(t, VerifyCosignBlob(pub, blob, sign(t, k, blob)))
	assert.Error(t, VerifyCosignBlob(pub, []byte("hellO"), sign(t, k, blob)), "changed content")
	_, other := keypair(t)
	assert.Error(t, VerifyCosignBlob(other, blob, sign(t, k, blob)), "another key")
	assert.Error(t, VerifyCosignBlob(pub, blob, "not base64!"))
	assert.Error(t, VerifyCosignBlob([]byte("junk"), blob, sign(t, k, blob)))
}

type server struct {
	*httptest.Server
	k             *ecdsa.PrivateKey
	body          string
	tamper, nosig bool
}

func newServer(t *testing.T) (*server, []byte) {
	k, pub := keypair(t)
	s := &server{k: k, body: feedJSON}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feed.json":
			_, _ = w.Write([]byte(s.body))
		case "/feed.json.sig":
			if s.nosig {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			body := s.body
			if s.tamper {
				body += " "
			}
			_, _ = w.Write([]byte(sign(t, s.k, []byte(body))))
		}
	}))
	t.Cleanup(s.Close)
	return s, pub
}

func baseline(t *testing.T) *Feed {
	f, err := ParseFeed([]byte(`{"product":"kubesearch-ai","minimum_supported":"0.1.0","releases":[{"version":"0.1.0","date":"d","title":"first","notes":[]}]}`))
	require.NoError(t, err)
	return f
}

func TestCheckerSchedulesVerifiesAndKeepsTheLastGoodFeed(t *testing.T) {
	srv, pub := newServer(t)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "state.json")
	c := NewChecker("0.1.0", baseline(t), srv.URL+"/feed.json", pub, path)
	c.Now = func() time.Time { return now }

	assert.True(t, c.Due(), "never checked")
	require.NoError(t, c.CheckNow(context.Background(), true))
	snap := c.Snapshot()
	assert.Equal(t, StateSecurity, snap.State)
	assert.True(t, snap.Verified)
	assert.Equal(t, "remote", snap.Source)
	assert.Equal(t, Daily, snap.Frequency)
	assert.False(t, c.Due())

	t.Run("daily and monthly are the only schedules", func(t *testing.T) {
		now = now.Add(25 * time.Hour)
		assert.True(t, c.Due(), "a day later")
		require.NoError(t, c.SetFrequency(Monthly))
		assert.False(t, c.Due(), "monthly: a day later is not due")
		now = now.Add(30 * 24 * time.Hour)
		assert.True(t, c.Due())
		assert.ErrorIs(t, c.SetFrequency("hourly"), ErrBadFrequency)
		assert.ErrorIs(t, c.SetFrequency(""), ErrBadFrequency)
	})

	t.Run("manual checks are limited to one a minute", func(t *testing.T) {
		require.NoError(t, c.CheckNow(context.Background(), true))
		assert.ErrorIs(t, c.CheckNow(context.Background(), true), ErrTooSoon)
		now = now.Add(2 * time.Minute)
		assert.NoError(t, c.CheckNow(context.Background(), true))
	})

	t.Run("a tampered or unsigned feed is refused and the last good one stays", func(t *testing.T) {
		now = now.Add(2 * time.Minute)
		srv.tamper = true
		assert.Error(t, c.CheckNow(context.Background(), true))
		assert.Contains(t, c.Snapshot().Error, "not signed by the expected key")
		assert.Equal(t, StateSecurity, c.Snapshot().State, "an outage or an attack does not clear a security notice")
		now = now.Add(2 * time.Minute)
		srv.tamper, srv.nosig = false, true
		assert.Error(t, c.CheckNow(context.Background(), true))
		assert.Contains(t, c.Snapshot().Error, "no signature")
	})

	t.Run("settings and the last feed survive a restart", func(t *testing.T) {
		c2 := NewChecker("0.1.0", baseline(t), srv.URL+"/feed.json", pub, path)
		assert.Equal(t, Monthly, c2.Snapshot().Frequency)
		assert.Equal(t, StateSecurity, c2.Snapshot().State)
	})
}

func TestNoFeedMeansNoOutboundCall(t *testing.T) {
	c := NewChecker("0.1.0", baseline(t), "", nil, "")
	assert.False(t, c.Due())
	assert.ErrorIs(t, c.CheckNow(context.Background(), true), ErrNoFeed)
	s := c.Snapshot()
	assert.Equal(t, StateUpToDate, s.State)
	assert.Equal(t, "embedded", s.Source)
	assert.False(t, s.FeedConfigured)
}

func TestFeedURLMustBeHTTPSOrLoopback(t *testing.T) {
	for _, bad := range []string{"http://example.com/feed.json", "ftp://x/feed.json", "https://u:p@example.com/f", "file:///etc/passwd", "https:///f", "http://10.0.0.5/f"} {
		_, err := allowedURL(bad)
		assert.Error(t, err, bad)
	}
	for _, ok := range []string{"https://example.com/f.json", "http://127.0.0.1:8080/f.json", "http://localhost/f.json"} {
		_, err := allowedURL(ok)
		assert.NoError(t, err, ok)
	}
}
