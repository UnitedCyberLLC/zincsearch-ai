package auth

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestThrottle(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	th := NewThrottle(3, time.Minute)
	th.now = func() time.Time { return now }

	t.Run("blocks a user after too many failures, from any address", func(t *testing.T) {
		for i := 0; i < 3; i++ {
			blocked, _ := th.Blocked("Alice", fmt.Sprintf("10.0.0.%d", i))
			assert.False(t, blocked)
			th.Fail("Alice", fmt.Sprintf("10.0.0.%d", i))
		}
		blocked, wait := th.Blocked("alice", "10.0.0.99")
		assert.True(t, blocked, "user names are compared without case")
		assert.Equal(t, time.Minute, wait)
	})

	t.Run("blocks an address that tries many users", func(t *testing.T) {
		for i := 0; i < 3; i++ {
			th.Fail(fmt.Sprintf("user%d", i), "192.0.2.7")
		}
		blocked, _ := th.Blocked("someone-new", "192.0.2.7")
		assert.True(t, blocked)
		blocked, _ = th.Blocked("someone-new", "192.0.2.8")
		assert.False(t, blocked)
	})

	t.Run("the window expires", func(t *testing.T) {
		now = now.Add(61 * time.Second)
		blocked, _ := th.Blocked("alice", "10.0.0.99")
		assert.False(t, blocked)
	})

	t.Run("success clears the user but not the address", func(t *testing.T) {
		th := NewThrottle(2, time.Minute)
		th.Fail("bob", "198.51.100.1")
		th.Fail("bob", "198.51.100.1")
		th.Succeed("bob")
		blocked, _ := th.Blocked("bob", "198.51.100.2")
		assert.False(t, blocked)
		blocked, _ = th.Blocked("carol", "198.51.100.1")
		assert.True(t, blocked, "the address is still over its limit")
	})

	t.Run("memory stays bounded", func(t *testing.T) {
		th := NewThrottle(3, time.Hour)
		for i := 0; i < maxThrottleKeys+500; i++ {
			th.Fail(fmt.Sprintf("u%d", i), fmt.Sprintf("ip%d", i))
		}
		th.mu.Lock()
		n := len(th.failures)
		th.mu.Unlock()
		assert.LessOrEqual(t, n, maxThrottleKeys+2)
	})
}
