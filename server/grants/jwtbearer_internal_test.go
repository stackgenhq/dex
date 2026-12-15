package grants

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReplayCache(t *testing.T) {
	c := &replayCache{seen: map[string]time.Time{}}
	t0 := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)

	require.True(t, c.firstUse("a", t0.Add(5*time.Minute), t0))
	require.False(t, c.firstUse("a", t0.Add(5*time.Minute), t0.Add(time.Second)), "a replay before the sweep is refused")
	require.False(t, c.firstUse("a", t0.Add(5*time.Minute), t0.Add(4*time.Minute)), "a replay after sweeps but before expiry is refused")

	// Past expiry, the entry is dropped on the next sweep.
	require.True(t, c.firstUse("b", t0.Add(20*time.Minute), t0.Add(6*time.Minute)))
	require.NotContains(t, c.seen, "a", "expired entries are swept")

	// No full sweep within the interval.
	require.True(t, c.firstUse("c", t0.Add(6*time.Minute+time.Second), t0.Add(6*time.Minute)))
	require.True(t, c.firstUse("d", t0.Add(30*time.Minute), t0.Add(6*time.Minute+30*time.Second)))
	require.Contains(t, c.seen, "c", "swept at most once a minute")

	c.forget("b")
	require.True(t, c.firstUse("b", t0.Add(20*time.Minute), t0.Add(7*time.Minute)), "a forgotten assertion can be presented again")
}
