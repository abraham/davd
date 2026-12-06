//go:build race

package dav_test

// raceEnabled reports whether the race detector is active; timing and heap
// thresholds are logged but not asserted under -race (TESTING.md §4.2).
const raceEnabled = true
