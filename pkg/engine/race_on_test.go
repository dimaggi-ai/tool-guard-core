//go:build race

package engine

// raceEnabled is true in a -race build, which runs the checks several
// times slower: tests skip their time limits there.
const raceEnabled = true
