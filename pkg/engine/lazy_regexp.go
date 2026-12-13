package engine

import (
	"regexp"
	"sync"
)

// lazyRegexpType is a package-level regular expression compiled the first
// time it is used. The engine has over a hundred of them and most calls use
// few: compiling all of them when the package is loaded cost every process
// that links the engine about a millisecond before main ran, `tg version`
// included. TestLazyRegexpsCompile compiles each one, so a bad pattern still
// fails the tests and not a call.
type lazyRegexpType struct {
	src  string
	once sync.Once
	re   *regexp.Regexp
}

// lazyRegexps lists every lazyRegexp, for the test that compiles them all.
var lazyRegexps []*lazyRegexpType

// lazyRegexp is regexp.MustCompile, compiled on first use.
func lazyRegexp(src string) *lazyRegexpType {
	l := &lazyRegexpType{src: src}
	lazyRegexps = append(lazyRegexps, l)
	return l
}

// get returns the compiled expression.
func (l *lazyRegexpType) get() *regexp.Regexp {
	l.once.Do(func() { l.re = regexp.MustCompile(l.src) })
	return l.re
}

func (l *lazyRegexpType) String() string { return l.src }

func (l *lazyRegexpType) MatchString(s string) bool { return l.get().MatchString(s) }

func (l *lazyRegexpType) FindString(s string) string { return l.get().FindString(s) }

func (l *lazyRegexpType) FindStringIndex(s string) []int { return l.get().FindStringIndex(s) }

func (l *lazyRegexpType) FindStringSubmatch(s string) []string {
	return l.get().FindStringSubmatch(s)
}

func (l *lazyRegexpType) FindSubmatch(b []byte) [][]byte { return l.get().FindSubmatch(b) }

func (l *lazyRegexpType) FindStringSubmatchIndex(s string) []int {
	return l.get().FindStringSubmatchIndex(s)
}

func (l *lazyRegexpType) FindAllString(s string, n int) []string {
	return l.get().FindAllString(s, n)
}

func (l *lazyRegexpType) FindAllStringIndex(s string, n int) [][]int {
	return l.get().FindAllStringIndex(s, n)
}

func (l *lazyRegexpType) FindAllStringSubmatch(s string, n int) [][]string {
	return l.get().FindAllStringSubmatch(s, n)
}

func (l *lazyRegexpType) FindAllStringSubmatchIndex(s string, n int) [][]int {
	return l.get().FindAllStringSubmatchIndex(s, n)
}

func (l *lazyRegexpType) ReplaceAllString(src, repl string) string {
	return l.get().ReplaceAllString(src, repl)
}

func (l *lazyRegexpType) ReplaceAllLiteralString(src, repl string) string {
	return l.get().ReplaceAllLiteralString(src, repl)
}

func (l *lazyRegexpType) ReplaceAllStringFunc(src string, repl func(string) string) string {
	return l.get().ReplaceAllStringFunc(src, repl)
}

func (l *lazyRegexpType) Split(s string, n int) []string { return l.get().Split(s, n) }

func (l *lazyRegexpType) SubexpIndex(name string) int { return l.get().SubexpIndex(name) }
