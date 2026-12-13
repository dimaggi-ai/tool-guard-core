package engine

import (
	"reflect"
	"regexp"
	"testing"
)

// TestLazyRegexpsCompile compiles every package-level expression that is
// compiled on first use, so a bad pattern fails here and not in a call.
func TestLazyRegexpsCompile(t *testing.T) {
	if len(lazyRegexps) < 100 {
		t.Fatalf("only %d lazily compiled expressions are registered; the package has over 100", len(lazyRegexps))
	}
	for _, l := range lazyRegexps {
		if _, err := regexp.Compile(l.src); err != nil {
			t.Errorf("%q: %v", l.src, err)
			continue
		}
		if got := l.get().String(); got != l.src {
			t.Errorf("compiled %q, want %q", got, l.src)
		}
	}
}

// TestLazyRegexpMatchesCompiled checks that each forwarding method gives the
// answer of the compiled expression.
func TestLazyRegexpMatchesCompiled(t *testing.T) {
	src := `(?P<k>[a-z]+)=(\d+)`
	l := &lazyRegexpType{src: src}
	re := regexp.MustCompile(src)
	in := "a=1 bb=22 c=x ddd=333"
	eq := func(name string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	eq("MatchString", l.MatchString(in), re.MatchString(in))
	eq("FindString", l.FindString(in), re.FindString(in))
	eq("FindStringIndex", l.FindStringIndex(in), re.FindStringIndex(in))
	eq("FindStringSubmatch", l.FindStringSubmatch(in), re.FindStringSubmatch(in))
	eq("FindSubmatch", l.FindSubmatch([]byte(in)), re.FindSubmatch([]byte(in)))
	eq("FindStringSubmatchIndex", l.FindStringSubmatchIndex(in), re.FindStringSubmatchIndex(in))
	eq("FindAllString", l.FindAllString(in, -1), re.FindAllString(in, -1))
	eq("FindAllStringIndex", l.FindAllStringIndex(in, 2), re.FindAllStringIndex(in, 2))
	eq("FindAllStringSubmatch", l.FindAllStringSubmatch(in, -1), re.FindAllStringSubmatch(in, -1))
	eq("FindAllStringSubmatchIndex", l.FindAllStringSubmatchIndex(in, -1), re.FindAllStringSubmatchIndex(in, -1))
	eq("ReplaceAllString", l.ReplaceAllString(in, "<$k>"), re.ReplaceAllString(in, "<$k>"))
	eq("ReplaceAllLiteralString", l.ReplaceAllLiteralString(in, "$k"), re.ReplaceAllLiteralString(in, "$k"))
	up := func(s string) string { return "[" + s + "]" }
	eq("ReplaceAllStringFunc", l.ReplaceAllStringFunc(in, up), re.ReplaceAllStringFunc(in, up))
	eq("Split", l.Split(in, -1), re.Split(in, -1))
	eq("SubexpIndex", l.SubexpIndex("k"), re.SubexpIndex("k"))
	eq("String", l.String(), re.String())
}
