package engine

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// What a command writes to standard output, when the guard can know it.
// A shell, source or eval that reads the text runs it, so the guard reads
// the text the way a shell does: `echo 'make test' | sh`, `printf '%s\n'
// 'make test' | sh`, `source <(printf …)`, `sh x.sh` after `printf … >
// x.sh`. guardProducerText is the one reader of that text; every consumer
// (a shell reading standard input, source of a process substitution, the
// lines xargs and parallel run, a file written and then run) reads what it
// returns. A producer whose output the guard cannot read returns ok false,
// and a shell that runs such text asks, as `cat f | sh` does.

// guardProducerText returns the bytes the command words write to standard
// output when the guard can read them: echo and printf with their options
// and format applied, and cat with no operand or tee, which copy standard
// input (in) to standard output.
func guardProducerText(words []shellToken, in guardPipeIn) (string, bool) {
	rest, _ := guardUnwrap(words)
	if len(rest) == 0 || rest[0].unresolved || len(rest) != len(words) {
		// A wrapper (sudo echo …) prints the same text, but the guard
		// reads only the plain call.
		return "", false
	}
	switch filepath.Base(rest[0].value) {
	case "echo":
		return guardEchoOutput(rest[1:])
	case "printf":
		return guardPrintfOutput(rest[1:])
	case "cat":
		// cat with no operand, or "-", copies standard input. An option
		// (-n, -A, -v) changes the text.
		for _, a := range rest[1:] {
			if a.unresolved || a.value != "-" {
				return "", false
			}
		}
		return in.literal, in.piped && in.hasLiteral
	case "tee":
		// tee copies standard input to standard output and to its files.
		return in.literal, in.piped && in.hasLiteral
	}
	return "", false
}

// guardEchoOutput returns what echo prints. Shells differ on backslashes:
// bash echo prints them unless -e is given, zsh echo and dash echo always
// read them as escapes. When the two readings differ both are returned, one
// per line, so a check of the text checks each.
func guardEchoOutput(args []shellToken) (string, bool) {
	newline, escapes := true, false
	i := 0
	for ; i < len(args); i++ {
		v := args[i].value
		if args[i].unresolved || len(v) < 2 || v[0] != '-' || strings.Trim(v[1:], "neE") != "" {
			break
		}
		for _, c := range v[1:] {
			switch c {
			case 'n':
				newline = false
			case 'e':
				escapes = true
			}
		}
	}
	parts := make([]string, 0, len(args)-i)
	for _, a := range args[i:] {
		if a.unresolved {
			return "", false
		}
		parts = append(parts, a.value)
	}
	plain := strings.Join(parts, " ")
	read, stop := guardEscapes(plain, true)
	end := "\n"
	if !newline || stop {
		end = ""
	}
	switch {
	case read == plain:
		return plain + end, true
	case escapes:
		return read + end, true
	}
	return plain + "\n" + read + end, true
}

// guardEscapes reads the backslash escapes of echo -e and printf %b (echo
// true) or of a printf format (echo false): \n, \t, \\, octal, \xHH, \uHHHH
// and the rest. stop reports \c, after which echo and %b print nothing.
func guardEscapes(s string, echo bool) (out string, stop bool) {
	if !strings.Contains(s, `\`) {
		return s, false
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch e := s[i]; e {
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'e', 'E':
			b.WriteByte(27)
		case 'f':
			b.WriteByte(12)
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte(11)
		case '\\':
			b.WriteByte('\\')
		case 'c':
			if echo {
				return b.String(), true
			}
			b.WriteString(`\c`)
		case '"', '\'', '?':
			if echo {
				b.WriteByte('\\') // echo keeps the backslash
			}
			b.WriteByte(e)
		case 'x', 'u', 'U':
			n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
			j := i + 1
			for j < len(s) && j < i+1+n && isHexDigit(s[j]) {
				j++
			}
			if j == i+1 {
				b.WriteByte('\\')
				b.WriteByte(e)
				continue
			}
			v, _ := strconv.ParseUint(s[i+1:j], 16, 32)
			if e == 'x' {
				b.WriteByte(byte(v))
			} else {
				b.WriteRune(rune(v))
			}
			i = j - 1
		default:
			if e < '0' || e > '7' {
				b.WriteByte('\\')
				b.WriteByte(e)
				continue
			}
			// Octal: \NNN in a format, \0NNN and \NNN in echo and %b.
			j, max := i, i+3
			if echo && e == '0' {
				j, max = i+1, i+4
			}
			k := j
			for k < len(s) && k < max && s[k] >= '0' && s[k] <= '7' {
				k++
			}
			v, _ := strconv.ParseUint("0"+s[j:k], 8, 16)
			b.WriteByte(byte(v))
			i = k - 1
		}
	}
	return b.String(), false
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// Bounded printf simulation limits shared by guardPrintfOutput and
// cmdPrintfOutput so attacker-controlled formats like `printf '%9999999999s' x`
// or repeated wide conversions cannot OOM the process.
const (
	maxPrintfWidth       = 4096
	maxPrintfPasses      = 1024
	maxPrintfOutputBytes = 64 * 1024
)

// guardPrintfOutput returns what printf prints: the format applied to the
// arguments, reused while arguments are left (bash and coreutils printf).
// printf -v NAME prints nothing. A conversion the guard does not read
// (%(…)T, a number it cannot parse) makes the text unknown.
func guardPrintfOutput(args []shellToken) (string, bool) {
	for _, a := range args {
		if a.unresolved {
			return "", false
		}
	}
	vals := wordValues(args)
	if len(vals) > 0 && (vals[0] == "-v" || strings.HasPrefix(vals[0], "-v")) {
		return "", true // the text goes to a variable
	}
	if len(vals) > 0 && vals[0] == "--" {
		vals = vals[1:]
	}
	if len(vals) == 0 {
		return "", false
	}
	format, rest := vals[0], vals[1:]
	var b strings.Builder
	for pass := 0; pass < maxPrintfPasses; pass++ {
		used, stop, ok := guardPrintfPass(&b, format, &rest)
		if !ok || b.Len() > maxPrintfOutputBytes {
			return "", false
		}
		if stop || used == 0 || len(rest) == 0 {
			break
		}
	}
	return b.String(), true
}

// guardPrintfPass writes one pass of the format to b, taking arguments
// from args, and returns how many it took.
func guardPrintfPass(b *strings.Builder, format string, args *[]string) (used int, stop, ok bool) {
	next := func() (string, bool) {
		if len(*args) == 0 {
			return "", false
		}
		v := (*args)[0]
		*args = (*args)[1:]
		used++
		return v, true
	}
	num := func() (int, bool) {
		v, _ := next()
		if v == "" {
			return 0, true
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		return n, err == nil && n > -maxPrintfWidth && n < maxPrintfWidth
	}
	lit := strings.Builder{}
	flush := func() {
		s, _ := guardEscapes(lit.String(), false)
		b.WriteString(s)
		lit.Reset()
	}
	for i := 0; i < len(format); i++ {
		c := format[i]
		if c == '\\' && i+1 < len(format) {
			lit.WriteByte(c)
			lit.WriteByte(format[i+1])
			i++
			continue
		}
		if c != '%' {
			lit.WriteByte(c)
			continue
		}
		flush()
		if i+1 >= len(format) {
			b.WriteByte('%')
			break
		}
		if format[i+1] == '%' {
			b.WriteByte('%')
			i++
			continue
		}
		// %[flags][width][.precision]conversion
		j := i + 1
		for j < len(format) && strings.IndexByte("-+ #0'", format[j]) >= 0 {
			j++
		}
		flags := format[i+1 : j]
		width, prec, hasPrec := 0, 0, false
		if j < len(format) && format[j] == '*' {
			n, good := num()
			if !good {
				return used, false, false
			}
			width = n
			j++
		} else {
			k := j
			for j < len(format) && format[j] >= '0' && format[j] <= '9' {
				j++
			}
			if j > k {
				n, err := strconv.Atoi(format[k:j])
				if err != nil {
					return used, false, false
				}
				width = n
			}
		}
		if j < len(format) && format[j] == '.' {
			hasPrec = true
			j++
			if j < len(format) && format[j] == '*' {
				n, good := num()
				if !good {
					return used, false, false
				}
				prec = n
				j++
			} else {
				k := j
				for j < len(format) && format[j] >= '0' && format[j] <= '9' {
					j++
				}
				if j > k {
					n, err := strconv.Atoi(format[k:j])
					if err != nil {
						return used, false, false
					}
					prec = n
				}
			}
		}
		for j < len(format) && strings.IndexByte("hlLqjzt", format[j]) >= 0 && format[j] != 'q' {
			j++
		}
		if j >= len(format) || width > maxPrintfWidth || prec > maxPrintfWidth || b.Len() > maxPrintfOutputBytes {
			return used, false, false
		}
		conv := format[j]
		i = j
		arg, _ := next()
		str := func(s string) {
			if hasPrec && prec >= 0 && prec < len(s) {
				s = s[:prec]
			}
			pad := width
			if pad < 0 {
				pad = -pad
				flags += "-"
			}
			if n := pad - utf8.RuneCountInString(s); n > 0 {
				if strings.Contains(flags, "-") {
					s += strings.Repeat(" ", n)
				} else {
					s = strings.Repeat(" ", n) + s
				}
			}
			b.WriteString(s)
		}
		switch conv {
		case 's':
			str(arg)
		case 'b':
			s, st := guardEscapes(arg, true)
			str(s)
			if st {
				return used, true, true
			}
		case 'q', 'Q':
			str(guardShellQuote(arg))
		case 'c':
			if arg != "" {
				r, _ := utf8.DecodeRuneInString(arg)
				str(string(r))
			} else {
				str("")
			}
		case 'd', 'i', 'o', 'u', 'x', 'X':
			n, good := guardPrintfInt(arg)
			if !good {
				return used, false, false
			}
			verb := string(conv)
			if conv == 'i' || conv == 'u' {
				verb = "d"
			}
			spec := "%" + strings.ReplaceAll(flags, "'", "") + strconv.Itoa(guardAbs(width))
			if hasPrec {
				spec += "." + strconv.Itoa(prec)
			}
			b.WriteString(fmt.Sprintf(spec+verb, n))
		case 'e', 'E', 'f', 'F', 'g', 'G':
			f, err := strconv.ParseFloat(strings.TrimSpace(arg), 64)
			if arg == "" {
				f, err = 0, nil
			}
			if err != nil {
				return used, false, false
			}
			spec := "%" + strings.ReplaceAll(flags, "'", "") + strconv.Itoa(guardAbs(width))
			if hasPrec {
				spec += "." + strconv.Itoa(prec)
			}
			verb := string(conv)
			if conv == 'F' {
				verb = "f"
			}
			b.WriteString(fmt.Sprintf(spec+verb, f))
		default:
			// %(…)T, %a and the rest: text the guard does not read.
			return used, false, false
		}
	}
	flush()
	return used, false, true
}

func guardAbs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// guardPrintfInt reads a printf integer argument: decimal, 0x hex, 0
// octal, or 'C for the code of the character C.
func guardPrintfInt(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, true
	}
	if s[0] == '\'' || s[0] == '"' {
		if len(s) == 1 {
			return 0, true
		}
		r, _ := utf8.DecodeRuneInString(s[1:])
		return int64(r), true
	}
	n, err := strconv.ParseInt(s, 0, 64)
	return n, err == nil
}

// guardShellQuote quotes s as one shell word.
func guardShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
