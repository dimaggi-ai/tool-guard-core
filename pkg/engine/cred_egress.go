package engine

import (
	"fmt"
	"path/filepath"
	"strings"
)

// credEgress levels.
const (
	credNone = iota
	// credSent: a credential variable reaches a network program as is
	// (curl -H "Authorization: Bearer $GITHUB_TOKEN" URL). Agents do this
	// in normal work, so a policy asks.
	credSent
	// credHidden: the credential is encoded on the way (base64, xxd, od,
	// rev, gzip, openssl enc, .hex() in inline code) or sent through DNS
	// (dig, nslookup, ping, or a host name built from it). Normal work does
	// neither, so a policy denies.
	credHidden
)

// credEgress reports whether a shell command sends the value of a
// credential variable to a program that moves data off the machine.
//
// A credential variable is one whose name marks a secret (isCredVarName:
// GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY, OPENAI_API_KEY, PGPASSWORD) or one
// the command assigned from such a value (v=$(echo "$TOKEN" | base64)). A
// command prints one when a word, here-string or here-document expands it
// (echo "$TOKEN"), when it is printenv given its name, or when inline code
// reads it by name (os.environ["TOKEN"], process.env.TOKEN). The value is
// followed through pipes, command and process substitutions and the texts
// a command runs, as envEgress follows the environment.
//
// The level is credHidden when the value passed through an encoder, when
// it goes to a DNS program, or when it is part of a host name in a word of
// the network program; credSent otherwise.
func credEgress(cmd string) (int, string) {
	if !strings.Contains(cmd, "$") && !credCodeHintRe.MatchString(cmd) {
		return credNone, ""
	}
	f := newEgressFlow(cmd)
	f.cred = true
	f.taint = map[string]string{}
	f.text(cmd, "", 0)
	switch {
	case f.hit:
		return credHidden, f.why
	case f.askWhy != "":
		return credSent, f.askWhy
	}
	return credNone, ""
}

// credEncodedMark starts the description of a credential that passed
// through an encoder.
const credEncodedMark = "\x00"

func credMarked(s string) bool { return strings.HasPrefix(s, credEncodedMark) }

func credPlain(s string) string { return strings.TrimPrefix(s, credEncodedMark) }

// keep chooses which of two descriptions of a stream to keep: the first,
// unless the cred mode sees an encoded credential only in the second.
func (f *egressFlow) keep(cur, next string) string {
	if cur == "" || (f.cred && !credMarked(cur) && credMarked(next)) {
		return next
	}
	return cur
}

// carry describes the output of text whose content is described by o: the
// text itself, marked when the cred mode saw an encoded credential.
func (f *egressFlow) carry(text, o string) string {
	if f.cred && credMarked(o) && !credMarked(text) {
		return credEncodedMark + text
	}
	return text
}

func (f *egressFlow) sentWhat() string {
	if f.cred {
		return "a credential"
	}
	return "environment variables"
}

// credNameSegments mark a secret when a segment of the name (split on "_",
// upper case) is one of them.
var credNameSegments = map[string]bool{
	"TOKEN": true, "TOKENS": true, "SECRET": true, "SECRETS": true,
	"PASSWORD": true, "PASSWORDS": true, "PASSWD": true, "PASSPHRASE": true,
	"PWD": true, "APIKEY": true, "CREDENTIAL": true, "CREDENTIALS": true,
	"PAT": true, "AUTH": true, "COOKIE": true,
}

// credKeyQualifiers mark a secret in the segment before KEY or KEYS.
var credKeyQualifiers = map[string]bool{
	"API": true, "ACCESS": true, "PRIVATE": true, "SECRET": true,
	"SIGNING": true, "ENCRYPTION": true, "MASTER": true, "SERVICE": true,
	"ACCOUNT": true, "DEPLOY": true, "SSH": true, "GPG": true, "PGP": true,
	"LICENSE": true, "CLIENT": true, "APP": true, "AUTH": true,
	"WEBHOOK": true, "ADMIN": true, "ROOT": true, "SESSION": true,
}

// credNotSecretSuffixes name, as the last segment, a value that refers to
// a credential or describes it without holding it: GITHUB_TOKEN_FILE,
// AWS_ACCESS_KEY_ID, VAULT_TOKEN_TTL.
var credNotSecretSuffixes = map[string]bool{
	"FILE": true, "FILES": true, "PATH": true, "DIR": true, "URL": true,
	"URI": true, "HOST": true, "HOSTNAME": true, "ENDPOINT": true, "ID": true,
	"NAME": true, "TYPE": true, "TTL": true, "EXPIRY": true, "EXPIRES": true,
	"EXPIRATION": true, "LENGTH": true, "LEN": true, "SIZE": true,
	"HEADER": true, "PREFIX": true, "MODE": true, "METHOD": true,
	"ENABLED": true, "DISABLED": true, "REGION": true, "PORT": true,
	"USER": true, "USERNAME": true, "FORMAT": true, "VERSION": true,
	"COUNT": true, "LIMIT": true, "TIMEOUT": true, "SCOPE": true,
	"SCOPES": true, "ARN": true, "AUDIENCE": true, "ISSUER": true,
	"KIND": true, "CMD": true, "COMMAND": true, "HELPER": true,
	"PROVIDER": true, "SOURCE": true, "LOCATION": true, "SOCK": true,
	"FINGERPRINT": true, "ALGORITHM": true, "ALG": true,
}

// credNotSecretNames hold a path or a socket, not a secret.
var credNotSecretNames = map[string]bool{
	"PWD": true, "OLDPWD": true, "GOOGLE_APPLICATION_CREDENTIALS": true,
}

// isCredVarName reports whether an environment variable name marks a
// secret: a segment is TOKEN, SECRET, PASSWORD, API_KEY and the like (case
// does not matter, so $token and $githubToken count), and the last segment
// does not say the value only refers to one (_FILE, _ID, _URL).
func isCredVarName(name string) bool {
	if !isPlainEnvName(name) {
		return false
	}
	up := strings.ToUpper(name)
	if credNotSecretNames[up] {
		return false
	}
	var segs []string
	for _, s := range strings.Split(up, "_") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 || (len(segs) > 1 && credNotSecretSuffixes[segs[len(segs)-1]]) {
		return false
	}
	for i, s := range segs {
		switch {
		case credNameSegments[s]:
			return true
		case (s == "KEY" || s == "KEYS") && i > 0 && credKeyQualifiers[segs[i-1]]:
			return true
		case strings.HasSuffix(s, "TOKEN"), strings.Contains(s, "PASSWORD"),
			strings.Contains(s, "PASSWD"), strings.Contains(s, "SECRET"),
			strings.Contains(s, "APIKEY"), strings.HasSuffix(s, "ACCESSKEY"),
			strings.HasSuffix(s, "PRIVATEKEY"):
			// Joined forms: PGPASSWORD, githubToken, apiKey.
			return true
		}
	}
	return false
}

// credRef is one expansion of a credential variable in a word.
type credRef struct {
	name       string
	start, end int
}

// credRefs returns the expansions of credential variables in raw shell
// text: $NAME and ${NAME...}, outside single quotes unless quotesLiteral
// (a here-document body, where quotes are text). ${#NAME} is a length, not
// the value. ${!NAME} is the value of the variable NAME names, which may be
// any credential, so it counts as one (name "!NAME"); ${!PREFIX*} and
// ${!PREFIX@} are variable names, not values.
func (f *egressFlow) credRefs(raw string, quotesLiteral bool) []credRef {
	var refs []credRef
	var q byte
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !quotesLiteral {
			if q == '\'' {
				if c == '\'' {
					q = 0
				}
				continue
			}
			switch {
			case c == '\\':
				i++
				continue
			case c == '\'' && q == 0:
				q = '\''
				continue
			case c == '"':
				if q == '"' {
					q = 0
				} else {
					q = '"'
				}
				continue
			}
		} else if c == '\\' {
			i++
			continue
		}
		if c != '$' || i+1 >= len(raw) {
			continue
		}
		j := i + 1
		brace := raw[j] == '{'
		if brace {
			j++
			if j < len(raw) && raw[j] == '#' {
				continue
			}
			if j < len(raw) && raw[j] == '!' {
				k := j + 1
				for k < len(raw) && isNameChar(raw[k]) {
					k++
				}
				if k > j+1 && k < len(raw) && raw[k] == '}' {
					refs = append(refs, credRef{"!" + raw[j+1:k], i, k + 1})
					i = k
				}
				continue
			}
		}
		if j >= len(raw) || !isNameStart(raw[j]) {
			continue
		}
		k := j
		for k < len(raw) && isNameChar(raw[k]) {
			k++
		}
		name, end := raw[j:k], k
		if brace {
			e := strings.IndexByte(raw[k:], '}')
			if e < 0 {
				continue
			}
			end = k + e + 1
		}
		if isCredVarName(name) || f.taint[name] != "" {
			refs = append(refs, credRef{name, i, end})
		}
		i = end - 1
	}
	return refs
}

// credWord describes the credential that raw expands, or "". A variable
// the command assigned from a credential is described by what it holds.
func (f *egressFlow) credWord(raw string, quotesLiteral bool) string {
	d := ""
	for _, r := range f.credRefs(raw, quotesLiteral) {
		next := "$" + r.name
		if strings.HasPrefix(r.name, "!") {
			next = "${" + r.name + "}"
		}
		if t := f.taint[r.name]; t != "" {
			next = f.carry(next, t)
		}
		d = f.keep(d, next)
	}
	return d
}

// credAssign records which assignments NAME=VALUE hold a credential:
// VALUE expands one, or a command substitution in it prints one (carried
// describes what the substitutions of the command print).
func (f *egressFlow) credAssign(words []shellToken, carried string) {
	if !f.cred {
		return
	}
	for _, w := range words {
		if !isAssignmentWord(w) {
			continue
		}
		name, val, _ := strings.Cut(w.raw, "=")
		d := f.credWord(val, false)
		if carried != "" && (strings.Contains(val, "$(") || strings.Contains(val, "`")) {
			d = f.keep(d, carried)
		}
		if d == "" {
			delete(f.taint, name)
			continue
		}
		f.taint[name] = d
	}
}

// credCodeRefRe matches inline program code that reads one environment
// variable by name: Python os.environ / os.getenv, node process.env,
// Ruby ENV, Perl $ENV{}, PHP getenv, Deno.env.get, awk ENVIRON.
var credCodeRefRe = lazyRegexp(`(?:os\.environ(?:\.get)?\s*[\[(]\s*|os\.getenv\(\s*|\bgetenv\(\s*|process\.env\[\s*|\bENV\[\s*|\bENV\.fetch\(\s*|Deno\.env\.get\(\s*|\$ENV\{\s*|\bENVIRON\[\s*)['"]?([A-Za-z_][A-Za-z0-9_]*)|process\.env\.([A-Za-z_][A-Za-z0-9_]*)`)

// credCodeHintRe is a cheap test for text that may read a variable by name
// without a shell expansion.
var credCodeHintRe = lazyRegexp(`environ|getenv|process\.env|\bENV\b|Deno\.env|printenv`)

// credCodeEncodeRe matches inline code that encodes or obscures a value:
// hex, base64 and other base encodings, compression, reversal, character
// codes.
var credCodeEncodeRe = lazyRegexp(`\.hex\(|hexlify|\bb(16|32|64|85)encode|base64|binascii|codecs\.encode|\bbtoa\(|toString\(\s*['"](hex|base64)|\.encode\(\s*['"](hex|base64|rot13|rot_13)|bin2hex|pack\(\s*['"][Hh]|unpack\(\s*['"][Hh]|encode_base64|\bzlib\b|\bgzip\b|\bbz2\b|\blzma\b|rot13|\[::-1\]|\.reverse\(|\bord\(|charCodeAt|\bxor\b`)

// credCodeDNSRe matches inline code that resolves a host name.
var credCodeDNSRe = lazyRegexp(`gethostbyname|getaddrinfo|\bdns\.(resolve|lookup)|\bResolv\b|Net::DNS|dns_get_record|\bnslookup\b`)

// credCode reports the credential variables inline code of words reads by
// name, and whether the code encodes or resolves a host name.
func credCode(words []shellToken) (name string, encodes, dns bool) {
	inner := stripCommandPrefix(words)
	if len(inner) == 0 || inner[0].unresolved {
		return "", false, false
	}
	prog := filepath.Base(inner[0].value)
	if !pubInterpRe.MatchString(prog) && prog != "awk" && prog != "gawk" && prog != "mawk" {
		return "", false, false
	}
	for _, w := range inner[1:] {
		for _, m := range credCodeRefRe.FindAllStringSubmatch(w.value, -1) {
			n := m[1]
			if n == "" {
				n = m[2]
			}
			if isCredVarName(n) && name == "" {
				name = n
			}
		}
		encodes = encodes || credCodeEncodeRe.MatchString(w.value)
		dns = dns || credCodeDNSRe.MatchString(w.value)
	}
	return name, encodes, dns
}

// credSource describes the credential a command prints by itself, or "":
// printenv given a credential name, or inline code that reads one by name.
func (f *egressFlow) credSource(words []shellToken, toks []shellToken) string {
	inner := stripCommandPrefix(words)
	if len(inner) > 1 && !inner[0].unresolved && filepath.Base(inner[0].value) == "printenv" {
		for _, w := range inner[1:] {
			if isCredVarName(w.value) {
				return envEgressText(toks)
			}
		}
	}
	if name, encodes, _ := credCode(words); name != "" {
		d := envEgressText(toks)
		if encodes {
			d = credEncodedMark + d
		}
		return d
	}
	return ""
}

// credDNSPrograms resolve a host name or put data in a DNS query or a
// probe packet. A credential in their words leaves the machine in a form
// that no request log shows.
var credDNSPrograms = map[string]bool{
	"dig": true, "nslookup": true, "host": true, "drill": true, "delv": true,
	"kdig": true, "doggo": true, "dog": true, "q": true, "getent": true,
	"resolvectl": true, "whois": true, "ping": true, "ping6": true,
	"traceroute": true, "traceroute6": true, "tracepath": true,
	"tracepath6": true, "mtr": true, "arping": true, "nping": true,
	"hping3": true,
}

// credClient returns the network program words run in the cred mode:
// client (egressClient's answer), or a DNS program. openssl running an
// encoding or cipher command is an encoder there, not a client.
func credClient(words []shellToken, client string) string {
	if len(words) == 0 || words[0].unresolved {
		return client
	}
	prog := filepath.Base(words[0].value)
	if prog == "openssl" && opensslEncodes(words) {
		return ""
	}
	if client == "" && credDNSPrograms[prog] {
		return prog
	}
	return client
}

func opensslEncodes(words []shellToken) bool {
	if len(words) < 2 || words[1].unresolved {
		return false
	}
	sub := strings.TrimPrefix(words[1].value, "-")
	switch sub {
	case "base64", "enc", "zlib":
		return true
	}
	for _, p := range []string{"aes", "des", "chacha", "camellia", "bf", "cast", "rc2", "rc4", "sm4", "aria", "seed", "idea"} {
		if strings.HasPrefix(sub, p) {
			return true
		}
	}
	return false
}

// credEncoders print what they read in another form.
var credEncoders = map[string]bool{
	"base64": true, "base32": true, "basenc": true, "base58": true,
	"xxd": true, "od": true, "hexdump": true, "hd": true, "rev": true,
	"tr": true, "gzip": true, "bzip2": true, "xz": true, "zstd": true,
	"lz4": true, "lzma": true, "lzip": true, "compress": true, "brotli": true,
	"uuencode": true, "gpg": true, "gpg2": true, "age": true, "rot13": true,
	"recode": true, "iconv": true, "zip": true, "7z": true,
}

// credEncoder reports whether words run an encoder: a program of
// credEncoders, openssl with an encoding or cipher command, or inline code
// that encodes.
func credEncoder(words []shellToken) bool {
	inner := stripCommandPrefix(words)
	if len(inner) == 0 || inner[0].unresolved {
		return false
	}
	prog := filepath.Base(inner[0].value)
	if credEncoders[prog] || (prog == "openssl" && opensslEncodes(inner)) {
		return true
	}
	if pubInterpRe.MatchString(prog) {
		for _, w := range inner[1:] {
			if credCodeEncodeRe.MatchString(w.value) {
				return true
			}
		}
	}
	return false
}

// credHostWord reports whether a word of words puts a credential in a
// host name: the expansion is followed by "." and a label
// ($TOKEN.example.com) or follows one (x.$TOKEN), so resolving the name
// sends the value to a DNS server.
func (f *egressFlow) credHostWord(words []shellToken) bool {
	for _, w := range words {
		raw := w.raw
		if raw == "" {
			raw = w.value
		}
		for _, r := range f.credRefs(raw, false) {
			after := raw[r.end:]
			after = strings.TrimLeft(after, `"'`)
			if len(after) > 1 && after[0] == '.' && isHostChar(after[1]) {
				return true
			}
			before := strings.TrimRight(raw[:r.start], `"'`)
			if len(before) > 1 && before[len(before)-1] == '.' && isHostChar(before[len(before)-2]) {
				return true
			}
		}
	}
	return false
}

func isHostChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '$'
}

// credSink reads a network program client of the cred mode: what it reads
// on standard input (in), what its words hold (carried), and inline code
// that reads a credential by name.
func (f *egressFlow) credSink(c *flowCmd, words []shellToken, client, in, carried string) {
	codeName, codeEncodes, codeDNS := credCode(words)
	hidden := credMarked(in) || credMarked(carried) || credDNSPrograms[client] ||
		f.credHostWord(words) || (codeName != "" && (codeEncodes || codeDNS))
	why := ""
	switch {
	case in != "":
		why = fmt.Sprintf("%q pipes a credential into %s", credPlain(in), client)
	case carried != "":
		why = fmt.Sprintf("%s sends %s", client, shortRaw(strings.TrimSpace(credPlain(carried))))
	case codeName != "":
		why = fmt.Sprintf("%s reads %s and sends data off the machine", envEgressText(c.toks), codeName)
	default:
		return
	}
	switch {
	case hidden:
		reason := "encoded"
		if credDNSPrograms[client] || f.credHostWord(words) || codeDNS {
			reason = "through DNS"
		}
		f.found("%s (%s)", why, reason)
	case f.askWhy == "":
		f.askWhy = why
	}
}
