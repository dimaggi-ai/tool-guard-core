package lexer

import (
	"regexp"
	"slices"
)

// goLine matches a line that can separate two batches of T-SQL. SQL Server
// rejects a batch with a PostgreSQL routine, but the client sends the next one.
var goLine = regexp.MustCompile(`(?i)(?:^|[\r\n]|\*/)\s*go(?:\s+\d+)?\s*(?:$|[\r\n;]|--|/\*)`)

// beforeRoutineBody reports whether the first tokens of a statement only fit a
// PostgreSQL routine, so that $tag$ opens its body: CREATE FUNCTION f(a int)
// RETURNS int AS, or DO, or DO LANGUAGE plpgsql. Other servers reject these
// statements. In CREATE PROCEDURE p() SELECT 1 AS $$ the two signs are a name of
// MySQL, so every word between the parameters and AS has to be an option of
// PostgreSQL, or of MySQL before a body in JavaScript.
func beforeRoutineBody(stmt []Token) bool {
	n := len(stmt)
	if stmt[0].IsKeyword("DO") {
		return n == 1 || n == 3 && stmt[1].IsKeyword("LANGUAGE")
	}
	if !stmt[0].IsKeyword("CREATE") || !stmt[n-1].IsKeyword("AS") {
		return false
	}
	r := routineHead{stmt[1 : n-1]}
	if r.word("OR") && !r.word("REPLACE") {
		return false
	}
	if !r.word("FUNCTION", "PROCEDURE") || !r.name() || !r.parens() {
		return false
	}
	for len(r.rest) > 0 {
		if !r.option() {
			return false
		}
	}
	return true
}

// routineHead reads CREATE FUNCTION up to AS. Each method moves over what it
// accepts and reports whether that was there.
type routineHead struct{ rest []Token }

func (r *routineHead) take(ok func(Token) bool) bool {
	if len(r.rest) == 0 || !ok(r.rest[0]) {
		return false
	}
	r.rest = r.rest[1:]
	return true
}

func (r *routineHead) word(any ...string) bool {
	return r.take(func(t Token) bool { return t.Kind == TokIdent && slices.Contains(any, t.Upper) })
}

func (r *routineHead) kind(any ...TokenKind) bool {
	return r.take(func(t Token) bool { return slices.Contains(any, t.Kind) })
}

func (r *routineHead) symbol(s string) bool {
	return r.take(func(t Token) bool { return t.Kind == TokOther && t.Val == s })
}

// value accepts a word, a string or a number with an optional sign.
func (r *routineHead) value() bool {
	if r.symbol("-") || r.symbol("+") {
		return r.kind(TokNumber)
	}
	return r.kind(TokIdent, TokQuotedIdent, TokDoubleQuoted, TokString, TokNumber)
}

func (r *routineHead) name() bool {
	for r.kind(TokIdent, TokQuotedIdent, TokDoubleQuoted) {
		if !r.kind(TokDot) {
			return true
		}
	}
	return false
}

// parens accepts (...).
func (r *routineHead) parens() bool {
	depth := 0
	for i, tok := range r.rest {
		switch {
		case tok.Kind == TokLParen:
			depth++
		case tok.Kind == TokRParen:
			depth--
		}
		if depth <= 0 {
			r.rest = r.rest[i+1:]
			return tok.Kind == TokRParen && depth == 0
		}
	}
	return false
}

func (r *routineHead) option() bool {
	switch {
	case r.word("IMMUTABLE", "STABLE", "VOLATILE", "STRICT", "LEAKPROOF", "WINDOW"):
		return true
	case r.word("NOT"):
		return r.word("LEAKPROOF", "DETERMINISTIC")
	case r.word("CALLED"):
		return r.word("ON") && r.word("NULL") && r.word("INPUT")
	case r.word("EXTERNAL"):
		return r.word("SECURITY") && r.word("DEFINER", "INVOKER")
	case r.word("SECURITY"):
		return r.word("DEFINER", "INVOKER")
	case r.word("LANGUAGE", "PARALLEL", "COST", "ROWS", "COMMENT"):
		return r.value()
	case r.word("SUPPORT", "RESET"):
		return r.name()
	case r.word("TRANSFORM"):
		for r.word("FOR") && r.word("TYPE") && r.typeName() {
			if !r.kind(TokComma) {
				return true
			}
		}
		return false
	case r.word("DETERMINISTIC"):
		return true
	case r.word("CONTAINS", "NO"):
		return r.word("SQL")
	case r.word("READS", "MODIFIES"):
		return r.word("SQL") && r.word("DATA")
	case r.word("SQL"):
		return r.word("SECURITY") && r.word("DEFINER", "INVOKER")
	case r.word("SET"):
		return r.name() && r.setting()
	case r.word("RETURNS"):
		if r.word("NULL") {
			return r.word("ON") && r.word("NULL") && r.word("INPUT")
		}
		if r.word("TABLE") {
			return r.parens()
		}
		r.word("SETOF")
		return r.typeName()
	}
	return false
}

// setting accepts what follows the name in SET search_path = a, b, in SET ROLE a
// and in SET TIME ZONE 'UTC'.
func (r *routineHead) setting() bool {
	if r.word("FROM") {
		return r.word("CURRENT")
	}
	if !r.word("TO") && !r.symbol("=") {
		r.word("ZONE")
		return r.value()
	}
	for r.value() {
		if !r.kind(TokComma) {
			return true
		}
	}
	return false
}

// typeName accepts s.t, numeric(10, 2)[], timestamp(3) with time zone, t.a%TYPE,
// interval day to second(3), int ARRAY[4].
func (r *routineHead) typeName() bool {
	r.word("NATIONAL")
	if !r.name() {
		return false
	}
	if r.symbol("%") {
		return r.word("TYPE")
	}
	r.word("PRECISION", "VARYING")
	if r.word("YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND") && r.word("TO") && !r.word("MONTH", "HOUR", "MINUTE", "SECOND") {
		return false
	}
	if len(r.rest) > 0 && r.rest[0].Kind == TokLParen && !r.parens() {
		return false
	}
	if r.word("WITH", "WITHOUT") && !(r.word("TIME") && r.word("ZONE")) {
		return false
	}
	r.word("ARRAY")
	for r.symbol("[") {
		r.kind(TokNumber)
		if !r.symbol("]") {
			return false
		}
	}
	for r.kind(TokQuotedIdent) { // [] where brackets quote a name
	}
	return true
}
