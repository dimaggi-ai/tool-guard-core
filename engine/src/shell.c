#include "internal.h"

/* Which files may a shell text write to? This reads the words, quotes, redirections, lists, substitutions, comments and
 * here-documents of sh, bash and zsh. It runs nothing and guesses nothing: a word with a part that is only known when
 * the command runs is an unknown target (TG_T_NULL). A variable is known when the text itself sets it, once, to a plain
 * text and in a place that is reached for sure, and nothing behind it can change it under a hidden name. The commands and
 * variables of the shell that can do that are data of the rules file. A command whose name is only known when it runs may
 * be one of them, and a function may run anywhere. In "for f in a b; do rm $f; done" the name stands for every word of the
 * loop, but only between "do" and "done". A word with a pattern ("for f in *.c") may stand for any file.
 * Which programs change files is data of the rules file too. A text inside of a text waits as a value of type 0, with the
 * folder in which it runs as its raw text, and is read later, so there is no recursion.
 * It finds plain writes. It is no sandbox. */

enum {
    LEVEL = 15,  // mask: how deep the waiting text is
    LOST = 16,   // the home folder is not known in it
    QUIET = 32,  // as between double quotes: only the substitutions in it count
    TICK = 64,   // from `...`: one layer of backslashes has to go first
    EXPAND = 128 // body of a here-document whose word has no quotes: what is left of it is the text
};
enum { SEPARATOR = 1, READ, WRITE, DUP, HERE }; // operators
enum { START, SEARCH, OTHER, FOLDER, LOOP, IN, WORDS, MAYBE, CHANGES }; // what the next word of the present command is for
enum { SHELL = 1, EVAL, XARGS }; // what runs the program: a text, a joined text, names from elsewhere
enum { ALWAYS, AFTER, PERHAPS }; // when it runs: behind ; or && or something else
/* Marks in a word. No text has these bytes. LATER: a part that is only known when the command runs. ITEM and a letter:
 * a word of this loop, a small letter where the shell splits it. SLASH: a "/" if the word of the loop behind it needs one. */
enum { SLASH = 0xfd, ITEM, LATER };
// Flags of a file: counts if the program changes files; stands for every word of a loop; is a word of the first loop, the second one ...
enum { WAITS = 1, EACH, OF_LOOP };

typedef struct {
    str word[8];
    bool tabs[8];
    uint32_t n;
} heres;
typedef struct {
    str name, value;     // value.s = NULL: no longer known
    uint32_t seen, upto; // how often the text up to here has the name where it may get a value
    bool sure;           // set, whatever the command before it returned
} variable;
typedef struct {
    str name;
    uint32_t first, last; // its words, first = TG_NONE: not known
    bool open;            // between "do" and "done"
} loop;
typedef struct {
    str now, previous, pushed; // now.s = NULL: where the call starts
} folders;
typedef struct {
    tg_call *c;
    str changing, wrappers, keywords, moving, options, special, switches, builtins, user; // the lines of the rules file
    str text, home;               // the present text, the home folder if it is known
    variable set[24];             // the assignments in it so far
    uint32_t sets, waiting, list; // how many count, how many wait for the end of their command, first one of "a && b || c"
    uint32_t body[8][2], bodies;  // here-documents in it that cannot set a variable
    loop loop[31];                // the loops in it
    uint32_t loops;               // how many
    folders at, outside[16];      // now and in front of every open bracket
    uint32_t depth;
    str name;             // program whose arguments decide whether it changes files
    str to;               // new folder
    buf word;             // the present word without its quotes
    uint32_t start;       // where it starts in the text
    uint32_t open, part;  // first value of the present command and of its present program (find has several)
    uint32_t level;
    uint8_t program, shell, redirect, when;
    uint8_t words;        // flags of the words of the present loop
    uint8_t head;         // the present command follows the words of this loop, counted from 1
    bool in_word, dashes, script, find, windows;
    bool changes;         // the waiting files count
    bool pattern;         // of "case": the next ) closes no bracket
    bool plain;           // no brackets and key words so far
    bool empty;           // the present command has no word yet
    bool opened;          // the last operator was "("
    bool unsure;          // a redirection may fail, then the assignments of the present command have no effect
    str harmless;         // the present program is a shell command that may change a variable: its harmless words
    bool used;            // a known value is in use where a loop or a function may be
    bool runs;            // a command may have set any variable
    bool functions;       // the text has a function
    uint32_t square;      // open "[": in them, << and # may be no here-document and no comment
    bool test;            // the same between [[ and ]]
} reader;

static str later(void) { return lit("\xff"); }
// The part from a to z, never more than the text has. C11 forbids NULL + 0.
static str cut(str t, uint32_t a, uint32_t z) {
    if (z > t.n) z = t.n;
    if (a > z) a = z;
    return (str){a ? t.s + a : t.s, z - a};
}
// The byte at i, or 0 if the text has none there, also in front of its start (0 - 1). Nothing else reads a byte of a text.
static uint8_t peek(str s, uint32_t i) { return i < s.n ? s.s[i] : 0; }
static bool starts(str s, str with) { return s.n >= with.n && !memcmp(s.s, with.s, with.n); }
static bool ends(str s, str with) { return s.n >= with.n && !memcmp(s.s + s.n - with.n, with.s, with.n); }
static bool one_of(uint8_t x, const char *set) { return x && strchr(set, x); }
static bool has(str s, const char *set) {
    for (uint32_t i = 0; i < s.n; i++)
        if (one_of(peek(s, i), set)) return true;
    return false;
}
static bool digit(uint8_t x) { return x >= '0' && x <= '9'; }
static bool letter(uint8_t x) { return x == '_' || ((x | 32) >= 'a' && (x | 32) <= 'z'); }
static uint32_t name_end(str t, uint32_t i) {
    while (letter(peek(t, i)) || digit(peek(t, i))) i++;
    return i;
}
static bool digits(str s) {
    uint32_t i = 0;
    while (digit(peek(s, i))) i++;
    return i && i == s.n;
}
static uint32_t find(str s, uint8_t x) {
    uint32_t i = 0;
    while (i < s.n && peek(s, i) != x) i++;
    return i;
}
// Takes the part before the next mark off the list.
static str next(str *list, uint8_t mark) {
    uint32_t n = find(*list, mark);
    str part = cut(*list, 0, n);
    *list = cut(*list, n + (n < list->n), list->n);
    return part;
}
// The name of a program without its folder, on Windows also without ".exe".
static str base(str path, bool windows) {
    while (peek(path, path.n - 1) == '/') path.n--;
    if (windows && ends(path, lit(".exe"))) path.n -= 4;
    for (uint32_t i = path.n; i; i--)
        if (peek(path, i - 1) == '/' || (windows && one_of(peek(path, i - 1), "\\:"))) return cut(path, i, path.n);
    return path;
}
// 1: the list has the name, or it has "name:start" and the word begins with this start. 2: it only has "name:start".
static int listed(str list, str name, const str *word) {
    int found = 0;
    while (list.n) {
        str start = next(&list, ' '), entry = next(&start, ':');
        if (!entry.n || !eq(entry, name)) continue;
        str option = next(&start, ':');
        if (!option.n || (word && starts(*word, option))) return 1;
        if (word && start.n && word->n > 2 && peek(*word, 0) == '-' && peek(*word, 1) != '-')
            for (uint32_t i = 1; i < word->n; i++) {
                if (peek(*word, i) == peek(option, 1)) return 1;
                if (memchr(start.s, peek(*word, i), start.n)) break;
            }
        found = 2;
    }
    return found;
}
// NAME=value, NAME+=value or NAME[index]=value in front of a command: how long is the name?
static uint32_t assigns(str raw) {
    uint32_t n = digit(peek(raw, 0)) ? 0 : name_end(raw, 0), e = find(raw, '=');
    if (e < raw.n && peek(raw, e - 1) == '+') e--;
    return e < raw.n && (n == e || (n && peek(raw, n) == '[' && peek(raw, e - 1) == ']')) ? n : 0;
}
// Index behind the name if it starts at i, also with quotes in it (P''ATH, P\ATH). 0: it does not.
static uint32_t named(str t, uint32_t i, str name) {
    for (uint32_t k = 0; k < name.n; i++) {
        if (i >= t.n) return 0;
        if (peek(t, i) == peek(name, k)) k++;
        else if (!k || !one_of(peek(t, i), "'\"\\\n")) return 0;
    }
    return i;
}
// ${(P)x::=y}, ${!x:=y}, ${x@P}, ${options[x]::=y} and in new shells ${ read x; } may give any variable a value.
static bool computed(const reader *r, str t, uint32_t i) {
    uint8_t y = peek(t, i + 1);
    if (peek(t, i) == '@') return y == 'P' && peek(t, i + 2) == '}';
    if (peek(t, i) != '{' || peek(t, i - 1) != '$' || !y) return false;
    return one_of(y, "(!| \t\n") || listed(r->switches, cut(t, i + 1, name_end(t, i + 1)), NULL);
}
/* How often does the text have the name where it may get a value? NAME=x, read NAME, for NAME, -vNAME and ${NAME:=x}
 * count, $NAME, ${NAME}, the option -NAME, a/NAME and NAME.txt do not. */
static uint32_t mentions(const reader *r, str t, str name) {
    uint32_t found = 0;
    for (uint32_t i = 0, a = 0; i < t.n; i++) {
        found += computed(r, t, i);
        if (!letter(peek(t, i - 1)) && !digit(peek(t, i - 1))) a = i; // the word starts here
        uint32_t e = named(t, i, name), b = a;
        uint8_t y = peek(t, e), z = peek(t, e + 1);
        if (!e || letter(y) || digit(y)) continue;
        if (a < i) { // -vNAME, -"vNAME"
            while (one_of(peek(t, b - 1), "'\"\\")) b--;
            found += peek(t, b - 1) == '-' && one_of(peek(t, i - 1), "vaApsH");
            continue;
        }
        uint8_t x = peek(t, a - 1);
        if (x == '#' || (x == '{' && peek(t, a - 2) == '$')) found += one_of(y == ':' ? z : y, ":=["); // ${P=x} ${P:=x}, zsh: ${P::=x} ${P[1]::=x}
        else if (!one_of(x, "$-./:@%#") && (!one_of(y, "./:@%~") || one_of(z, ":="))) found++;
    }
    return found;
}
static bool mentions_any(const reader *r, str t, str names) {
    while (names.n)
        if (mentions(r, t, next(&names, ' '))) return true;
    return false;
}
static bool forget(reader *r, str shown);
// NAME=value in front of a command, with a name of n bytes. It counts from the end of the command on, if there is no program in it.
static bool remember(reader *r, str w, uint32_t n) {
    variable v = {.name = cut(w, 0, n), .value = cut(w, n + 1, w.n), .sure = r->when == ALWAYS};
    uint32_t next = r->sets + r->waiting;
    if (r->program != START) return true; // env NAME=value
    if (listed(r->switches, v.name, NULL)) return forget(r, w);
    if (!r->plain || r->when == PERHAPS || r->find || peek(w, n) != '=' || has(v.value, " \t\r\n*?[{(<^#~\xfe\xff") ||
        listed(r->special, v.name, NULL) || next == sizeof r->set / sizeof *r->set) return true;
    r->set[next] = v;
    r->waiting++;
    return true;
}
// The same for the whole text without the here-documents that cannot set a variable.
static uint32_t everywhere(const reader *r, str name) {
    uint32_t found = 0, a = 0;
    for (uint32_t i = 0; i < r->bodies; a = r->body[i++][1]) found += mentions(r, cut(r->text, a, r->body[i][0]), name);
    return found + mentions(r, cut(r->text, a, r->text.n), name);
}
// Puts the value of a variable into the word. It is known if nothing else in the text up to here can have changed it,
// and behind brackets and key words, where a loop or a function may be: nothing else in the whole text.
static bool expand(reader *r, str name, uint32_t here, bool quoted) {
    variable *v = NULL;
    uint32_t own = 0;
    for (uint32_t i = 0; i < r->sets; i++)
        if (eq(r->set[i].name, name)) v = &r->set[i], own++;
    for (uint32_t i = 0; v && v->value.s && i <= r->bodies; i++) {
        uint32_t end = i < r->bodies ? r->body[i][0] : r->plain ? here : r->text.n;
        if (v->upto > end) continue;
        v->seen += mentions(r, cut(r->text, v->upto, end), name);
        v->upto = i < r->bodies ? r->body[i][1] : end;
    }
    bool was = r->used;
    r->used |= !r->plain;
    if (v && v->value.s && v->seen == own) return put(&r->word, v->value), true;
    if (!v && r->home.n && eq(name, lit("HOME"))) return put(&r->word, r->home), true;
    for (uint32_t i = r->loops; !v && i--;)
        if (r->loop[i].open && eq(r->loop[i].name, name)) return byte(&r->word, ITEM), byte(&r->word, (uint8_t)((quoted ? 'A' : 'a') + i)), true;
    r->used = was;
    return byte(&r->word, LATER), false;
}
// The file name that is glued to an option: "of=X", "--target-directory=X" (also shortened), "-tX" (also "-vtX").
static str behind_option(str options, str w) {
    uint32_t at = w.n; // the first letter that is an option with a file name
    while (options.n) {
        str o = next(&options, ' ');
        uint32_t i = 1;
        if (o.n < 2) continue;
        if (peek(o, 0) != '-') {
            if (starts(w, o)) return cut(w, o.n, w.n);
        } else if (w.n < 3 || peek(w, 0) != '-' || (peek(w, 1) == '-') != (peek(o, 1) == '-')) continue;
        else if (peek(o, 1) == '-') {
            while (i < w.n && i < o.n && peek(w, i) == peek(o, i)) i++;
            if (i > 2 && peek(w, i) == '=') return cut(w, i + 1, w.n);
        } else {
            while (i < at && peek(w, i) != peek(o, 1)) i++;
            at = i;
        }
    }
    return at < w.n ? cut(w, at + 1, w.n) : (str){0};
}
// Length of the operator at i, 0 = none. ";;" is read as two separators, that makes no difference here.
static uint32_t operator(str t, uint32_t i, uint8_t *kind) {
    uint8_t x = peek(t, i), y = peek(t, i + 1), z = peek(t, i + 2);
    *kind = SEPARATOR;
    if (one_of(x, "\n\r;|()") || (x == '&' && y != '>')) return 1 + ((x == y && one_of(x, "&|")) || (x == '|' && y == '&'));
    if (x == '<' && y != '>') {
        *kind = y == '&' ? DUP : y == '<' && z != '<' ? HERE : READ;
        return y == '&' ? 2 : y != '<' ? 1 : z == '<' || z == '-' ? 3 : 2;
    }
    if (x != '>' && x != '&' && x != '<') return 0;
    uint32_t n = 1 + (y == '>' || (x == '>' && y == '&'));
    bool both = x == '>' && (y == '&' || (y == '>' && z == '&')); // >>& only in zsh
    *kind = both && y == '&' ? DUP : WRITE;
    if ((x == '&' && z == '>') || (both && y == '>')) n++;
    return n + one_of(peek(t, i + n), "|!"); // >| and in zsh also >! and >>|
}
// A line that goes on in the middle of a word or an operator can hide a name, a command or the end of a here-document.
static bool split(str t, uint32_t i) {
    uint8_t x = i ? peek(t, i - 1) : ' ';
    while (peek(t, i) == '\\' && peek(t, i + 1) == '\n') i += 2;
    uint8_t y = i < t.n ? peek(t, i) : ' ';
    return one_of(x, ";&|") ? one_of(y, ";&|<>!") : !one_of(x, " \t\n") && !one_of(y, " \t");
}
static uint32_t behind(str t, uint32_t i, uint8_t mark, bool escapes) {
    while (i < t.n && peek(t, i) != mark) i += 1 + (escapes && peek(t, i) == '\\');
    return i < t.n ? i + 1 : t.n;
}
// The part from a to z without the closing mark, which may be missing.
static str inner(str t, uint32_t a, uint32_t z, uint8_t mark) { return cut(t, a, z > a && peek(t, z - 1) == mark ? z - 1 : z); }
// Remembers the word behind << and returns the index behind it. The word is plain, in one pair of quotes or behind one
// backslash. The shells do not agree on any other one.
static uint32_t announce(heres *h, str t, uint32_t i) {
    bool tabs = peek(t, i - 1) == '-';
    while (one_of(peek(t, i), " \t")) i++;
    uint32_t a = i;
    uint8_t mark = one_of(peek(t, i), "'\"\\") ? peek(t, i++) : 0;
    bool quotes = mark && mark != '\\';
    uint32_t from = i;
    while (i < t.n && !one_of(peek(t, i), "'\"\\$`\n") && (quotes || !one_of(peek(t, i), " \t;&|()<>"))) i++;
    bool plain = i > from && (!quotes || peek(t, i) == mark);
    i += quotes;
    uint8_t x = i < t.n ? peek(t, i) : '\n', y = peek(t, i + 1);
    if (!plain || h->n == 8 || !(one_of(x, " \t\n;&|)") || (one_of(x, "<>") && y != '('))) return UINT32_MAX;
    h->tabs[h->n] = tabs;
    h->word[h->n++] = cut(t, a, i);
    return i;
}
static uint32_t join(str t, uint32_t i, bool joins) {
    while (joins && peek(t, i) == '\\' && peek(t, i + 1) == '\n') i += 2;
    return i;
}
// Index behind the here-document that starts at i. *stop = start of its last line. In $( ) the bracket may follow the word.
static uint32_t body(str t, uint32_t i, const heres *h, uint32_t k, bool bracket, uint32_t *stop) {
    bool joins = !has(h->word[k], "'\"\\"); // then a backslash at the end of a line joins it with the next one
    for (; i < t.n; i = behind(t, i, '\n', joins)) {
        uint32_t z = join(t, *stop = i, joins);
        while (h->tabs[k] && peek(t, z) == '\t') z = join(t, z + 1, joins);
        bool same = true;
        for (uint32_t j = 0; same && j < h->word[k].n; j++) {
            uint8_t x = peek(h->word[k], j);
            if (one_of(x, "'\"\\")) continue;
            same = z < t.n && peek(t, z) == x;
            z = join(t, z + 1, joins);
        }
        if (!same) continue;
        if (z == t.n || (bracket && peek(t, z) == ')')) return z;
        if (peek(t, z) == '\n') return z + 1;
    }
    return *stop = t.n;
}
// Index behind the bracket that starts at i. Quotes, comments and here-documents in it may hold any other bracket.
static uint32_t skip(str t, uint32_t i, bool quoted) {
    enum { MATH = 1, PLAIN }; // $(( )): no comments, no here-documents. PLAIN: "${ }"
    uint8_t open[64];
    uint32_t n = 0, stop;
    heres h = {.n = 0};
    while (i < t.n) {
        uint8_t x = peek(t, i++), y = peek(t, i), in = n ? open[n - 1] : 0, more = 0;
        bool text = in == '"' || in == PLAIN;
        if (in == PLAIN && x == '\'') return UINT32_MAX; // the shells differ
        if (x == '\\') {
            if (y == '\n' && split(t, i - 1)) return UINT32_MAX;
            i++;
        } else if (n && x == (in == MATH ? ')' : in == PLAIN ? '}' : in)) n--;
        else if (x == '`' || (x == '\'' && !text)) i = behind(t, i, x, x == '`');
        else if (x == '$' && y == '\'' && !text) i = behind(t, i + 1, y, true);
        else if (x == '"') more = x;
        else if (x == '$' && (y == '(' || y == '{')) {
            more = y == '(' ? ')' : text ? PLAIN : '}';
            i++;
        } else if (x == '{' && !n) more = quoted ? PLAIN : '}';
        else if (x == '(' && (!n || in == ')' || in == MATH)) more = in == MATH || peek(t, i - 2) == '(' ? MATH : ')';
        else if (in != ')') continue;
        else if (x == 'c' && one_of(peek(t, i - 2), " \t\n;&|()") &&
                 starts(cut(t, i, t.n), lit("ase")) && one_of(peek(t, i + 3), " \t\n\\")) return UINT32_MAX;
        else if (x == '#' && one_of(peek(t, i - 2), " \t\n;&|()")) {
            while (i < t.n && peek(t, i) != '\n') i++;
        } else if (x == '<' && y == '<') {
            if (peek(t, i + 1) == '<') i += 2;
            else i = announce(&h, t, i + 1 + (peek(t, i + 1) == '-'));
        } else if (x == '\n') {
            for (uint32_t k = 0; k < h.n; k++) i = body(t, i, &h, k, true, &stop);
            h.n = 0;
        }
        if (i == UINT32_MAX) return i;
        if (more) {
            if (n == sizeof open) return UINT32_MAX;
            open[n++] = more;
        }
        if (!n) return i;
    }
    return t.n;
}

static bool keep(reader *r, tg_value v) {
    if (r->c->used_values == TG_MAX_VALUES) return false;
    r->c->values[r->c->used_values++] = v;
    return true;
}
static bool value(reader *r, uint8_t type, str s, str raw, uint8_t flags) {
    tg_value v = literal(s);
    v.type = type;
    v.flags = flags;
    v.raw = raw.s;
    v.raw_len = raw.n;
    return keep(r, v);
}
static bool unknown(reader *r, str shown) { return value(r, TG_T_NULL, shown, (str){0}, 0); }
static bool push(reader *r, str t, uint8_t flags) {
    if (!t.n || ((flags & QUIET) && !has(t, "$`"))) return true;
    if (r->level == LEVEL) return unknown(r, t);
    return value(r, 0, t, has(r->at.now, "\xfe") ? later() : r->at.now, (uint8_t)(flags | (r->home.n ? 0 : LOST) | (r->level + 1)));
}
static bool absolute(reader *r, str s) {
    return peek(s, 0) == '/' || (r->windows && (peek(s, 0) == '\\' || peek(s, 1) == ':'));
}
// The name as a path in the present folder.
static bool in_folder(reader *r, str name, str *path) {
    buf b = space(r->c);
    str folder = r->at.now;
    if (!folder.n || absolute(r, name)) return *path = name, true;
    if (one_of(peek(folder, folder.n - 1), r->windows ? "/\\" : "/")) folder.n--; // "//c/x" is not "/c/x" on Windows
    put(&b, folder);
    byte(&b, peek(name, 0) == ITEM ? SLASH : '/');
    put(&b, name);
    *path = view(b);
    return save(r->c, b);
}
// The file s in place of v. Empty if there is none, "{}" is what find has found.
static tg_value target(tg_value v, str s) {
    str raw = {v.raw, v.raw_len};
    bool known = !has(s, "\xff");
    if (find(s, ITEM) == s.n) {
        v = literal(known ? trim(s) : has(raw, "\xfe\xff") ? lit("...") : raw);
        if (!known) v.type = TG_T_NULL;
        else if (!v.text_len || starts(string_of(&v), lit("{}"))) v = (tg_value){.next = TG_NONE};
        return v;
    }
    v.text = s.s;
    v.text_len = s.n;
    v.flags = EACH;
    return v;
}
/* End of the text: a file with the name of a loop in it becomes one file for every word. They come last and may have the
 * name of another loop. A name that the text may set in another way is not known. */
static bool unroll(reader *r, uint32_t from) {
    tg_call *c = r->c;
    bool ifs = mentions(r, r->text, lit("IFS"));
    for (uint32_t i = 0; i < r->loops; i++) {
        uint32_t same = 0;
        for (uint32_t k = 0; k < r->loops; k++) same += eq(r->loop[k].name, r->loop[i].name);
        if (everywhere(r, r->loop[i].name) != same) r->loop[i].first = TG_NONE;
    }
    for (uint32_t i = from; i < c->used_values; i++) {
        tg_value v = c->values[i];
        if (v.type != TG_T_TEXT || v.flags != EACH) continue;
        str s = string_of(&v);
        uint32_t at = find(s, ITEM), next = r->loop[(peek(s, at + 1) & 31) - 1].first;
        bool slash = peek(s, at - 1) == SLASH, splits = peek(s, at + 1) & 32;
        c->values[i] = (tg_value){.next = TG_NONE};
        do {
            str x = next == TG_NONE ? later() : string_of(&c->values[next]);
            if ((splits && ifs) || has(x, splits ? " \t\n*?[{^~#" : "*?[{^~#")) x = later(); // a pattern, the last three in zsh
            buf b = space(c);
            if (!slash) put(&b, cut(s, 0, at));
            else if (!absolute(r, x)) {
                put(&b, cut(s, 0, at - 1));
                byte(&b, '/');
            }
            put(&b, x);
            put(&b, cut(s, at + 2, s.n));
            if (!save(c, b) || !keep(r, target(v, view(b)))) return false;
            next = next == TG_NONE ? next : c->values[next].next;
        } while (next != TG_NONE);
    }
    return true;
}
// "for NAME": between "do" and "done" it stands for the words of the loop.
static bool bind(reader *r, str w) {
    if (listed(r->switches, w, NULL) && !forget(r, w)) return false;
    bool known = eq(r->name, lit("for")) && !r->runs && !r->functions && r->loops < sizeof r->loop / sizeof *r->loop &&
                 !listed(r->special, w, NULL);
    for (uint32_t i = 0; i < r->loops; i++) known &= !r->loop[i].open || !eq(r->loop[i].name, w);
    r->program = IN;
    r->name = w;
    if (!known) return true;
    r->words = (uint8_t)(OF_LOOP + r->loops);
    r->loop[r->loops++] = (loop){.name = w, .first = TG_NONE, .last = TG_NONE};
    r->head = (uint8_t)r->loops;
    return true;
}
// Any variable may have another value from here on, also one that a loop or a function has used further up.
static bool forget(reader *r, str shown) {
    r->runs = true;
    r->plain = false;
    r->bodies = r->waiting = 0;
    r->home = (str){0};
    for (uint32_t i = 0; i < r->sets; i++) r->set[i].value.s = NULL;
    for (uint32_t i = 0; i < r->loops; i++)
        if (r->loop[i].open) r->loop[i].first = TG_NONE;
    return !r->used || unknown(r, shown);
}
// May the word be the name of a shell command? Only the shell can tell with $X, {read,x}, rea? and $X/f if X is ". ".
static bool hidden(str w) {
    for (uint32_t i = 0; i < w.n && peek(w, i) != '/'; i++)
        if (one_of(peek(w, i), "{*?[\xfe\xff")) return !eq(w, lit("{")) && !eq(w, lit("[")) && !eq(w, lit("[["));
    return false;
}
// A word behind a shell command that may change a variable: does it change none? $'\x50' may be the name of one.
static bool harmless(reader *r, str w, str raw) {
    str words = r->harmless, name = cut(raw, 0, find(raw, '='));
    bool option = has(cut(w, 0, 1), "-+\xfe\xff"), plain = !option && !has(name, "$`{\\*?[") && !listed(r->switches, name, NULL);
    while (words.n) {
        str x = next(&words, ':');
        bool same = eq(x, w) || (peek(x, 0) == '$' && plain) || (peek(x, 0) == '*' && !option);
        if (one_of(peek(x, 0), "-+") && x.n > 1 && w.n > 1 && peek(w, 0) == peek(x, 0)) {
            uint32_t i = 1;
            while (i < w.n && (digit(peek(w, i)) || memchr(x.s + 1, peek(w, i), x.n - 1))) i++;
            same |= i == w.n;
        }
        if (!same) continue;
        if (peek(x, 0) == '*' || eq(w, lit("--"))) r->harmless.s = NULL;
        return true;
    }
    return false;
}
// A function begins. It may run anywhere, also in another shell that does not know the variables of this one.
static void function(reader *r) {
    r->functions = true;
    for (uint32_t i = 0; i < r->sets; i++) r->set[i].value.s = NULL;
    for (uint32_t i = 0; i < r->loops; i++) r->loop[i].open = false;
}
// End of a program and its arguments. find has several: itself, up to -exec, and the ones from there to ; or +.
static bool end_program(reader *r, uint8_t then) {
    if (r->program >= MAYBE && r->shell == XARGS && !value(r, TG_T_TEXT, later(), r->name, WAITS)) return false;
    r->changes |= r->program == CHANGES;
    r->program = then;
    r->name = lit("find");
    r->shell = 0;
    r->script = r->dashes = false;
    return true;
}
// cd, pushd and popd: where do the next commands run?
static bool move(reader *r, str name) {
    folders was = r->at;
    bool pushes = eq(name, lit("pushd"));
    r->at.previous = was.now;
    if (pushes) r->at.pushed = was.now;
    if (eq(name, lit("popd"))) {
        r->at.now = r->to.s ? later() : was.pushed;
        r->at.pushed = later();
    } else if (!r->to.s) r->at.now = pushes ? was.pushed : r->home.n ? r->home : later();
    else if (eq(r->to, lit("-"))) r->at.now = was.previous;
    else return in_folder(r, r->to, &r->at.now);
    return true;
}
static void fresh(reader *r) {
    r->open = r->part = r->c->used_values;
    r->waiting = 0;
    r->program = START;
    r->shell = r->redirect = r->words = 0;
    r->script = r->dashes = r->find = r->changes = r->unsure = false;
    r->to = r->name = r->harmless = (str){0};
}
// End of a command: which of its words are files that it may write to?
static bool settle(reader *r) {
    tg_call *c = r->c;
    uint8_t program = r->program;
    str name = r->name;
    bool moved = false;
    if (program == IN && r->words && !value(r, TG_T_TEXT, later(), name, r->words)) return false; // for NAME; do
    if (r->shell == EVAL) {
        buf b = space(c);
        for (uint32_t i = r->part; i < c->used_values; i++) {
            tg_value *v = &c->values[i];
            if (v->type != TG_T_TEXT || v->flags != WAITS) continue;
            if (b.n) byte(&b, ' ');
            put(&b, string_of(v));
        }
        if (!save(c, b)) return false;
        moved = mentions_any(r, view(b), r->moving);
        if (!push(r, view(b), 0)) return false;
    }
    if (!end_program(r, START)) return false;
    for (uint32_t i = r->open, end = c->used_values; i < end; i++) {
        tg_value v = c->values[i];
        str s = string_of(&v), path;
        if (v.type == TG_T_TEXT && v.flags >= OF_LOOP) {
            loop *l = &r->loop[v.flags - OF_LOOP];
            if (l->last == TG_NONE) l->first = i;
            else c->values[l->last].next = i;
            l->last = i;
        } else if (v.type == TG_T_TEXT && v.flags && !r->changes) c->values[i] = (tg_value){.next = TG_NONE};
        else if (v.type == TG_T_TEXT) { // the plain name counts too, a "cd" may fail
            c->values[i] = target(v, s);
            if (!has(s, "\xff") && (!in_folder(r, s, &path) || (path.s != s.s && !keep(r, target(v, path))))) return false;
        }
    }
    if (program == FOLDER && !move(r, name)) return false;
    if (moved) r->at.now = later();
    fresh(r);
    return true;
}
static bool end_word(reader *r, str t, uint32_t i) {
    if (!r->in_word) return true;
    str w = view(r->word), raw = cut(t, r->start, i);
    uint8_t redirect = r->redirect;
    r->in_word = false;
    r->redirect = 0;
    if (!save(r->c, r->word)) return false;
    str sure = w; // without the parts that are only known when the command runs: r$(true)m
    if (has(w, "\xff")) {
        buf b = space(r->c);
        for (uint32_t k = 0; k < w.n; k++)
            if (peek(w, k) != LATER) byte(&b, peek(w, k));
        sure = view(b);
        if (!save(r->c, b)) return false;
    }
    bool tested = r->test && eq(raw, lit("]]"));
    r->test = !tested && (r->test || eq(raw, lit("[[")));
    if (!redirect && (tested || eq(raw, lit("}"))) && (r->program == OTHER || r->program == FOLDER)) { // zsh: { echo x } always { rm y }, if [[ a ]] rm x
        r->when = PERHAPS;
        return settle(r);
    }
    if (redirect == READ || (redirect == DUP && (eq(w, lit("-")) || digits(w)))) return true;
    if (redirect) return value(r, TG_T_TEXT, w, raw, 0);
    if (eq(w, lit("done"))) // anywhere: "fi done"
        for (uint32_t k = 0; k < r->loops; k++) r->loop[k].open = false;
    if (r->find && (eq(w, lit(";")) || eq(w, lit("+")))) return end_program(r, MAYBE);
    if (r->shell == EVAL) return (!r->dashes && (r->dashes = true) && eq(w, lit("--"))) || value(r, TG_T_TEXT, w, raw, WAITS);
    if (r->harmless.s) {
        if (!harmless(r, w, raw)) {
            r->harmless.s = NULL;
            if (!forget(r, raw)) return false;
        }
        if (r->program == START && !assigns(raw)) return true; // export NAME
    }
    if (r->program == SEARCH) {
        if (listed(lit("env:-S:uCP env:--s"), r->name, &w) == 1) return value(r, TG_T_TEXT, later(), raw, 0); // it has quotes of its own
        if (listed(lit("env:-C:uSP env:--c"), r->name, &w) == 1) r->at.now = later();
        if (r->script || has(w, " \t\n")) {
            r->changes |= r->find; // the text may change what find has found
            return push(r, r->shell == SHELL && starts(w, lit("-c")) ? cut(w, 2, w.n) : w, 0); // su -c"rm x"
        }
        if (starts(w, lit("-"))) { // behind sh -c more options may come
            if (r->shell != SHELL || w.n < 2 || peek(w, 1) == '-' || !has(w, "c")) return true;
            r->script = true;
            return push(r, cut(w, 2, w.n), 0); // su -c"rm"
        }
    }
    if (r->program <= SEARCH) {
        if (r->head) r->loop[r->head - 1].open = eq(raw, lit("do"));
        r->head = 0;
        if (assigns(raw)) return remember(r, w, assigns(raw));
        str name = base(sure, r->windows);
        bool own = r->program == START ? !eq(r->name, lit("case")) : listed(lit("command builtin exec time noglob nocorrect -"), r->name, NULL) != 0;
        r->name = name;
        if (own && hidden(w) && !(r->pattern && one_of(peek(t, i), "|)")) && !forget(r, raw)) return false; // it may be "read"
        for (str list = own ? r->builtins : (str){0}, words; words = next(&list, ' '), words.n;)
            if (eq(next(&words, ':'), name)) {
                if (words.n) r->harmless = words;
                else if (!forget(r, raw)) return false;
            }
        if (eq(w, lit("function"))) function(r);
        if (eq(w, lit("export"))) return r->unsure |= r->waiting > 0, true;
        r->part = r->c->used_values;
        r->find |= eq(name, lit("find"));
        int found = listed(r->changing, name, NULL);
        if (found) r->program = found == 1 ? CHANGES : MAYBE;
        else if (listed(r->keywords, w, NULL)) {
            r->program = listed(lit("for select"), w, NULL) ? LOOP : START;
            r->plain = false;
        } else if ((found = listed(r->wrappers, name, NULL))) {
            r->program = SEARCH;
            if (found == 2) r->shell = SHELL;
            else if (eq(name, lit("eval"))) r->shell = EVAL;
            else if (eq(name, lit("xargs"))) r->shell = XARGS;
        } else if (listed(r->moving, w, NULL)) r->program = FOLDER;
        else if (r->program == START) r->program = has(w, "\xfe\xff") ? SEARCH : OTHER; // $SUDO rm x
        r->pattern = eq(w, lit("case")) || (r->pattern && !eq(w, lit("esac")));
        return true;
    }
    if (r->program == LOOP) return bind(r, w);
    if (r->program == IN) { // for NAME in WORD..., for NAME do
        if (eq(w, lit("in"))) r->program = WORDS;
        else if (eq(w, lit("do")) || eq(w, lit("{"))) return settle(r);
        return true;
    }
    if (r->program == WORDS) return !r->words || value(r, TG_T_TEXT, w, raw, r->words);
    bool option = !r->dashes && w.n > 1 && peek(w, 0) == '-';
    if (r->program == FOLDER) {
        if (option && !digit(peek(w, 1))) r->dashes = eq(w, lit("--"));
        else r->to = r->to.s || option || starts(w, lit("+")) ? later() : w;
        return true;
    }
    if (r->find && listed(lit("-exec -execdir -ok -okdir"), w, NULL)) {
        r->changes |= ends(w, lit("dir")); // a relative name is in the folder of what find has found
        return end_program(r, START);
    }
    if (r->program < MAYBE) return true;
    if ((!r->dashes || peek(w, 0) != '-') && listed(r->changing, r->name, &sure) == 1) r->program = CHANGES;
    if (option && !r->find && eq(w, lit("--"))) return r->dashes = true;
    if (!r->find && starts(w, lit("{}"))) w = later(); // xargs
    str glued = behind_option(r->options, w);
    if (!glued.n) glued = behind_option(r->options, sure);
    return (option || value(r, TG_T_TEXT, w, raw, WAITS)) && (!glued.n || value(r, TG_T_TEXT, glued, raw, WAITS));
}
// The operator x, or && and || (twice), is behind the present command. Which variables count from here on?
static bool operate(reader *r, uint8_t x, bool twice) {
    bool end = !twice && !one_of(x, "|(");
    if ((end || twice) && r->program == START && !r->unsure) r->sets += r->waiting;
    if (!settle(r)) return false;
    if (x == ')' && r->empty && r->opened) function(r);
    r->opened = x == '(';
    if (one_of(x, "()")) r->plain = false;
    if (x == '(' && !r->pattern) {
        if (r->depth < sizeof r->outside / sizeof *r->outside) r->outside[r->depth] = r->at;
        r->depth++;
    } else if (x == ')' && r->pattern) r->pattern = false;
    else if (x == ')' && r->depth) {
        if (--r->depth < sizeof r->outside / sizeof *r->outside) r->at = r->outside[r->depth];
        else r->at = (folders){later(), later(), later()};
    }
    if (x == '\n' && r->empty) return true; // behind an operator
    for (uint32_t i = r->list; i < r->sets; i++) // "a && P=x || b": b does not know P. "P=x && a & b": all in front of & ran elsewhere
        if ((end || (twice && x == '|')) && (x == '&' || !r->set[i].sure)) r->set[i].value.s = NULL;
    if (end && r->plain) r->list = r->sets;
    r->when = end ? ALWAYS : x == '&' ? AFTER : PERHAPS;
    r->empty = true;
    return true;
}
static bool ansi(buf *b, str s) {
    const char *esc = "\\'\"ntrabefv";
    for (uint32_t i = 0; i < s.n; i++) {
        if (peek(s, i) != '\\') { byte(b, peek(s, i)); continue; }
        if (++i == s.n) return false;
        int x = peek(s, i), radix = x == 'x' || x == 'u' ? 16 : 8, v = 0;
        const char *p = strchr(esc, x);
        if (p && x) { byte(b, "\\'\"\n\t\r\a\b\033\f\v"[p - esc]); continue; }
        uint32_t a = i + (radix == 16), z = a, limit = x == 'x' ? 2 : x == 'u' ? 4 : 3;
        while (z < s.n && z - a < limit && hex(peek(s, z)) < radix) v = radix * v + hex(peek(s, z++));
        if (z == a || !v || (x != 'u' && v >= SLASH) || (v >= 0xd800 && v <= 0xdfff)) return false;
        if (x == 'u') rune(b, v);
        else byte(b, v);
        i = z - 1;
    }
    return true;
}
// The text cannot be read to the end.
static bool give_up(reader *r, str t) {
    r->c->used_values = r->open;
    return unknown(r, t);
}
static bool read_text(reader *r, str t, str folder, uint8_t flags) {
    bool quiet = flags & (QUIET | EXPAND), quoted = quiet;
    heres h = {.n = 0};
    r->level = flags & LEVEL;
    r->home = flags & LOST ? (str){0} : r->user;
    r->at = (folders){folder, later(), later()};
    r->sets = r->list = r->bodies = r->when = r->loops = r->depth = r->square = 0;
    r->empty = true;
    r->opened = false;
    r->in_word = r->runs = r->functions = r->pattern = r->used = r->test = false;
    r->head = 0;
    fresh(r);
    if (flags & TICK) {
        buf b = space(r->c);
        for (uint32_t i = 0; i < t.n; i++) {
            if (peek(t, i) == '\\' && one_of(peek(t, i + 1), "`\\$")) i++;
            byte(&b, peek(t, i));
        }
        if (!save(r->c, b)) return false;
        t = view(b);
    }
    r->text = t;
    r->plain = !has(t, "\r") && !mentions(r, t, lit("IFS")); // \r is no line end for the shell
    for (uint32_t i = 0; i < t.n;) {
        uint8_t x = peek(t, i), y = peek(t, i + 1), kind = 0;
        uint32_t z = i + 1, stop;
        if (x == '\\' && y == '\n') {
            if (split(t, i)) return give_up(r, t);
            i += 2;
            continue;
        }
        if (!quoted) {
            if (x == '(' && y == '(' && !r->in_word) { // ((1 << 2)): no here-documents and comments in it
                uint32_t a = skip(t, i + 1, false);
                z = skip(t, i, false);
                if (a == UINT32_MAX || z == UINT32_MAX) return give_up(r, t);
                if (a + 1 == z) {
                    if (!settle(r) || !push(r, cut(t, i + 2, a - 1), 0)) return false;
                    r->plain = r->empty = false;
                    i = z;
                    continue;
                }
                z = i + 1;
            }
            uint32_t n = (x == '<' || x == '>') && y == '(' ? 0 : operator(t, i, &kind);
            if (n || x == ' ' || x == '\t') {
                if (n && kind != SEPARATOR && r->in_word && digits(cut(t, r->start, i))) r->in_word = false; // 2>file
                bool glued = r->in_word && x == '(' && y != ')' && peek(t, i - 1) != '=' && !r->test; // zsh runs code in name(e:'...':)
                if (!end_word(r, t, i) || (glued && !forget(r, t))) return false;
                bool pattern = r->program == WORDS && r->words && one_of(x, "(<>"); // for f in @(a|b), in zsh also <1-9>
                if (pattern && !value(r, TG_T_TEXT, later(), r->name, r->words)) return false;
                i += n ? n : 1;
                if (!n) continue;
                r->unsure |= kind != SEPARATOR;
                if (kind == HERE) i = r->square || r->test ? UINT32_MAX : announce(&h, t, i);
                else if (kind != SEPARATOR) r->redirect = kind;
                else if (!operate(r, x, x == y && one_of(x, "&|"))) return false;
                if (i == UINT32_MAX) return give_up(r, t);
                if (x == ';' && one_of(y, ";&|")) r->pattern = true; // the next pattern of "case"
                if (x != '\n') continue;
                if (h.n && r->level) r->plain = false; // bash 5.3 loses a ";" behind it: "P=a; rm $P" is "P=a rm $P" there
                for (uint32_t k = 0; k < h.n; k++) {
                    uint32_t a = i;
                    i = body(t, i, &h, k, false, &stop);
                    str part = cut(t, a, stop);
                    bool silent = has(h.word[k], "'\"\\");
                    if (!push(r, part, silent || !has(part, "$`\\") ? 0 : EXPAND)) return false;
                    if (r->runs || r->bodies == 8 || (!silent && has(part, "$`"))) continue;
                    r->body[r->bodies][0] = a;
                    r->body[r->bodies++][1] = i;
                }
                h.n = 0;
                continue;
            }
            if (x == '#' && !r->in_word && peek(t, i - 1) != '\r') {
                bool other = r->square || r->test || one_of(peek(t, i - 1), "()"); // [a #b], in zsh (a|b)#c and (#i)a: it may be no comment
                while (other && peek(t, i) == '#') i++;
                for (z = i; z < t.n && peek(t, z) != '\n';) z++;
                if (!push(r, cut(t, i, z), other ? 0 : QUIET)) return false;
                i = z;
                continue;
            }
        }
        if (!r->in_word) {
            r->in_word = true;
            r->empty = false;
            r->start = i;
            r->word = space(r->c);
        }
        if (x == '"' && !quiet) quoted = !quoted;
        else if (x == '\'' && !quoted) {
            z = behind(t, z, x, false);
            put(&r->word, inner(t, i + 1, z, x));
        } else if (x == '\\' && (!quoted || one_of(y, "$`\\") || (y == '"' && !(flags & EXPAND)))) {
            if (z < t.n) byte(&r->word, y);
            z++;
        } else if (x == '`') {
            z = behind(t, z, x, true);
            byte(&r->word, LATER);
            if (!push(r, inner(t, i + 1, z, x), TICK)) return false;
        } else if (x == '$' && (y == '(' || y == '{')) {
            z = skip(t, i + 1, quoted);
            if (z == UINT32_MAX) return give_up(r, t);
            bool math = y == '(' && peek(t, i + 2) == '(';
            if (math && skip(t, i + 2, false) + 1 != z) return give_up(r, t);
            str part = inner(t, i + 2, z, y == '(' ? ')' : '}');
            if (y == '(') byte(&r->word, LATER);
            bool name = y == '{' && part.n && !one_of(peek(part, 0), " \t\n|");
            if ((y == '(' || !expand(r, part, i, quoted)) && !push(r, part, math || name ? QUIET : 0)) return false;
        } else if (x == '$' && !quoted && y == '\'') {
            z = behind(t, i + 2, y, true);
            if (!ansi(&r->word, inner(t, i + 2, z, y))) byte(&r->word, LATER);
        } else if (x == '$' && (letter(y) || digit(y) || one_of(y, "@*#?!-$~=^+"))) { // the last four in zsh: $=P
            z = letter(y) ? name_end(t, z) : z + 1;
            if (one_of(peek(t, z), "[:")) byte(&r->word, LATER); // zsh: a part of the value
            else expand(r, cut(t, i + 1, z), i, quoted);
        } else if (x == '~' && !quoted && (i == r->start || peek(t, i - 1) == '=')) {
            if (r->home.n && (!y || one_of(y, "/ \t\n\r;&|()<>"))) put(&r->word, r->home);
            else byte(&r->word, LATER);
        } else if ((x == '<' || x == '>') && y == '(' && !quoted) {
            z = skip(t, i + 1, false);
            if (z == UINT32_MAX) return give_up(r, t);
            add(&r->word, "/dev/fd/63");
            if (!push(r, inner(t, i + 2, z, ')'), 0)) return false;
        } else if (x != '$' || y != '"' || quoted) { // $"..." is "..."
            byte(&r->word, x);
            if (!quoted && x == '[') r->square++;
            if (!quoted && x == ']' && r->square) r->square--;
        }
        i = z;
    }
    if (flags & EXPAND && r->in_word) {
        str whole = view(r->word);
        if (!save(r->c, r->word) || !push(r, whole, 0)) return false;
    }
    if (quiet) r->in_word = false;
    if (h.n && r->level && !unknown(r, t)) return false; // bash reads this here-document behind the brackets
    return end_word(r, t, t.n) && settle(r);
}

// The values behind `from` become the values of the field.
static bool collect(tg_call *c, uint32_t f, uint32_t from) {
    c->first[f] = c->last[f] = TG_NONE;
    c->count[f] = 0;
    for (uint32_t i = from; i < c->used_values; i++) {
        if (!c->values[i].type || c->values[i].flags) continue; // texts and the words of loops
        if (!for_patterns(c, &c->values[i])) return false;
        if (c->count[f]++) c->values[c->last[f]].next = i;
        else c->first[f] = i;
        c->last[f] = i;
    }
    return true;
}
bool shell_writes(tg_call *c, uint32_t f, str data) {
    reader r = {.c = c, .windows = SET(c->policy).flags & TG_SET_WINDOWS};
    str *lines[] = {&r.changing, &r.wrappers, &r.keywords, &r.moving, &r.options, &r.special, &r.switches, &r.builtins, &r.user};
    for (unsigned i = 0; i < sizeof lines / sizeof *lines; i++) *lines[i] = next(&data, '\n');
    uint32_t from = c->used_values, n;
    for (uint32_t i = c->first[f]; i != TG_NONE; i = c->values[i].next) {
        tg_value *v = &c->values[i];
        if (v->type == TG_T_NULL) continue; /* no command */
        const uint8_t *s = v->type == TG_T_TEXT ? tg_text_of(c, v, 0, &n) : v->raw;
        if (!s) return false;
        bool text = v->type == TG_T_TEXT;
        if (!(text ? value(&r, 0, (str){s, n}, (str){0}, mentions(&r, (str){s, n}, lit("HOME")) ? LOST : 0) : unknown(&r, (str){s, v->raw_len}))) return false;
    }
    for (uint32_t i = from; i < c->used_values; i++) {
        tg_value v = c->values[i];
        n = c->used_values;
        if (!v.type && !(read_text(&r, string_of(&v), (str){v.raw, v.raw_len}, v.flags) && unroll(&r, n))) return false;
    }
    return collect(c, f, from);
}
// The rest of every line that begins with one of the marks: the files that a patch names.
bool marked_lines(tg_call *c, uint32_t f, str marks) {
    reader r = {.c = c};
    uint32_t from = c->used_values, n;
    for (uint32_t i = c->first[f]; i != TG_NONE; i = c->values[i].next) {
        tg_value *v = &c->values[i];
        const uint8_t *s = tg_text_of(c, v, 0, &n);
        if (!s) return false;
        for (str t = {s, n}; t.n;) {
            str line = trim(next(&t, '\n')), list = marks;
            while (list.n) {
                str mark = next(&list, '\n');
                if (mark.n && starts(line, mark) && !keep(&r, literal(trim(cut(line, mark.n, line.n))))) return false;
            }
        }
    }
    return collect(c, f, from);
}
