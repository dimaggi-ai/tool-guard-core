#include "internal.h"

static bool letter(char c) { return (c | 32) >= 'a' && (c | 32) <= 'z'; }
static bool drive(const char *s) { return letter(s[0]) && s[1] == ':'; }
static bool absolute(const char *s, bool win) { return s[0] == '/' || (win && drive(s) && s[2] == '/'); }
static bool wild(const char *s) { return s[0] == '*' && s[1] == '*' && (!s[2] || s[2] == '/'); }
// "C:\x", "C:/x" and "\\server\share". On Linux and macOS such a name comes from a Windows computer, for example through a
// proxy, or it is an odd name of a file here.
static bool foreign(str s) {
    const char *t = (const char *)s.s;
    return (s.n > 2 && drive(t) && (t[2] == '/' || t[2] == '\\')) || (s.n > 1 && t[0] == '\\' && t[1] == '\\');
}
static const char *endpart(const char *p) {
    while (*p && *p != '/') p++;
    return p;
}
static void clean(char *s, bool win) {
    char *r = s, *w = s;
    int unc = win && r[0] == '/' && r[1] == '/' ? 2 : 0;
    if (win && drive(r)) w = r += 2;
    bool root = *r == '/';
    if (root) w = r + (unc ? 2 : 1);
    char *floor = w;
    while (*r) {
        if (*r == '/') {
            r++;
            continue;
        }
        char *q = r;
        while (*r && *r != '/') r++;
        char *end = r;
        if (win) {
            for (char *p = q; p < end; p++) if (*p == ':') end = p;
            while (end > q && end[-1] == ' ') end--;
        }
        bool up = end - q == 2 && q[0] == '.' && q[1] == '.';
        if (win && !up) while (end > q && (end[-1] == '.' || end[-1] == ' ')) end--;
        if (end == q || (end - q == 1 && *q == '.')) continue;
        if (up && w > floor) {
            while (w > floor && w[-1] != '/') w--;
            if (w > floor) w--;
            continue;
        }
        if (up && root) continue;
        if (w > s && w[-1] != '/' && !(win && w == s + 2 && drive(s))) *w++ = '/';
        memmove(w, q, (size_t)(end - q));
        w += end - q;
        if (up || unc) floor = w;
        if (unc) unc--;
    }
    if (w == s) *w++ = '.';
    *w = 0;
}
// Retry only the most recent ** at the next component boundary.
static bool under(const char *path, const char *prefix, bool fold) {
    const char *retry = NULL, *star = NULL;
    while (*prefix) {
        const char *end = endpart(prefix);
        str pat = {(const uint8_t *)prefix, (uint32_t)(end - prefix)};
        if (eq(pat, lit("**"))) {
            star = path;
            retry = prefix = end + (*end != 0);
            continue;
        }
        if (path) {
            const char *tail = endpart(path);
            str part = {(const uint8_t *)path, (uint32_t)(tail - path)};
            if (eq(pat, lit("*")) ? part.n != 0 : (fold ? equal_fold(pat, part) : eq(pat, part))) {
                prefix = end + (*end != 0);
                path = *tail ? tail + 1 : NULL;
                continue;
            }
        }
        if (!star) return false;
        const char *tail = endpart(star);
        star = path = *tail ? tail + 1 : NULL;
        prefix = retry;
    }
    return true;
}
// The forms of a path that are compared: the text, the text with all links followed, and what the system opens. The last
// one is needed for "link/../name": the system follows the link before it goes up.
enum { TEXT, LINK, REAL, FORMS };
typedef struct {
    char *form[FORMS];
    bool missing, linked, bash, twice, lost;
} variants;
// With the TG_LF_ flags. NATIVE: read the path as Windows does, not as Git Bash. SERVER: keep the name of a server.
enum { NATIVE = 128, SERVER = 1 << 30 };
typedef struct {
    const tg_policy *p;
    const tg_leaf *l;
    const tg_host *h;
    const char **error;
    str cwd;
    bool win;
} context;
// Moves to the end of a component: -1 for "..", 0 for "." and for nothing, 1 for a name.
static int step(const char **p) {
    const char *part = *p + (**p == '/');
    size_t n = (size_t)((*p = endpart(part)) - part);
    return n == 2 && part[0] == '.' && part[1] == '.' ? -1 : n > 1 || (n && *part != '.');
}
static bool climbs(const char *p) { // above the folder in which it begins
    int depth = 0;
    while (*p && depth >= 0) depth += step(&p);
    return depth < 0;
}
static str server(const char *s) { // of "//server/share"
    if (s[0] != '/' || s[1] != '/' || s[2] == '?') return lit("");
    return (str){(const uint8_t *)s + 2, (uint32_t)(endpart(s + 2) - (s + 2))};
}
static uint32_t root(const char *s) { // the length of "c:" or "//server/share"
    if (drive(s)) return 2;
    if (!server(s).n) return 0;
    const char *end = s + 1, *p = end;
    for (unsigned i = 0; i < 2 && step(&end) > 0; i++) p = end;
    return (uint32_t)(p - s);
}
// Uses slashes, takes "//?/" away from a drive or a share, and reads "//server/c$/x" as "c:/x", because the server may be
// this computer. Every other device name begins with "//?/" afterwards. For Node "//x" without a share is "/x". The result
// is SERVER when the name of a server was lost.
static unsigned plain(char *s, bool win, unsigned flags) {
    if (!win) return 0;
    for (char *p = s; *p; p++) if (*p == '\\') *p = '/';
    if (!strncmp(s, "//?/", 4) || !strncmp(s, "//./", 4) || !strncmp(s, "/\?\?/", 4)) {
        bool share = strlen(s) > 8 && equal_fold((str){(const uint8_t *)s + 4, 4}, lit("UNC/")) && s[8] != '/';
        char *to = s + 2 * share, *p = s + (share ? 8 : 4);
        s[1] = '/';
        if (share || (drive(p) && p[2] == '/')) memmove(to, p, strlen(p) + 1);
        else s[2] = '?';
    }
    str name = server(s);
    if (!name.n) return 0;
    unsigned lost = 0;
    char *to = s + 2 + name.n;
    const char *p = to, *share = to;
    while (*p && !step(&p)) share = p; // "//server/./share"
    if (*share && letter(share[1]) && share[2] == '$' && (!share[3] || share[3] == '/') && !(flags & (TG_LF_OUTSIDE | SERVER))) {
        s[0] = share[1], s[1] = ':', s[2] = '/';
        share += 3 + (share[3] == '/'), to = s + 3;
        lost = SERVER;
    }
    memmove(to, share, strlen(share) + 1);
    if (*s == '/' && !*to && (flags & (NATIVE | SERVER)) == NATIVE) {
        memmove(s, s + 1, strlen(s));
        lost = SERVER;
    }
    return lost;
}
// The drives are folders below the root of Git Bash: "/c/x" and "/tmp/../c/x" are "c:/x". For other programs "/c" is a
// folder on the current drive. The text may become one byte longer.
static bool bash(char *s) {
    if (*s != '/' || s[1] == '/') return false;
    int depth = 0;
    for (const char *p = s; *p;) {
        const char *part = p + 1;
        int way = step(&p);
        str name = {(const uint8_t *)part, (uint32_t)(p - part)};
        if (!depth) {
            if (*p && eq(name, lit("cygdrive"))) continue;
            if (*p && eq(name, lit("proc"))) {
                bool drives = !strncmp(p, "/cygdrive/", 10) && letter(p[10]) && p[11] == '/';
                if (!drives) return memcpy(s, "//?/", 5); // every file has more names there
                p += 9;
                continue;
            }
            if (name.n == 1 && letter(*part)) {
                s[0] = *part, s[1] = ':';
                memmove(s + 2, *p ? p : "/", *p ? strlen(p) + 1 : 2);
                return true;
            }
        }
        depth += way < 0 && !depth ? 0 : way;
    }
    return false;
}
// Windows sends the user's login data to every server that it is asked for. Only the servers of the rule and of the current
// folder are asked.
static bool stranger(const context *x, buf b, const char *text) {
    str name = server(text);
    if (!x->win || !name.n || equal_fold(name, server((const char *)x->cwd.s))) return false;
    for (unsigned i = 0; i < x->l->b; i++) {
        buf tmp = b;
        put(&tmp, txt(x->p, CONSTANT(x->p, x->l->a + i).text));
        byte(&tmp, 0);
        if (tmp.n > tmp.cap) break;
        plain(b.s + b.n, true, TG_LF_OUTSIDE);
        if (equal_fold(name, server(b.s + b.n))) return false;
    }
    return true;
}
// Git Bash finds all drives and servers again above the root of a drive or share. Such a name stops the call.
static const char above[] = "path above the root of its drive or share", device[] = "device name in a path", arena[] = "path arena limit";
static char *follow(const context *x, buf *b, char *path, unsigned flags, unsigned *found) {
    bool git = x->win && !(flags & NATIVE);
    for (;;) {
        if (stranger(x, *b, path)) { // a link may lead there, too
            if (git && climbs(path + root(path))) *x->error = above;
            char *copy = b->s + b->n; // the text itself is compared as it is
            put(b, lit(path));
            byte(b, 0);
            if (b->n > b->cap) {
                *x->error = "path too long";
                return NULL;
            }
            clean(copy, true);
            *found |= TG_PATH_MISSING;
            return copy;
        }
        // Git Bash follows a link before it goes up, as POSIX systems do. Windows itself goes up first.
        char *up = git ? strstr(path, "/..") : NULL, *out = b->s + b->n;
        while (up && up[3] && up[3] != '/') up = strstr(up + 1, "/..");
        if (up) up[1] = 0;
        size_t cap = b->cap - b->n, n = cap < 2 ? cap : x->h->resolve(x->h->user, path, strlen(path), out, cap, found);
        if (up) up[1] = '.';
        if (n >= cap) *x->error = "path too long";
        if (!n) *x->error = "too many links in a path";
        if (!n || n >= cap) return NULL;
        out[n] = 0;
        *found |= plain(out, x->win, flags);
        clean(out, x->win);
        if (!up) {
            b->n += n + 1;
            return out;
        }
        const char *last = strrchr(out + root(out), '/');
        if (!last || !last[1]) {
            *x->error = above;
            return NULL;
        }
        b->n += (size_t)(last - out);
        put(b, lit(up + 3));
        if (!up[3]) byte(b, '/');
        byte(b, 0);
        if (b->n > b->cap) {
            *x->error = "path too long";
            return NULL;
        }
        path = out;
    }
}
static variants paths(const context *x, buf *b, str input, unsigned flags, bool value) {
    variants v = {0};
    str cwd = x->cwd;
    bool win = x->win, git = win && !(flags & NATIVE);
    unsigned found[FORMS] = {0};
    if (!value) flags &= ~(unsigned)NATIVE; // "//server" in a policy is the whole server
    if (memchr(input.s, 0, input.n)) {
        *x->error = "invalid path";
        return v;
    }
    size_t mark = b->n;
    char *text = b->s + mark;
    put(b, input);
    byte(b, 0);
    byte(b, 0);
    if (b->n > b->cap) goto full;
    found[TEXT] = plain(text, win, flags);
    v.bash = git && input.n && *input.s == '/' && bash(text); // "\c\x" is a folder on the current drive
    bool relative = win && drive(text) && text[2] != '/';
    str host = server(text);
    v.twice = git && (v.bash || relative || strstr(text, "..") || (host.n && !text[2 + host.n]));
    if (git && relative) { // "c:x" is "c:/x" for Git Bash
        memmove(text + 3, text + 2, strlen(text + 2) + 1);
        text[2] = '/';
        relative = false;
    }
    // "**/x" in a policy is found in every folder, and a blocked "/**/x" on every drive.
    if (!value && win && !(flags & TG_LF_OUTSIDE) && *text == '/' && wild(text + 1)) text++;
    bool any = !value && wild(text);
    uint32_t rooted = win && text[0] == '/' && text[1] != '/' ? root((const char *)cwd.s) : 0; // no drive given
    if (relative || rooted || (!absolute(text, win) && !any && (flags & TG_LF_MAKE_ABS))) {
        if (!cwd.n || memchr(cwd.s, 0, cwd.n)) {
            *x->error = "invalid current folder";
            return v;
        }
        size_t front = rooted ? rooted : cwd.n, gap = front + (!rooted && cwd.s[cwd.n - 1] != '/');
        size_t rest = strlen(text + 2 * relative) + 1;
        b->n = mark + gap + rest + 1;
        if (b->n > b->cap) goto full;
        memmove(text + gap, text + 2 * relative, rest);
        memcpy(text, cwd.s, front);
        if (gap > front) text[front] = '/';
        found[TEXT] |= plain(text, win, flags);
        if (git && bash(text)) v.bash = v.twice = true;
        // In a folder of Git Bash itself ".." never leads above its root.
        if (rooted && git && climbs(text + rooted)) clean(text, win);
        if (!absolute(text, win) || (relative && (!drive(text) || (text[0] | 32) != (input.s[0] | 32)))) {
            *x->error = "relative current folder";
            return v;
        }
    }
    if (win && !strncmp(text, "///", 3)) *x->error = "path begins with more than two slashes"; // every program reads it differently
    else if (value && win && !strncmp(text, "//?/", 4)) *x->error = device;
    else if (git && root(text) && climbs(text + root(text))) *x->error = above;
    if (*x->error) return v;
    v.form[TEXT] = text;
    bool cleaned = flags & TG_LF_CLEAN, follows = x->h && x->h->resolve && (flags & TG_LF_RESOLVE) && absolute(text, win);
    if (follows && (!cleaned || strstr(text, "/.."))) v.form[REAL] = follow(x, b, text, flags, &found[REAL]);
    char *s = text;
    if (follows && !cleaned) {
        s = b->s + b->n;
        put(b, lit(text));
        byte(b, 0);
        if (b->n > b->cap) goto full;
    }
    if (follows || cleaned) clean(s, win);
    if (follows && !*x->error) v.form[LINK] = follow(x, b, s, flags, &found[LINK]);
    for (unsigned k = LINK; k < FORMS; k++) // a link can lead to a disk without a letter
        if (value && win && v.form[k] && !strncmp(v.form[k], "//?/", 4)) *x->error = device;
    v.missing = !follows || found[cleaned ? LINK : REAL] & TG_PATH_MISSING;
    v.linked = (found[LINK] | found[REAL]) & TG_PATH_LINK;
    v.lost = (found[TEXT] | found[LINK] | found[REAL]) & SERVER;
    return v;
full:
    *x->error = arena;
    return v;
}
// "guest" reads the name as on a Windows computer that is not this one: its links are unknown, and the folders of this
// system do not count.
static bool judge(tg_call *c, const tg_host *h, const tg_leaf *l, str value, bool guest, bool *final, const char **error) {
    const tg_policy *p = c->policy;
    unsigned flags = l->flags, set = SET(p).flags;
    bool win = guest || (set & TG_SET_WINDOWS), out = flags & TG_LF_OUTSIDE, odd = !win && foreign(value);
    str cwd = guest ? lit("") : string_of(first(c, TG_F_CWD));
    buf b = space(c);
    if (guest) {
        flags |= NATIVE;
        if (flags & TG_LF_RESOLVE) flags |= TG_LF_CLEAN;
        flags &= ~(unsigned)(TG_LF_MAKE_ABS | TG_LF_RESOLVE | TG_LF_FAIL_FITS);
    } else if (((flags & TG_LF_MAKE_ABS) || win) && !cwd.n && h && h->cwd) {
        size_t n = h->cwd(h->user, b.s, b.cap);
        if (n >= b.cap) {
            *error = "cwd arena limit";
            return false;
        }
        b.n = n;
        cwd = view(b);
    }
    if (win && !guest) {
        if (!b.n && cwd.n && !memchr(cwd.s, 0, cwd.n)) put(&b, cwd);
        byte(&b, 0);
        byte(&b, 0);
        if (b.n > b.cap) {
            *error = "cwd arena limit";
            return false;
        }
        plain(b.s, win, flags | TG_LF_OUTSIDE);
        bash(b.s);
        cwd = lit(b.s);
    }
    // On Windows a blocked folder counts as Git Bash reads the path and as other programs read it, and a blocked server
    // counts for "//server/c$/x" too. In an allowed folder "/c/x" is a file on drive C.
    const context x = {p, l, h, error, cwd, win};
    variants v[4] = {paths(&x, &b, value, flags, true)};
    if (v[0].twice && !*error && !(out && v[0].bash)) v[1] = paths(&x, &b, value, flags | NATIVE, true);
    for (unsigned i = 0; i < 2 && !*error; i++)
        if (v[i].lost) v[2 + i] = paths(&x, &b, value, flags | SERVER | i * NATIVE, true);
    if (*error) return false;
    char *form[4 * FORMS + 1], *text = v[0].form[TEXT];
    unsigned n = 0;
    for (unsigned k = 0; k < 4 * FORMS; k++)
        if (v[k / FORMS].form[k % FORMS]) form[n++] = v[k / FORMS].form[k % FORMS];
    bool failed = (flags & TG_LF_RESOLVE) && (flags & TG_LF_FAIL_FITS) && v[0].missing;
    *final = v[0].linked || failed;
    if ((flags & TG_LF_ABS_ONLY) && !absolute(text, win)) return out;
    if (failed) return true;
    // A blocked folder also counts as version 0.8.1 compared it.
    if (!win && !out && !(flags & TG_LF_MAKE_ABS) && foreign(lit(text))) {
        char *s = form[n++] = b.s + b.n;
        put(&b, lit(text));
        byte(&b, 0);
        if (b.n > b.cap) {
            *error = arena;
            return false;
        }
        for (; *s; s++) if (*s == '\\') *s = '/';
    }
    bool hit[4 * FORMS + 1] = {0};
    for (unsigned i = 0; i < l->b; i++) {
        str folder = txt(p, CONSTANT(p, l->a + i).text);
        // A link in the place of an allowed folder does not open what it leads to. macOS may store the name of such a
        // folder in other letters than the policy: both spellings are open.
        bool allowed = out || i < flags >> TG_LF_OPEN_SHIFT, mac = set & TG_SET_FOLD, fold = win || (mac && !allowed);
        // On another computer only "C:\x", "\\server\share", "*/x" and a blocked "/**/x" have a meaning.
        bool any = folder.n && (*folder.s == '*' || (!allowed && folder.n > 2 && !memcmp(folder.s, "/**", 3)));
        if (guest && !any && !foreign(folder)) continue;
        buf tmp = b;
        unsigned how = allowed ? (flags | TG_LF_OUTSIDE) & ~(mac ? 0u : TG_LF_RESOLVE) : flags;
        variants q = paths(&x, &tmp, folder, how, false);
        if (guest && *error && *error != arena) {
            *error = NULL;
            continue;
        }
        if (*error) return false;
        if (odd && out && (foreign(folder) || !absolute(q.form[TEXT], win))) continue; // only the second reading opens these
        if (allowed && q.linked) q.form[LINK] = NULL;
        for (unsigned k = 0; k < n; k++) {
            if (hit[k]) continue;
            hit[k] = under(form[k], q.form[TEXT], fold) || (q.form[LINK] && under(form[k], q.form[LINK], fold));
            if (hit[k] && !allowed) return true;
        }
    }
    for (unsigned k = 0; k < n; k++)
        if (out && !hit[k]) return true;
    return false;
}
bool path_match(tg_call *c, const tg_host *h, const tg_leaf *l, str value, const char **error) {
    bool out = l->flags & TG_LF_OUTSIDE, final = false, fits = judge(c, h, l, value, false, &final, error);
    if (*error || fits != out || (out && final) || (SET(c->policy).flags & TG_SET_WINDOWS) || !foreign(value)) return fits;
    const char *bad = NULL; // what Windows does not accept lies in no folder
    fits = judge(c, h, l, value, true, &final, &bad);
    if (bad == arena) *error = bad;
    return bad ? out : fits;
}
