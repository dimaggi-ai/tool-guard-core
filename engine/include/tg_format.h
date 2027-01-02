/* tg_format.h: the prepared rules file (".tgp", format 2).
 *
 * Written by the policy compiler (crates/tg-policy), read by the engine (engine/). This header is the contract
 * between the two. See docs/engine.md for the record layouts.
 *
 * All numbers are little endian. Every record is an array of uint32_t, so the engine can check a file with small
 * tables. All offsets of sections are relative to the start of the file and are multiples of 4. */
#ifndef TG_FORMAT_H
#define TG_FORMAT_H

#include <stdint.h>
#include <string.h>

#define TG_MAGIC 0x32504754u /* the bytes "TGP2" */
#define TG_FORMAT 2u
#define TG_NONE 0xffffffffu /* "no index" */

/* The compiler refuses to write more than this, the engine refuses to open more than this. */
#define TG_MAX_FILE (64u << 20)
#define TG_MAX_POLICIES 4096u
#define TG_MAX_RULES 65536u
#define TG_MAX_FIELDS 4096u
#define TG_MAX_NODES 65535u
#define TG_MAX_SCANS 65536u
#define TG_MAX_LEAVES 1048576u
#define TG_MAX_CODE 1048576u
#define TG_MAX_CONSTS 1048576u
#define TG_MAX_INDEXES 1048576u
#define TG_MAX_STATES 60000u
#define TG_MAX_INSTS 1048576u
#define TG_MAX_PROG 262144u
#define TG_MAX_PLUGINS 64u
#define TG_MAX_ENV 32u /* of one plug-in */
#define TG_MAX_AGENTS 16u
#define TG_MAX_TOOLS 1024u

/* A text: byte offset and length in the section STRINGS. The byte behind the text is always 0 and is not counted.
 * The text itself is valid UTF-8 and may contain zero bytes. */
typedef struct { uint32_t off, len; } tg_text;
/* A row of neighbouring records in another section. */
typedef struct { uint32_t first, count; } tg_range;

enum tg_section {
    TG_S_STRINGS,  /* bytes; count = number of bytes */
    TG_S_DATA,     /* bytes; count = number of bytes; tables of the first pattern method */
    TG_S_SETTINGS, /* tg_settings, exactly one */
    TG_S_POLICIES, /* tg_policy_rec, in the order of evaluation; only approved policies */
    TG_S_RULES,    /* tg_rule_rec, grouped by policy, in the order of the file; only enabled rules */
    TG_S_CODE,     /* tg_step */
    TG_S_LEAVES,   /* tg_leaf */
    TG_S_FIELDS,   /* tg_field; the first TG_F_COUNT are fixed */
    TG_S_NODES,    /* tg_node: which places of the input belong to which field */
    TG_S_CONSTS,   /* tg_const */
    TG_S_INDEXES,  /* uint32_t */
    TG_S_SCANS,    /* tg_scan, grouped by policy, inside a policy sorted by field */
    TG_S_TABLES,   /* tg_table: first pattern method */
    TG_S_PROGS,    /* tg_prog: second pattern method */
    TG_S_INSTS,    /* tg_inst */
    TG_S_PLUGINS,  /* tg_plugin */
    TG_S_TOOLS,    /* tg_tool, grouped by agent program */
    TG_S_AGENTS,   /* tg_agent; the first one is "envelope" */
    TG_S_COUNT
};

typedef struct {
    uint32_t magic, format, total_size, flags; /* flags = 0 */
    uint8_t digest[32];   /* SHA-256 of the whole file with digest and checksum set to 0; checked by `tg`, not by the hook */
    uint32_t checksum[2]; /* tg_checksum() of everything behind the header, low half first; checked at every start */
    struct { uint32_t off, count; } section[TG_S_COUNT];
} tg_header;

/* ---- settings ---- */
enum { TG_ALLOW = 1, TG_FLAG = 2, TG_ASK = 3, TG_DENY = 4 }; /* strength of an effect and of a decision */
enum { TG_ENFORCE = 0, TG_SHADOW = 1 };
enum {
    TG_SET_LOG_REQUIRED = 1, /* a call is blocked when its log line cannot be written */
    TG_SET_WINDOWS = 2,      /* paths follow the rules of Windows (drive letters, both slashes, no letter case) */
    TG_SET_WATCH = 4,        /* only watch: the hook writes its log and never stops a call, also not after a failure */
    TG_SET_FOLD = 8          /* macOS: a folder that a rule stops is found in every letter case; allowed ones are exact */
};
typedef struct {
    tg_text engine;         /* version that prepared the file, for the log: "0.9.0" */
    tg_text policy_hash;    /* policy_set_hash as in 0.8.1: "sha256:..." */
    tg_text log_path;       /* absolute path of the log; empty = no log */
    uint32_t flags;         /* TG_SET_* */
    uint32_t caller_mode;   /* TG_ENFORCE or TG_SHADOW */
    uint32_t on_unreadable; /* TG_ALLOW, TG_ASK or TG_DENY: answer when the input is broken JSON; a limit always blocks */
    uint32_t time_ms;       /* the hook blocks the call when it needs longer; 0 = no limit */
} tg_settings;

/* ---- policies and rules ---- */
enum { TG_POL_SYSTEM = 1 }; /* made from the installation: always enforced, also when the caller asks for shadow mode */
typedef struct {
    tg_text id, name;
    uint32_t version, mode, flags;           /* mode: TG_ENFORCE or TG_SHADOW; flags: TG_POL_* */
    tg_range tools, groups, orgs, agents;    /* CONSTS; empty = no limit */
    tg_range rules, scans;
} tg_policy_rec;

typedef struct {
    tg_text id, name, excerpt, response;     /* excerpt = citation.excerpt, response = effect_config.suggested_response */
    tg_text log_head;     /* JSON of this rule in the log up to and including "matched": */
    tg_text log_mid;      /* the JSON behind true/false, up to and including "details":" */
    tg_text log_citation; /* the JSON object of the citation (a part of log_mid, stored once) */
    uint32_t policy, effect; /* effect: TG_ALLOW .. TG_DENY */
    tg_range code;
} tg_rule_rec;

/* ---- condition program: one yes/no value, no stack, jumps only forward ---- */
enum tg_op {
    TG_OP_TRUE = 1,  /* value = yes */
    TG_OP_FALSE,     /* value = no */
    TG_OP_LEAF,      /* value = result of leaf `arg` */
    TG_OP_NOT,       /* value = not value */
    TG_OP_JF,        /* skip the next `arg` steps if value is no */
    TG_OP_JT         /* skip the next `arg` steps if value is yes */
};
typedef struct { uint32_t op, arg; } tg_step;

enum tg_leaf_kind {         /* every leaf looks at the values of `field` and is true if ANY value fits */
    TG_L_SCAN = 1,          /* a = scan */
    TG_L_CMP,               /* a = const, b = tg_cmp */
    TG_L_CMP_FIELD,         /* a = other field, b = tg_cmp */
    TG_L_IN,                /* a = first const, b = count: equal to any of them */
    TG_L_EXISTS,            /* there is a value; null counts */
    TG_L_TYPE,              /* a = mask of TG_T_*: the value has one of these types */
    TG_L_SIZE,              /* a = limit: the text has more than a bytes */
    TG_L_COUNT,             /* a = limit: the field has more than a values */
    TG_L_PATH,              /* a = first const, b = count: list of prefixes, see TG_LF_* */
    TG_L_PLUGIN             /* a = plug-in; an error of the plug-in counts as yes */
};
enum tg_cmp { TG_EQ = 1, TG_NE, TG_GT, TG_GE, TG_LT, TG_LE };
enum { TG_T_TEXT = 1, TG_T_NUMBER = 2, TG_T_BOOL = 4, TG_T_NULL = 8, TG_T_LIST = 16, TG_T_OBJECT = 32 };
enum {
    TG_LF_NOT_EACH = 1,     /* fits = "this value does NOT fit": true if any value is outside of the test */
    TG_LF_CLEAN = 2,        /* PATH: clean the path first (as Go filepath.Clean) */
    TG_LF_RESOLVE = 4,      /* PATH: compare the resolved path too */
    TG_LF_FAIL_FITS = 8,    /* PATH: a path that cannot be resolved fits */
    TG_LF_ABS_ONLY = 16,    /* PATH: values that are not absolute are under none of the prefixes */
    TG_LF_MAKE_ABS = 32,    /* PATH: make value and prefix absolute with call.cwd first */
    TG_LF_OUTSIDE = 64,     /* PATH: fits if one variant of the value is under none of the prefixes (an allow-list) */
    TG_LF_OPEN_SHIFT = 8    /* PATH: flags >> 8 = how many of the first prefixes are open parts: what is under them does not fit */
};
typedef struct { uint32_t kind, field, a, b, flags; tg_text detail; } tg_leaf;

/* ---- where values come from ---- */
enum tg_fixed_field { TG_F_TOOL, TG_F_GROUP, TG_F_AGENT, TG_F_SESSION, TG_F_ORG, TG_F_ENVELOPE, TG_F_CWD, TG_F_AMOUNT, TG_F_COUNT };
enum tg_transform {
    TG_X_NONE = 0,
    TG_X_AMOUNT,            /* one number: the rules of 0.8.1 for "amount" */
    TG_X_JOIN,              /* one text: the texts of all values with the ASCII character `arg` between them */
    TG_X_WRITES,            /* the files that a shell text may write to; arg = const: the lines of agents/shell.json, home */
    TG_X_MARKED,            /* the rest of every line that begins with one of the lines of the const `arg` */
    TG_X_WHOLE              /* a whole number: its text has all digits; anything else makes the call unreadable */
};
typedef struct {
    tg_text name;           /* only for messages and tests */
    uint32_t transform, arg;
    uint32_t dflt;          /* CONSTS: the value when the input has none; TG_NONE = the field is missing */
} tg_field;

enum { TG_N_FOLD = 1,       /* compare the key without letter case (ASCII) */
       TG_N_EACH = 2,       /* no key: belongs to every element of a list */
       TG_N_FIRST = 4,      /* no key: belongs to the first element of a list */
       TG_N_MERGE = 8 };    /* repeated fixed structures retain omitted members */
/* flags >> 8 = mask of TG_T_*, 0 = every type. With a mask, null at this place counts as "no value", and any other type
 * makes the input unreadable (TG_E_JSON), as in 0.8.1 for the fixed parts of a call. When a member is repeated, null
 * leaves the earlier value, unless the mask has TG_T_NULL or TG_T_LIST. */
#define TG_N_TYPES 8u
typedef struct {
    tg_text key;
    uint32_t flags;         /* TG_N_* | mask << TG_N_TYPES */
    uint32_t child, next;   /* NODES; always a larger index than this node; TG_NONE = none */
    tg_range fields;        /* INDEXES -> FIELDS: the value at this place is a value of these fields */
} tg_node;

typedef struct {
    tg_text text;           /* the text of the value in form A (Go %v) */
    uint32_t num[2];        /* the number as IEEE double, low half first */
    uint32_t is_num;        /* 1 = compare as a number when the other side is a number too */
    uint32_t type;          /* TG_T_*, for default values */
} tg_const;

/* ---- patterns ---- */
enum { TG_SCAN_TABLE = 0, TG_SCAN_PROG = 1 };
typedef struct { uint32_t field, kind, index; } tg_scan; /* index into TABLES or PROGS */

/* DATA at `data`: uint8_t class_of[256]; uint16_t next[states * stride].
 * State 0 = "never", state 1 = "found"; both lead only to themselves. `last`: one bit for each state (byte s>>3, bit
 * s&7): the pattern is found if the text ends in this state; bit 0 is 0, bit 1 is 1. */
typedef struct { uint32_t data, last, states, classes, stride, start; } tg_table;

enum tg_inst_op {
    TG_I_RANGE = 1,         /* a code point from a to b, then `next` */
    TG_I_SPLIT,             /* go on at a and at b */
    TG_I_LOOK,              /* a = TG_LOOK_*: holds here, then `next` */
    TG_I_MATCH,
    TG_I_FAIL,
    TG_I_SET                /* b disjoint, sorted pairs of code points at INDEXES[a], then next */
};
enum { TG_LOOK_START = 1, TG_LOOK_END, TG_LOOK_LINE_START, TG_LOOK_LINE_END, TG_LOOK_WORD, TG_LOOK_NOT_WORD };
typedef struct { uint32_t op, a, b, next; } tg_inst;     /* targets count from the first instruction of the program */
typedef struct { tg_range insts; uint32_t start, anchored; } tg_prog; /* anchored = 1: only at the start of the text */

/* ---- plug-ins and agent programs ---- */
typedef struct {
    tg_text name, path, sha256;   /* sha256 = 64 hex digits of the program file */
    tg_text settings;             /* a JSON object */
    tg_range fields;              /* INDEXES -> FIELDS */
    tg_range env;                 /* CONSTS: names of the environment variables it may see, sorted without letter case */
    uint32_t time_ms, max_output;
} tg_plugin;

typedef struct { tg_text native, tool, group; } tg_tool; /* native name in lower case -> name and group for the rules */

enum { TG_AN_STDERR = 1,      /* write to standard error instead of standard output */
       TG_AN_PLAIN = 2,       /* write the reason as it is; otherwise it is escaped for a JSON text */
       TG_AN_SILENT = 4 };    /* write nothing, only the exit code counts */
typedef struct { tg_text head, tail; uint32_t flags, exit_code; } tg_answer; /* head + reason + tail */
enum { TG_AG_KEEP_NAME = 1 }; /* use the tool name as it is: no lower case, no blanks removed, no tool table */
typedef struct {
    tg_text name;                                      /* "envelope", "claude", "codex", "antigravity" */
    tg_text agent_id, session_id, org_id;              /* used when the input has none */
    tg_text default_tool, default_group;
    tg_range tools;
    uint32_t root;                                     /* NODES: the place of the whole input */
    uint32_t flags;
    tg_answer allow, ask, deny;
} tg_agent;

#define TG_WORDS(type) (sizeof(type) / 4u)

/* Quick check against damaged files, not against people. `len` is a multiple of 4; missing bytes of the last block of
 * 32 count as zero. Test vectors are in crates/tg-policy/tests/compiler_tests.rs. */
static inline uint64_t tg_checksum(const void *data, uint32_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h[4] = { 0x9e3779b97f4a7c15u, 0xc2b2ae3d27d4eb4fu, 0x165667b19e3779f9u, 0x27d4eb2f165667c5u };
    // Work on whole blocks. Only the final partial block needs zero padding.
    uint8_t tail[32];
    for (uint32_t left = len; left;) {
        const uint8_t *block = p;
        if (left < 32) {
            memset(tail, 0, sizeof tail);
            memcpy(tail, p, left);
            block = tail;
            left = 0;
        } else {
            p += 32;
            left -= 32;
        }
        for (uint32_t k = 0; k < 4; k++) {
            uint64_t w;
            memcpy(&w, block + k * 8, sizeof w);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
            w = __builtin_bswap64(w);
#endif
            h[k] = (h[k] ^ w) * 0xff51afd7ed558ccdu;
            h[k] = h[k] << 29 | h[k] >> 35;
        }
    }
    uint64_t r = len;
    for (uint32_t k = 0; k < 4; k++) { r = (r ^ h[k]) * 0xc4ceb9fe1a85ec53u; r ^= r >> 32; }
    return r;
}

#endif
