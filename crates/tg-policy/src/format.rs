//! Binary format 2 constants, checksum, independent reader/validator, and dumper.
//! Mirrors engine/include/tg_format.h exactly.

use crate::Error;
use sha2::{Digest, Sha256};
use std::fmt::Write;

pub const TG_MAGIC: u32 = 0x3250_4754; // "TGP2"
pub const TG_FORMAT: u32 = 2;
pub const TG_NONE: u32 = 0xffff_ffff;

pub const TG_MAX_FILE: usize = 64 << 20;
pub const TG_MAX_POLICIES: u32 = 4096;
pub const TG_MAX_RULES: u32 = 65536;
pub const TG_MAX_FIELDS: u32 = 4096;
pub const TG_MAX_NODES: u32 = 65535;
pub const TG_MAX_SCANS: u32 = 65536;
pub const TG_MAX_LEAVES: u32 = 1048576;
pub const TG_MAX_CODE: u32 = 1048576;
pub const TG_MAX_CONSTS: u32 = 1048576;
pub const TG_MAX_INDEXES: u32 = 1048576;
pub const TG_MAX_STATES: u32 = 60000;
pub const TG_MAX_INSTS: u32 = 1048576;
pub const TG_MAX_PROG: u32 = 262144;
pub const TG_MAX_PLUGINS: u32 = 64;
pub const TG_MAX_ENV: u32 = 32;
pub const TG_MAX_AGENTS: u32 = 16;
pub const TG_MAX_TOOLS: u32 = 1024;

// Section indices
pub const TG_S_STRINGS: usize = 0;
pub const TG_S_DATA: usize = 1;
pub const TG_S_SETTINGS: usize = 2;
pub const TG_S_POLICIES: usize = 3;
pub const TG_S_RULES: usize = 4;
pub const TG_S_CODE: usize = 5;
pub const TG_S_LEAVES: usize = 6;
pub const TG_S_FIELDS: usize = 7;
pub const TG_S_NODES: usize = 8;
pub const TG_S_CONSTS: usize = 9;
pub const TG_S_INDEXES: usize = 10;
pub const TG_S_SCANS: usize = 11;
pub const TG_S_TABLES: usize = 12;
pub const TG_S_PROGS: usize = 13;
pub const TG_S_INSTS: usize = 14;
pub const TG_S_PLUGINS: usize = 15;
pub const TG_S_TOOLS: usize = 16;
pub const TG_S_AGENTS: usize = 17;
pub const TG_S_COUNT: usize = 18;

// Record sizes in 32-bit words. See engine/include/tg_format.h.
pub const HEADER_WORDS: usize = 50;
pub const HEADER_BYTES: usize = HEADER_WORDS * 4;
pub const SETTINGS_WORDS: usize = 10;
pub const POLICY_WORDS: usize = 19;
pub const RULE_WORDS: usize = 18;
pub const STEP_WORDS: usize = 2;
pub const LEAF_WORDS: usize = 7;
pub const FIELD_WORDS: usize = 5;
pub const NODE_WORDS: usize = 7;
pub const CONST_WORDS: usize = 6;
pub const SCAN_WORDS: usize = 3;
pub const TABLE_WORDS: usize = 6;
pub const INST_WORDS: usize = 4;
pub const PROG_WORDS: usize = 4;
pub const PLUGIN_WORDS: usize = 14;
pub const TOOL_WORDS: usize = 6;
pub const ANSWER_WORDS: usize = 6;
pub const AGENT_WORDS: usize = 34;

// Effects, modes, settings flags
pub const TG_ALLOW: u32 = 1;
pub const TG_FLAG: u32 = 2;
pub const TG_ASK: u32 = 3;
pub const TG_DENY: u32 = 4;

pub const TG_ENFORCE: u32 = 0;
pub const TG_SHADOW: u32 = 1;

pub const TG_SET_LOG_REQUIRED: u32 = 1;
pub const TG_SET_WINDOWS: u32 = 2;
pub const TG_SET_WATCH: u32 = 4;
pub const TG_SET_FOLD: u32 = 8;

pub const TG_POL_SYSTEM: u32 = 1;

// Condition opcodes
pub const TG_OP_TRUE: u32 = 1;
pub const TG_OP_FALSE: u32 = 2;
pub const TG_OP_LEAF: u32 = 3;
pub const TG_OP_NOT: u32 = 4;
pub const TG_OP_JF: u32 = 5;
pub const TG_OP_JT: u32 = 6;

// Leaf kinds
pub const TG_L_SCAN: u32 = 1;
pub const TG_L_CMP: u32 = 2;
pub const TG_L_CMP_FIELD: u32 = 3;
pub const TG_L_IN: u32 = 4;
pub const TG_L_EXISTS: u32 = 5;
pub const TG_L_TYPE: u32 = 6;
pub const TG_L_SIZE: u32 = 7;
pub const TG_L_COUNT: u32 = 8;
pub const TG_L_PATH: u32 = 9;
pub const TG_L_PLUGIN: u32 = 10;

// Comparisons
pub const TG_EQ: u32 = 1;
pub const TG_NE: u32 = 2;
pub const TG_GT: u32 = 3;
pub const TG_GE: u32 = 4;
pub const TG_LT: u32 = 5;
pub const TG_LE: u32 = 6;

// Value types
pub const TG_T_TEXT: u32 = 1;
pub const TG_T_NUMBER: u32 = 2;
pub const TG_T_BOOL: u32 = 4;
pub const TG_T_NULL: u32 = 8;
pub const TG_T_LIST: u32 = 16;
pub const TG_T_OBJECT: u32 = 32;
pub const TG_T_ALL: u32 = 63;

// Leaf flags
pub const TG_LF_NOT_EACH: u32 = 1;
pub const TG_LF_CLEAN: u32 = 2;
pub const TG_LF_RESOLVE: u32 = 4;
pub const TG_LF_FAIL_FITS: u32 = 8;
pub const TG_LF_ABS_ONLY: u32 = 16;
pub const TG_LF_MAKE_ABS: u32 = 32;
pub const TG_LF_OUTSIDE: u32 = 64;
pub const TG_LF_OPEN_SHIFT: u32 = 8;

// Fixed fields
pub const TG_F_TOOL: u32 = 0;
pub const TG_F_GROUP: u32 = 1;
pub const TG_F_AGENT: u32 = 2;
pub const TG_F_SESSION: u32 = 3;
pub const TG_F_ORG: u32 = 4;
pub const TG_F_ENVELOPE: u32 = 5;
pub const TG_F_CWD: u32 = 6;
pub const TG_F_AMOUNT: u32 = 7;
pub const TG_F_COUNT: u32 = 8;

// Field transforms
pub const TG_X_NONE: u32 = 0;
pub const TG_X_AMOUNT: u32 = 1;
pub const TG_X_JOIN: u32 = 2;
pub const TG_X_WRITES: u32 = 3;
pub const TG_X_MARKED: u32 = 4;
pub const TG_X_WHOLE: u32 = 5;

// Node flags
pub const TG_N_FOLD: u32 = 1;
pub const TG_N_MERGE: u32 = 8;
pub const TG_N_EACH: u32 = 2;
pub const TG_N_FIRST: u32 = 4;
pub const TG_N_TYPES: u32 = 8;

// Scan kinds
pub const TG_SCAN_TABLE: u32 = 0;
pub const TG_SCAN_PROG: u32 = 1;

// Program instructions
pub const TG_I_RANGE: u32 = 1;
pub const TG_I_SPLIT: u32 = 2;
pub const TG_I_LOOK: u32 = 3;
pub const TG_I_MATCH: u32 = 4;
pub const TG_I_FAIL: u32 = 5;
pub const TG_I_SET: u32 = 6;

pub const TG_LOOK_START: u32 = 1;
pub const TG_LOOK_END: u32 = 2;
pub const TG_LOOK_LINE_START: u32 = 3;
pub const TG_LOOK_LINE_END: u32 = 4;
pub const TG_LOOK_WORD: u32 = 5;
pub const TG_LOOK_NOT_WORD: u32 = 6;

// Answer and agent flags
pub const TG_AN_STDERR: u32 = 1;
pub const TG_AN_PLAIN: u32 = 2;
pub const TG_AN_SILENT: u32 = 4;
pub const TG_AG_KEEP_NAME: u32 = 1;

pub const SECTION_NAMES: [&str; TG_S_COUNT] = [
    "STRINGS", "DATA", "SETTINGS", "POLICIES", "RULES", "CODE", "LEAVES", "FIELDS", "NODES",
    "CONSTS", "INDEXES", "SCANS", "TABLES", "PROGS", "INSTS", "PLUGINS", "TOOLS", "AGENTS",
];

/// Exact Rust port of tg_checksum() from engine/include/tg_format.h.
pub fn tg_checksum(data: &[u8]) -> u64 {
    let len = data.len() as u32;
    let mut h: [u64; 4] = [
        0x9e37_79b9_7f4a_7c15,
        0xc2b2_ae3d_27d4_eb4f,
        0x1656_67b1_9e37_79f9,
        0x27d4_eb2f_1656_67c5,
    ];
    let mut i = 0u32;
    while i < len {
        for k in 0..4u32 {
            let mut w = 0u64;
            for b in 0..8u32 {
                let at = i + k * 8 + b;
                if at < len {
                    w |= u64::from(data[at as usize]) << (8 * b);
                }
            }
            h[k as usize] = (h[k as usize] ^ w).wrapping_mul(0xff51_afd7_ed55_8ccd);
            h[k as usize] = h[k as usize].rotate_left(29);
        }
        i = i.saturating_add(32);
    }
    let mut r = u64::from(len);
    for &x in &h {
        r = (r ^ x).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        r ^= r >> 32;
    }
    r
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextRef {
    pub off: u32,
    pub len: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeRef {
    pub first: u32,
    pub count: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct SectionDesc {
    pub off: u32,
    pub count: u32,
}

#[derive(Debug)]
pub struct ParsedFile<'a> {
    pub bytes: &'a [u8],
    pub sections: [SectionDesc; TG_S_COUNT],
    pub digest: [u8; 32],
    pub checksum: u64,
}

fn rd_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn rd_u16(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !($cond) {
            return Err(Error::new(format!($($arg)*)));
        }
    };
}

impl<'a> ParsedFile<'a> {
    /// Opens and validates every offset, index, range, table, program, and checksum.
    pub fn open(bytes: &'a [u8]) -> Result<Self, Error> {
        let len = bytes.len();
        ensure!(
            (HEADER_BYTES..=TG_MAX_FILE).contains(&len) && len.is_multiple_of(4),
            "bad size"
        );
        ensure!(rd_u32(bytes, 0) == TG_MAGIC, "bad magic");
        ensure!(rd_u32(bytes, 4) == TG_FORMAT, "unsupported format");
        ensure!(rd_u32(bytes, 8) as usize == len, "total_size mismatch");
        ensure!(rd_u32(bytes, 12) == 0, "nonzero header flags");
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[16..48]);
        let checksum = u64::from(rd_u32(bytes, 48)) | (u64::from(rd_u32(bytes, 52)) << 32);
        ensure!(
            tg_checksum(&bytes[HEADER_BYTES..]) == checksum,
            "checksum mismatch"
        );
        let mut hasher = Sha256::new();
        hasher.update(&bytes[0..16]);
        hasher.update([0u8; 40]);
        hasher.update(&bytes[56..]);
        ensure!(
            hasher.finalize().as_slice() == digest,
            "SHA-256 digest mismatch"
        );

        let mut sections = [SectionDesc { off: 0, count: 0 }; TG_S_COUNT];
        for (i, sec) in sections.iter_mut().enumerate() {
            let base = 56 + i * 8;
            sec.off = rd_u32(bytes, base);
            sec.count = rd_u32(bytes, base + 4);
        }

        const LIMITS: [(usize, u32); TG_S_COUNT] = [
            (1, TG_MAX_FILE as u32),
            (1, TG_MAX_FILE as u32),
            (SETTINGS_WORDS * 4, 1),
            (POLICY_WORDS * 4, TG_MAX_POLICIES),
            (RULE_WORDS * 4, TG_MAX_RULES),
            (STEP_WORDS * 4, TG_MAX_CODE),
            (LEAF_WORDS * 4, TG_MAX_LEAVES),
            (FIELD_WORDS * 4, TG_MAX_FIELDS),
            (NODE_WORDS * 4, TG_MAX_NODES),
            (CONST_WORDS * 4, TG_MAX_CONSTS),
            (4, TG_MAX_INDEXES),
            (SCAN_WORDS * 4, TG_MAX_SCANS),
            (TABLE_WORDS * 4, TG_MAX_SCANS),
            (PROG_WORDS * 4, TG_MAX_SCANS),
            (INST_WORDS * 4, TG_MAX_INSTS),
            (PLUGIN_WORDS * 4, TG_MAX_PLUGINS),
            (TOOL_WORDS * 4, TG_MAX_TOOLS),
            (AGENT_WORDS * 4, TG_MAX_AGENTS),
        ];

        for i in 0..TG_S_COUNT {
            let (rec_bytes, max_count) = LIMITS[i];
            let sec = sections[i];
            let name = SECTION_NAMES[i];
            ensure!(sec.off % 4 == 0, "section {name} unaligned");
            ensure!(sec.count <= max_count, "section {name} over limit");
            let byte_len = (sec.count as usize)
                .checked_mul(rec_bytes)
                .ok_or("size overflow")?;
            let end = (sec.off as usize)
                .checked_add(byte_len)
                .ok_or("end overflow")?;
            ensure!(
                (sec.off as usize) >= HEADER_BYTES && end <= len,
                "section {name} OOB"
            );
        }
        ensure!(sections[TG_S_SETTINGS].count == 1, "SETTINGS count != 1");
        ensure!(
            sections[TG_S_FIELDS].count >= TG_F_COUNT,
            "missing fixed fields"
        );
        ensure!(sections[TG_S_AGENTS].count >= 1, "missing envelope agent");

        let view = Self {
            bytes,
            sections,
            digest,
            checksum,
        };
        view.validate_contents()?;
        Ok(view)
    }

    pub fn sec_words(&self, sec: usize, idx: u32, rec_words: usize) -> usize {
        self.sections[sec].off as usize + (idx as usize) * rec_words * 4
    }

    pub fn word(&self, sec: usize, idx: u32, rec_words: usize, field: usize) -> u32 {
        rd_u32(self.bytes, self.sec_words(sec, idx, rec_words) + field * 4)
    }

    pub fn text_ref(&self, sec: usize, idx: u32, rec_words: usize, field: usize) -> TextRef {
        TextRef {
            off: self.word(sec, idx, rec_words, field),
            len: self.word(sec, idx, rec_words, field + 1),
        }
    }

    pub fn range_ref(&self, sec: usize, idx: u32, rec_words: usize, field: usize) -> RangeRef {
        RangeRef {
            first: self.word(sec, idx, rec_words, field),
            count: self.word(sec, idx, rec_words, field + 1),
        }
    }

    pub fn check_text(&self, t: TextRef, ctx: &str) -> Result<&'a str, Error> {
        let s = self.sections[TG_S_STRINGS];
        let end = (t.off as usize)
            .checked_add(t.len as usize)
            .ok_or_else(|| Error::new(format!("{ctx}: text overflow")))?;
        if end >= s.count as usize {
            return Err(Error::new(format!(
                "{ctx}: text {}..{} outside STRINGS ({})",
                t.off, end, s.count
            )));
        }
        let base = s.off as usize;
        if self.bytes[base + end] != 0 {
            return Err(Error::new(format!("{ctx}: missing NUL behind text")));
        }
        std::str::from_utf8(&self.bytes[base + t.off as usize..base + end])
            .map_err(|e| Error::new(format!("{ctx}: invalid UTF-8: {e}")))
    }

    fn check_range(&self, r: RangeRef, target_sec: usize, ctx: &str) -> Result<(), Error> {
        let end = (r.first as u64) + (r.count as u64);
        if end > u64::from(self.sections[target_sec].count) {
            return Err(Error::new(format!(
                "{ctx}: range {}..{} outside {} ({})",
                r.first, end, SECTION_NAMES[target_sec], self.sections[target_sec].count
            )));
        }
        Ok(())
    }

    fn text_at(
        &self,
        sec: usize,
        idx: u32,
        rec: usize,
        field: usize,
        ctx: &str,
    ) -> Result<&'a str, Error> {
        self.check_text(self.text_ref(sec, idx, rec, field), ctx)
    }

    fn check_field_indexes(
        &self,
        r: RangeRef,
        ctx: &str,
        owner: &str,
        i: u32,
    ) -> Result<(), Error> {
        self.check_range(r, TG_S_INDEXES, ctx)?;
        let n_fields = self.sections[TG_S_FIELDS].count;
        for k in r.first..r.first + r.count {
            let fid = self.word(TG_S_INDEXES, k, 1, 0);
            if fid >= n_fields {
                return Err(Error::new(format!(
                    "{owner}[{i}]: field {fid} out of range"
                )));
            }
        }
        Ok(())
    }

    fn validate_contents(&self) -> Result<(), Error> {
        let count = |sec: usize| self.sections[sec].count;
        let fail = |msg: String| Err(Error::new(msg));

        // Common text and range checks across all record-based sections.
        const TEXT_REFS: &[(usize, usize, usize, &str)] = &[
            (TG_S_SETTINGS, SETTINGS_WORDS, 0, "settings.engine"),
            (TG_S_SETTINGS, SETTINGS_WORDS, 2, "settings.policy_hash"),
            (TG_S_SETTINGS, SETTINGS_WORDS, 4, "settings.log_path"),
            (TG_S_CONSTS, CONST_WORDS, 0, "const.text"),
            (TG_S_FIELDS, FIELD_WORDS, 0, "field.name"),
            (TG_S_NODES, NODE_WORDS, 0, "node.key"),
            (TG_S_PLUGINS, PLUGIN_WORDS, 0, "plugin.name"),
            (TG_S_PLUGINS, PLUGIN_WORDS, 2, "plugin.path"),
            (TG_S_PLUGINS, PLUGIN_WORDS, 4, "plugin.sha256"),
            (TG_S_PLUGINS, PLUGIN_WORDS, 6, "plugin.settings"),
            (TG_S_LEAVES, LEAF_WORDS, 5, "leaf.detail"),
            (TG_S_POLICIES, POLICY_WORDS, 0, "policy.id"),
            (TG_S_POLICIES, POLICY_WORDS, 2, "policy.name"),
            (TG_S_RULES, RULE_WORDS, 0, "rule.id"),
            (TG_S_RULES, RULE_WORDS, 2, "rule.name"),
            (TG_S_RULES, RULE_WORDS, 4, "rule.excerpt"),
            (TG_S_RULES, RULE_WORDS, 6, "rule.response"),
            (TG_S_RULES, RULE_WORDS, 8, "rule.log_head"),
            (TG_S_RULES, RULE_WORDS, 10, "rule.log_mid"),
            (TG_S_RULES, RULE_WORDS, 12, "rule.log_citation"),
            (TG_S_TOOLS, TOOL_WORDS, 0, "tool.native"),
            (TG_S_TOOLS, TOOL_WORDS, 2, "tool.tool"),
            (TG_S_TOOLS, TOOL_WORDS, 4, "tool.group"),
            (TG_S_AGENTS, AGENT_WORDS, 0, "agent.name"),
            (TG_S_AGENTS, AGENT_WORDS, 2, "agent.agent_id"),
            (TG_S_AGENTS, AGENT_WORDS, 4, "agent.session_id"),
            (TG_S_AGENTS, AGENT_WORDS, 6, "agent.org_id"),
            (TG_S_AGENTS, AGENT_WORDS, 8, "agent.default_tool"),
            (TG_S_AGENTS, AGENT_WORDS, 10, "agent.default_group"),
        ];
        for &(sec, rec, f, ctx) in TEXT_REFS {
            for i in 0..count(sec) {
                self.text_at(sec, i, rec, f, ctx)?;
            }
        }
        const RANGE_REFS: &[(usize, usize, usize, usize, &str)] = &[
            (TG_S_PROGS, PROG_WORDS, 0, TG_S_INSTS, "prog.insts"),
            (TG_S_PLUGINS, PLUGIN_WORDS, 10, TG_S_CONSTS, "plugin.env"),
            (TG_S_POLICIES, POLICY_WORDS, 7, TG_S_CONSTS, "policy.tools"),
            (TG_S_POLICIES, POLICY_WORDS, 9, TG_S_CONSTS, "policy.groups"),
            (TG_S_POLICIES, POLICY_WORDS, 11, TG_S_CONSTS, "policy.orgs"),
            (
                TG_S_POLICIES,
                POLICY_WORDS,
                13,
                TG_S_CONSTS,
                "policy.agents",
            ),
            (TG_S_POLICIES, POLICY_WORDS, 15, TG_S_RULES, "policy.rules"),
            (TG_S_POLICIES, POLICY_WORDS, 17, TG_S_SCANS, "policy.scans"),
            (TG_S_RULES, RULE_WORDS, 16, TG_S_CODE, "rule.code"),
            (TG_S_AGENTS, AGENT_WORDS, 12, TG_S_TOOLS, "agent.tools"),
        ];
        for &(sec, rec, f, target, ctx) in RANGE_REFS {
            for i in 0..count(sec) {
                self.check_range(self.range_ref(sec, i, rec, f), target, ctx)?;
            }
        }

        // SETTINGS
        let sf = self.word(TG_S_SETTINGS, 0, SETTINGS_WORDS, 6);
        let cm = self.word(TG_S_SETTINGS, 0, SETTINGS_WORDS, 7);
        let ou = self.word(TG_S_SETTINGS, 0, SETTINGS_WORDS, 8);
        ensure!(sf & !15 == 0 && cm <= TG_SHADOW, "invalid settings");
        ensure!(
            matches!(ou, TG_ALLOW | TG_ASK | TG_DENY),
            "bad on_unreadable"
        );

        // CONSTS
        let n_consts = count(TG_S_CONSTS);
        for i in 0..n_consts {
            let is_num = self.word(TG_S_CONSTS, i, CONST_WORDS, 4);
            let ty = self.word(TG_S_CONSTS, i, CONST_WORDS, 5);
            ensure!(
                is_num <= 1 && ty != 0 && ty & !TG_T_ALL == 0,
                "bad const[{i}]"
            );
        }

        // FIELDS
        let n_fields = count(TG_S_FIELDS);
        for i in 0..n_fields {
            let tr = self.word(TG_S_FIELDS, i, FIELD_WORDS, 2);
            let arg = self.word(TG_S_FIELDS, i, FIELD_WORDS, 3);
            let dflt = self.word(TG_S_FIELDS, i, FIELD_WORDS, 4);
            ensure!(tr <= TG_X_WHOLE, "field[{i}]: bad transform");
            ensure!(tr != TG_X_JOIN || arg <= 127, "field[{i}]: arg");
            ensure!(
                !matches!(tr, TG_X_WRITES | TG_X_MARKED) || arg < n_consts,
                "field[{i}]: arg"
            );
            ensure!(dflt == TG_NONE || dflt < n_consts, "field[{i}]: bad dflt");
        }

        // NODES
        let n_nodes = count(TG_S_NODES);
        let node_mask = TG_N_FOLD | TG_N_EACH | TG_N_FIRST | TG_N_MERGE | (TG_T_ALL << TG_N_TYPES);
        for i in 0..n_nodes {
            let fl = self.word(TG_S_NODES, i, NODE_WORDS, 2);
            let ch = self.word(TG_S_NODES, i, NODE_WORDS, 3);
            let nx = self.word(TG_S_NODES, i, NODE_WORDS, 4);
            ensure!(fl & !node_mask == 0, "node[{i}]: bad flags");
            ensure!(
                ch == TG_NONE || (ch > i && ch < n_nodes),
                "node[{i}]: bad child"
            );
            ensure!(
                nx == TG_NONE || (nx > i && nx < n_nodes),
                "node[{i}]: bad next"
            );
            let fr = self.range_ref(TG_S_NODES, i, NODE_WORDS, 5);
            self.check_field_indexes(fr, "node.fields", "node", i)?;
        }

        // TABLES
        let data_sec = self.sections[TG_S_DATA];
        for i in 0..count(TG_S_TABLES) {
            let w = |f| self.word(TG_S_TABLES, i, TABLE_WORDS, f);
            let (data_off, last_off) = (w(0) as usize, w(1) as usize);
            let (states, classes, stride, start) = (w(2), w(3), w(4), w(5));
            ensure!(
                (2..=TG_MAX_STATES).contains(&states),
                "table[{i}]: bad states"
            );
            ensure!((1..=256).contains(&classes), "table[{i}]: bad classes");
            ensure!(
                stride >= classes && stride <= 256 && stride.is_power_of_two(),
                "bad stride"
            );
            ensure!(
                start < states && data_off.is_multiple_of(4),
                "table[{i}]: bad start/off"
            );
            let trans_b = (states as usize) * (stride as usize) * 2;
            let eoi_b = (states as usize).div_ceil(8);
            ensure!(
                data_off
                    .checked_add(256 + trans_b)
                    .is_some_and(|end| end <= data_sec.count as usize),
                "table[{i}]: data OOB"
            );
            ensure!(
                last_off
                    .checked_add(eoi_b)
                    .is_some_and(|end| end <= data_sec.count as usize),
                "table[{i}]: last OOB"
            );
            let base = data_sec.off as usize + data_off;
            for b in 0..256 {
                ensure!(
                    u32::from(self.bytes[base + b]) < classes,
                    "table[{i}]: bad class"
                );
            }
            let tbase = base + 256;
            for s in 0..states as usize {
                for c in 0..stride as usize {
                    let ns = u32::from(rd_u16(self.bytes, tbase + (s * stride as usize + c) * 2));
                    ensure!(ns < states, "table[{i}]: next OOB");
                    ensure!(
                        !(c < classes as usize && s <= 1 && ns != s as u32),
                        "bad absorb"
                    );
                }
            }
            ensure!(
                (self.bytes[data_sec.off as usize + last_off] & 3) == 2,
                "table[{i}]: eoi"
            );
        }

        // PROGS
        for i in 0..count(TG_S_PROGS) {
            let ir = self.range_ref(TG_S_PROGS, i, PROG_WORDS, 0);
            let start = self.word(TG_S_PROGS, i, PROG_WORDS, 2);
            let anchored = self.word(TG_S_PROGS, i, PROG_WORDS, 3);
            ensure!(
                (1..=TG_MAX_PROG).contains(&ir.count) && start < ir.count,
                "bad prog[{i}]"
            );
            ensure!(anchored <= 1, "prog[{i}]: bad anchored");
            for k in 0..ir.count {
                let w = |f| self.word(TG_S_INSTS, ir.first + k, INST_WORDS, f);
                let (op, a, b, next) = (w(0), w(1), w(2), w(3));
                let ok = match op {
                    TG_I_RANGE => a <= b && b <= 0x10ffff && next < ir.count,
                    TG_I_SET => {
                        let n = count(TG_S_INDEXES);
                        let at = |k| self.word(TG_S_INDEXES, k, 1, 0);
                        next < ir.count
                            && b != 0
                            && b <= n / 2
                            && a <= n - 2 * b
                            && (a..a + 2 * b).step_by(2).all(|j| {
                                at(j) <= at(j + 1)
                                    && at(j + 1) <= 0x10ffff
                                    && (j == a || at(j - 1) < at(j))
                            })
                    }
                    TG_I_SPLIT => a < ir.count && b < ir.count,
                    TG_I_LOOK => (TG_LOOK_START..=TG_LOOK_NOT_WORD).contains(&a) && next < ir.count,
                    TG_I_MATCH | TG_I_FAIL => true,
                    _ => false,
                };
                ensure!(ok, "prog[{i}].inst[{k}]: bad op/args");
            }
        }

        // SCANS
        for i in 0..count(TG_S_SCANS) {
            let field = self.word(TG_S_SCANS, i, SCAN_WORDS, 0);
            let kind = self.word(TG_S_SCANS, i, SCAN_WORDS, 1);
            let idx = self.word(TG_S_SCANS, i, SCAN_WORDS, 2);
            ensure!(field < n_fields, "scan[{i}]: field OOB");
            match kind {
                TG_SCAN_TABLE => ensure!(idx < count(TG_S_TABLES), "scan[{i}]: table OOB"),
                TG_SCAN_PROG => ensure!(idx < count(TG_S_PROGS), "scan[{i}]: prog OOB"),
                _ => return fail(format!("scan[{i}]: bad kind {kind}")),
            }
        }

        // PLUGINS
        for i in 0..count(TG_S_PLUGINS) {
            let sha = self.text_at(TG_S_PLUGINS, i, PLUGIN_WORDS, 4, "plugin.sha256")?;
            ensure!(
                sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
                "bad sha256"
            );
            let fr = self.range_ref(TG_S_PLUGINS, i, PLUGIN_WORDS, 8);
            self.check_field_indexes(fr, "plugin.fields", "plugin", i)?;
            let ec = self.range_ref(TG_S_PLUGINS, i, PLUGIN_WORDS, 10).count;
            ensure!(ec <= TG_MAX_ENV, "plugin[{i}]: too many env");
        }

        // LEAVES
        for i in 0..count(TG_S_LEAVES) {
            let w = |f| self.word(TG_S_LEAVES, i, LEAF_WORDS, f);
            let (kind, field, a, b, fl) = (w(0), w(1), w(2), w(3), w(4));
            let shift = TG_LF_OPEN_SHIFT;
            let open = if kind == TG_L_PATH { fl >> shift } else { 0 };
            ensure!(
                field < n_fields && (fl ^ open << shift) & !0x7f == 0 && open <= b,
                "leaf[{i}]: bad field/flags"
            );
            match kind {
                TG_L_SCAN => {
                    ensure!(a < count(TG_S_SCANS), "leaf[{i}]: scan OOB");
                    ensure!(
                        self.word(TG_S_SCANS, a, SCAN_WORDS, 0) == field,
                        "scan field"
                    );
                }
                TG_L_CMP => ensure!(a < n_consts && (TG_EQ..=TG_LE).contains(&b), "bad CMP"),
                TG_L_CMP_FIELD => ensure!(a < n_fields && (TG_EQ..=TG_LE).contains(&b), "CMP_F"),
                TG_L_IN | TG_L_PATH => {
                    self.check_range(RangeRef { first: a, count: b }, TG_S_CONSTS, "leaf.consts")?
                }
                TG_L_EXISTS | TG_L_SIZE | TG_L_COUNT => {}
                TG_L_TYPE => ensure!(a != 0 && a & !TG_T_ALL == 0, "leaf[{i}]: bad TYPE"),
                TG_L_PLUGIN => ensure!(a < count(TG_S_PLUGINS), "leaf[{i}]: plugin OOB"),
                _ => return fail(format!("leaf[{i}]: invalid kind {kind}")),
            }
        }

        // POLICIES + non-overlapping rules/scans
        let n_pols = count(TG_S_POLICIES);
        let mut seen_rule = vec![false; count(TG_S_RULES) as usize];
        let mut seen_scan = vec![false; count(TG_S_SCANS) as usize];
        let mut pol_scan_ranges = Vec::with_capacity(n_pols as usize);
        for i in 0..n_pols {
            ensure!(
                self.word(TG_S_POLICIES, i, POLICY_WORDS, 5) <= TG_SHADOW,
                "bad mode"
            );
            ensure!(
                self.word(TG_S_POLICIES, i, POLICY_WORDS, 6) & !TG_POL_SYSTEM == 0,
                "flags"
            );
            let rr = self.range_ref(TG_S_POLICIES, i, POLICY_WORDS, 15);
            let sr = self.range_ref(TG_S_POLICIES, i, POLICY_WORDS, 17);
            for r in rr.first..rr.first + rr.count {
                ensure!(!seen_rule[r as usize], "duplicate rule {r}");
                seen_rule[r as usize] = true;
            }
            let mut prev_field = 0u32;
            for k in 0..sr.count {
                let s = sr.first + k;
                ensure!(!seen_scan[s as usize], "duplicate scan {s}");
                seen_scan[s as usize] = true;
                let sf = self.word(TG_S_SCANS, s, SCAN_WORDS, 0);
                ensure!(k == 0 || sf >= prev_field, "policy[{i}]: unsorted scans");
                prev_field = sf;
            }
            pol_scan_ranges.push(sr);
        }

        // RULES + CODE
        for i in 0..count(TG_S_RULES) {
            let pol = self.word(TG_S_RULES, i, RULE_WORDS, 14);
            let eff = self.word(TG_S_RULES, i, RULE_WORDS, 15);
            let code = self.range_ref(TG_S_RULES, i, RULE_WORDS, 16);
            ensure!(
                pol < n_pols && (TG_ALLOW..=TG_DENY).contains(&eff),
                "bad rule[{i}]"
            );
            ensure!(code.count != 0, "rule[{i}]: empty code");
            let psr = pol_scan_ranges[pol as usize];
            for pc in 0..code.count {
                let op = self.word(TG_S_CODE, code.first + pc, STEP_WORDS, 0);
                let arg = self.word(TG_S_CODE, code.first + pc, STEP_WORDS, 1);
                match op {
                    TG_OP_TRUE | TG_OP_FALSE | TG_OP_NOT => {}
                    TG_OP_LEAF => {
                        ensure!(arg < count(TG_S_LEAVES), "rule[{i}]: leaf OOB");
                        if self.word(TG_S_LEAVES, arg, LEAF_WORDS, 0) == TG_L_SCAN {
                            let sidx = self.word(TG_S_LEAVES, arg, LEAF_WORDS, 2);
                            ensure!(
                                sidx >= psr.first && sidx < psr.first + psr.count,
                                "scan OOB"
                            );
                        }
                    }
                    TG_OP_JF | TG_OP_JT => {
                        ensure!(
                            u64::from(pc) + 1 + u64::from(arg) <= u64::from(code.count),
                            "jmp"
                        );
                    }
                    _ => return fail(format!("rule[{i}]: unknown op {op}")),
                }
            }
        }

        // AGENTS
        for i in 0..count(TG_S_AGENTS) {
            let name = self.text_at(TG_S_AGENTS, i, AGENT_WORDS, 0, "agent.name")?;
            ensure!(i != 0 || name == "envelope", "agent[0] != envelope");
            ensure!(
                self.word(TG_S_AGENTS, i, AGENT_WORDS, 14) < n_nodes,
                "agent root OOB"
            );
            ensure!(
                self.word(TG_S_AGENTS, i, AGENT_WORDS, 15) & !TG_AG_KEEP_NAME == 0,
                "flags"
            );
            for ans in 0..3 {
                let base = 16 + ans * ANSWER_WORDS;
                self.text_at(TG_S_AGENTS, i, AGENT_WORDS, base, "answer.head")?;
                self.text_at(TG_S_AGENTS, i, AGENT_WORDS, base + 2, "answer.tail")?;
                ensure!(
                    self.word(TG_S_AGENTS, i, AGENT_WORDS, base + 4) & !7 == 0,
                    "ans flags"
                );
            }
        }

        Ok(())
    }

    pub fn dump(&self) -> Result<String, Error> {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "TGP2 size={} checksum=0x{:016x}",
            self.bytes.len(),
            self.checksum
        );
        let eng = self.text_at(TG_S_SETTINGS, 0, SETTINGS_WORDS, 0, "engine")?;
        let ph = self.text_at(TG_S_SETTINGS, 0, SETTINGS_WORDS, 2, "hash")?;
        let lp = self.text_at(TG_S_SETTINGS, 0, SETTINGS_WORDS, 4, "log")?;
        let (cm, ou, tm) = (
            self.word(TG_S_SETTINGS, 0, SETTINGS_WORDS, 7),
            self.word(TG_S_SETTINGS, 0, SETTINGS_WORDS, 8),
            self.word(TG_S_SETTINGS, 0, SETTINGS_WORDS, 9),
        );
        let _ = writeln!(out, "settings: engine={eng} hash={ph} log={lp:?} caller_mode={cm} on_unreadable={ou} time_ms={tm}");
        for i in 0..TG_S_COUNT {
            let s = self.sections[i];
            let _ = writeln!(
                out,
                "  sec {:9} off={:<7} count={}",
                SECTION_NAMES[i], s.off, s.count
            );
        }
        let _ = writeln!(out, "fields ({}):", self.sections[TG_S_FIELDS].count);
        for i in 0..self.sections[TG_S_FIELDS].count {
            let name = self.text_at(TG_S_FIELDS, i, FIELD_WORDS, 0, "f")?;
            let (tr, arg, dflt) = (
                self.word(TG_S_FIELDS, i, FIELD_WORDS, 2),
                self.word(TG_S_FIELDS, i, FIELD_WORDS, 3),
                self.word(TG_S_FIELDS, i, FIELD_WORDS, 4),
            );
            let _ = writeln!(out, "  [{i}] {name} transform={tr} arg={arg} dflt={dflt}");
        }
        let _ = writeln!(out, "policies ({}):", self.sections[TG_S_POLICIES].count);
        for i in 0..self.sections[TG_S_POLICIES].count {
            let id = self.text_at(TG_S_POLICIES, i, POLICY_WORDS, 0, "p")?;
            let ver = self.word(TG_S_POLICIES, i, POLICY_WORDS, 4);
            let mode = self.word(TG_S_POLICIES, i, POLICY_WORDS, 5);
            let rr = self.range_ref(TG_S_POLICIES, i, POLICY_WORDS, 15);
            let sr = self.range_ref(TG_S_POLICIES, i, POLICY_WORDS, 17);
            let _ = writeln!(
                out,
                "  [{i}] {id} v{ver} mode={mode} rules={}..{} scans={}..{}",
                rr.first,
                rr.first + rr.count,
                sr.first,
                sr.first + sr.count
            );
            for r in rr.first..rr.first + rr.count {
                let rid = self.text_at(TG_S_RULES, r, RULE_WORDS, 0, "r")?;
                let eff = self.word(TG_S_RULES, r, RULE_WORDS, 15);
                let cr = self.range_ref(TG_S_RULES, r, RULE_WORDS, 16);
                let _ = writeln!(
                    out,
                    "    rule[{r}] {rid} effect={eff} code={}..{}",
                    cr.first,
                    cr.first + cr.count
                );
            }
        }
        let _ = writeln!(out, "agents ({}):", self.sections[TG_S_AGENTS].count);
        for i in 0..self.sections[TG_S_AGENTS].count {
            let name = self.text_at(TG_S_AGENTS, i, AGENT_WORDS, 0, "a")?;
            let tr = self.range_ref(TG_S_AGENTS, i, AGENT_WORDS, 12);
            let root = self.word(TG_S_AGENTS, i, AGENT_WORDS, 14);
            let _ = writeln!(
                out,
                "  [{i}] {name} root={root} tools={}..{}",
                tr.first,
                tr.first + tr.count
            );
        }
        Ok(out)
    }
}
