//! Compiles validated Tool Guard policies + settings + agent definitions into format 2 (.tgp).

mod agents;
mod classify;
mod envelope;

pub(crate) use agents::{readonly_tool_names, tool_list_regex};
pub(crate) use classify::{is_absolute_path, resolve_symlinks_best_effort, trim_go_space};
pub(crate) use envelope::{distinct, is_known_field_name, scalar};

pub use classify::lower;

use agents::{
    load_agent_defs, select_agent_allow, select_agent_ask, AnswerDef, FieldBinding, NodeTree,
};
use classify::outside_flag;
use envelope::{
    eval_cmp_zero, eval_eq_zero, go_format_value, known_envelope_field, ptr_struct_zero, DfltKind,
    ZeroVal,
};

use crate::domain::*;
use crate::format::*;
use crate::hash::{format_go_float, policy_set_hash, rule_log_fragments};
use crate::pattern::{
    eval_prog, eval_table, regex_escape, CompiledPattern, CompiledProg, CompiledTable, TableMemory,
};
use crate::yaml_load::parse_go_float;
use crate::Error;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::cell::OnceCell;
use std::collections::HashMap;

const SHELL_DATA_JSON: &str = include_str!("../../agents/shell.json");

#[derive(Deserialize)]
struct ShellDataDef {
    shell: Vec<String>,
    marks: Vec<String>,
}

const fn nf(flags: u32, type_mask: u32) -> u32 {
    flags | (type_mask << TG_N_TYPES)
}

type StepRec = [u32; STEP_WORDS];

struct Builder<'a> {
    settings: &'a Settings,
    memory: TableMemory,
    inst_count: usize,
    allow_call_fields: bool,
    marks_const: Option<u32>,
    strings: Vec<u8>,
    str_map: HashMap<String, TextRef>,
    consts: Vec<[u32; CONST_WORDS]>,
    fields: Vec<[u32; FIELD_WORDS]>,
    field_bindings: Vec<FieldBinding>,
    field_map: HashMap<String, u32>,
    leaves: Vec<[u32; LEAF_WORDS]>,
    code: Vec<StepRec>,
    scans: Vec<[u32; SCAN_WORDS]>,
    tables: Vec<CompiledTable>,
    progs: Vec<CompiledProg>,
    pat_cache: HashMap<String, (u32, u32)>, // raw_pat -> (TG_SCAN_TABLE|PROG, idx)
    plugins: Vec<[u32; PLUGIN_WORDS]>,
    bundled: OnceCell<Option<PluginConfig>>,
    indexes: Vec<u32>,
    rules: Vec<[u32; RULE_WORDS]>,
    policies: Vec<[u32; POLICY_WORDS]>,
}

#[derive(Default)]
struct PolicyScans {
    scans: Vec<(u32, u32, u32)>,
    map: HashMap<(u32, u32, u32), u32>,
    patches: Vec<(u32, u32)>,
}

fn leaf_step(lid: u32) -> Vec<StepRec> {
    vec![[TG_OP_LEAF, lid]]
}

fn not_leaf_step(lid: u32) -> Vec<StepRec> {
    vec![[TG_OP_LEAF, lid], [TG_OP_NOT, 0]]
}

fn emit_chain(parts: Vec<Vec<StepRec>>, empty_op: u32, jump_op: u32) -> Vec<StepRec> {
    if parts.is_empty() {
        return vec![[empty_op, 0]];
    }
    if parts.len() == 1 {
        return parts.into_iter().next().unwrap();
    }
    let total: usize = parts.iter().map(Vec::len).sum::<usize>() + (parts.len() - 1);
    let mut out = Vec::with_capacity(total);
    for (idx, part) in parts.iter().enumerate() {
        out.extend_from_slice(part);
        if idx + 1 < parts.len() {
            let remaining = total - out.len() - 1;
            out.push([jump_op, remaining as u32]);
        }
    }
    out
}

fn emit_and(parts: Vec<Vec<StepRec>>) -> Vec<StepRec> {
    emit_chain(parts, TG_OP_TRUE, TG_OP_JF)
}

fn emit_or(parts: Vec<Vec<StepRec>>) -> Vec<StepRec> {
    emit_chain(parts, TG_OP_FALSE, TG_OP_JT)
}

fn put_words(buf: &mut Vec<u8>, words: &[u32]) {
    for &w in words {
        buf.extend_from_slice(&w.to_le_bytes());
    }
}

fn align4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn begin_section(buf: &mut Vec<u8>, meta: &mut [(u32, u32); TG_S_COUNT], sec: usize, count: usize) {
    align4(buf);
    meta[sec] = (buf.len() as u32, count as u32);
}

fn write_records<const N: usize>(
    buf: &mut Vec<u8>,
    meta: &mut [(u32, u32); TG_S_COUNT],
    sec: usize,
    recs: &[[u32; N]],
) {
    begin_section(buf, meta, sec, recs.len());
    for rec in recs {
        put_words(buf, rec);
    }
}

impl<'a> Builder<'a> {
    fn new(settings: &'a Settings, quick: bool) -> Self {
        let mut b = Self {
            settings,
            memory: TableMemory::new(quick),
            inst_count: 0,
            allow_call_fields: false,
            marks_const: None,
            strings: Vec::new(),
            str_map: HashMap::new(),
            consts: Vec::new(),
            fields: Vec::new(),
            field_bindings: Vec::new(),
            field_map: HashMap::new(),
            leaves: Vec::new(),
            code: Vec::new(),
            scans: Vec::new(),
            tables: Vec::new(),
            progs: Vec::new(),
            pat_cache: HashMap::new(),
            plugins: Vec::new(),
            bundled: OnceCell::new(),
            indexes: Vec::new(),
            rules: Vec::new(),
            policies: Vec::new(),
        };
        // Pre-populate fixed fields 0..TG_F_COUNT.
        let fixed_names = [
            "tool_name",
            "tool_group",
            "agent_id",
            "session_id",
            "org_id",
            "envelope_id",
            "cwd",
            "amount",
        ];
        for (idx, name) in fixed_names.iter().enumerate() {
            let nref = b.intern(name);
            let (transform, dflt) = if idx == TG_F_AMOUNT as usize {
                (TG_X_AMOUNT, b.push_const_f64(0.0))
            } else if idx == TG_F_CWD as usize {
                (TG_X_NONE, TG_NONE)
            } else {
                // The names and ids of a call always exist (default "").
                (TG_X_NONE, b.push_const_str(""))
            };
            b.fields.push([nref.off, nref.len, transform, 0, dflt]);
            b.field_bindings.push(FieldBinding::Fixed);
            b.field_map.insert((*name).to_string(), idx as u32);
        }
        b
    }

    fn intern(&mut self, s: &str) -> TextRef {
        if let Some(&r) = self.str_map.get(s) {
            return r;
        }
        let off = self.strings.len() as u32;
        let len = s.len() as u32;
        self.strings.extend_from_slice(s.as_bytes());
        self.strings.push(0);
        let r = TextRef { off, len };
        self.str_map.insert(s.to_string(), r);
        r
    }

    fn push_const(&mut self, text: &str, num: f64, is_num: u32, ty: u32) -> u32 {
        let t = self.intern(text);
        let bits = num.to_bits();
        let id = self.consts.len() as u32;
        self.consts.push([
            t.off,
            t.len,
            (bits & 0xffff_ffff) as u32,
            (bits >> 32) as u32,
            is_num,
            ty,
        ]);
        id
    }

    fn push_const_zero(&mut self, z: ZeroVal) -> u32 {
        match z {
            ZeroVal::Num => self.push_const_f64(0.0),
            ZeroVal::Str => self.push_const_str(""),
            ZeroVal::Bool => self.push_const("false", 0.0, 0, TG_T_BOOL),
        }
    }

    fn push_const_str(&mut self, s: &str) -> u32 {
        let (num, is_num) = parse_go_float(s).map_or((0.0, 0), |f| (f, 1));
        self.push_const(s, num, is_num, TG_T_TEXT)
    }

    fn push_const_f64(&mut self, f: f64) -> u32 {
        self.push_const(&format_go_float(f), f, 1, TG_T_NUMBER)
    }

    fn push_const_value(&mut self, v: &Value) -> u32 {
        match v {
            Value::Null => self.push_const("<nil>", 0.0, 0, TG_T_NULL),
            Value::Bool(b) => self.push_const(if *b { "true" } else { "false" }, 0.0, 0, TG_T_BOOL),
            Value::Int(n) => self.push_const(&n.to_string(), *n as f64, 1, TG_T_NUMBER),
            Value::Float(f) => self.push_const_f64(*f),
            Value::String(s) => self.push_const_str(s),
            Value::Array(_) => self.push_const(&go_format_value(v), 0.0, 0, TG_T_LIST),
            Value::Object(_) => self.push_const(&go_format_value(v), 0.0, 0, TG_T_OBJECT),
        }
    }

    fn push_const_str_list(&mut self, list: &[String]) -> RangeRef {
        if list.is_empty() {
            return RangeRef { first: 0, count: 0 };
        }
        let first = self.consts.len() as u32;
        for s in list {
            self.push_const(s, 0.0, 0, TG_T_TEXT);
        }
        RangeRef {
            first,
            count: list.len() as u32,
        }
    }

    /// The words that the shell reader needs. Two inner fields of the system policies
    /// look only at some programs: `tg` itself, and the ones that copy into a folder.
    fn shell_const(&mut self, field: &str) -> Result<u32, Error> {
        let data: ShellDataDef = serde_json::from_str(SHELL_DATA_JSON)
            .map_err(|e| Error::only_new(format!("parse embedded shell.json: {e}")))?;
        if data.shell.len() != 8 {
            return Err(Error::only_new(
                "embedded shell.json must have 8 shell lines",
            ));
        }
        let mut lines = data.shell;
        match field {
            "call.own_commands" => lines[0] = "tg".into(),
            "call.copy_targets" => lines[0] = "cp mv install ln".into(),
            _ => {}
        }
        lines.push(
            self.settings
                .shell_home
                .trim_end_matches(['\r', '\n'])
                .to_string(),
        );
        Ok(self.push_const_str(&lines.join("\n")))
    }

    fn patch_marks_const(&mut self) -> Result<u32, Error> {
        if let Some(id) = self.marks_const {
            return Ok(id);
        }
        let data: ShellDataDef = serde_json::from_str(SHELL_DATA_JSON)
            .map_err(|e| Error::only_new(format!("parse embedded shell.json: {e}")))?;
        let id = self.push_const_str(&data.marks.join("\n"));
        self.marks_const = Some(id);
        Ok(id)
    }

    fn push_field(
        &mut self,
        key: &str,
        transform: u32,
        arg: u32,
        dflt: u32,
        binding: FieldBinding,
    ) -> Result<u32, Error> {
        if let Some(&id) = self.field_map.get(key) {
            return Ok(id);
        }
        if self.fields.len() >= TG_MAX_FIELDS as usize {
            return Err(Error::only_new(format!(
                "field count exceeds {TG_MAX_FIELDS}"
            )));
        }
        let nref = self.intern(key);
        let id = self.fields.len() as u32;
        self.fields.push([nref.off, nref.len, transform, arg, dflt]);
        self.field_bindings.push(binding);
        self.field_map.insert(key.to_string(), id);
        Ok(id)
    }

    fn intern_synthetic_field(&mut self, key: &str, binding: FieldBinding) -> Result<u32, Error> {
        self.push_field(key, TG_X_NONE, 0, TG_NONE, binding)
    }

    fn intern_field(&mut self, raw_name: &str) -> Result<u32, Error> {
        if raw_name == "reversibility" || raw_name == "reversibility_risk" {
            return Err(Error::only_new(format!(
                "field {raw_name:?} is removed in 0.9.0; use the new policies/irreversibility_floor.yaml or rules on tools and commands"
            )));
        }
        if self.allow_call_fields {
            match raw_name {
                "call.cwd" => return Ok(TG_F_CWD),
                "call.shell_writes" | "call.own_commands" | "call.copy_targets" => {
                    if let Some(&id) = self.field_map.get(raw_name) {
                        return Ok(id);
                    }
                    let arg = self.shell_const(raw_name)?;
                    return self.push_field(
                        raw_name,
                        TG_X_WRITES,
                        arg,
                        TG_NONE,
                        FieldBinding::CallShellWrites,
                    );
                }
                "call.shell_command" => {
                    return self.intern_synthetic_field(
                        "call.shell_command",
                        FieldBinding::CallShellCommand,
                    );
                }
                "call.file_targets" => {
                    return self.intern_synthetic_field(
                        "call.file_targets",
                        FieldBinding::CallFileTargets,
                    );
                }
                "call.patch_files" => {
                    let arg = self.patch_marks_const()?;
                    return self.push_field(
                        "call.patch_files",
                        TG_X_MARKED,
                        arg,
                        TG_NONE,
                        FieldBinding::CallPatchFiles,
                    );
                }
                _ => {}
            }
        }
        if let Some(&id) = self.field_map.get(raw_name) {
            return Ok(id);
        }
        if self.fields.len() >= TG_MAX_FIELDS as usize {
            return Err(Error::only_new(format!(
                "field count exceeds {TG_MAX_FIELDS}"
            )));
        }

        // Bind fixed envelope fields before considering user parameters.
        if let Some((path, transform, arg, dflt_kind)) = known_envelope_field(raw_name) {
            let dflt = match dflt_kind {
                DfltKind::None => TG_NONE,
                DfltKind::EmptyStr => self.push_const_str(""),
                DfltKind::Zero => self.push_const_f64(0.0),
            };
            return self.push_field(
                raw_name,
                transform,
                arg,
                dflt,
                FieldBinding::EnvelopePath(path),
            );
        }

        let binding = if let Some(rest) = raw_name.strip_prefix("parameters.") {
            FieldBinding::ParamExact(rest.to_string())
        } else if let Some(rest) = raw_name.strip_prefix("context.agent_supplied.") {
            FieldBinding::AgentSupplied(rest.to_string())
        } else {
            // Unknown/custom field: stays unbound (always missing, matching 0.8.1 resolveField).
            FieldBinding::Fixed
        };
        self.push_field(raw_name, TG_X_NONE, 0, TG_NONE, binding)
    }

    fn intern_ptr_parent(&mut self, parent_key: &'static str) -> Result<u32, Error> {
        let o = nf(TG_N_FOLD | TG_N_MERGE, TG_T_OBJECT);
        let nullable = nf(TG_N_FOLD | TG_N_MERGE, TG_T_OBJECT | TG_T_NULL); // null forgets an earlier value
        self.intern_synthetic_field(
            &format!("$parent:{parent_key}"),
            FieldBinding::EnvelopePath(vec![
                ("context", o),
                ("verified", o),
                (parent_key, nullable),
            ]),
        )
    }

    fn wrap_ptr_default(
        &mut self,
        field: u32,
        ptr_parent: Option<u32>,
        zero_true: bool,
        base: Vec<StepRec>,
    ) -> Result<Vec<StepRec>, Error> {
        let (Some(pfield), true) = (ptr_parent, zero_true) else {
            return Ok(base);
        };
        let l_p = self.leaf(TG_L_EXISTS, pfield, 0, 0, 0, "")?;
        let l_f = self.leaf(TG_L_EXISTS, field, 0, 0, 0, "")?;
        Ok(emit_or(vec![
            base,
            emit_and(vec![leaf_step(l_p), not_leaf_step(l_f)]),
        ]))
    }

    fn eval_compiled_pat(&self, kind: u32, idx: u32, text: &[u8]) -> bool {
        if kind == TG_SCAN_TABLE {
            eval_table(&self.tables[idx as usize], text)
        } else {
            eval_prog(&self.progs[idx as usize], text)
        }
    }

    fn compile_pat(&mut self, raw_pat: &str) -> Result<(u32, u32), Error> {
        if let Some(&cached) = self.pat_cache.get(raw_pat) {
            return Ok(cached);
        }
        let res = match self.memory.compile(raw_pat)? {
            CompiledPattern::Table(t) => {
                let idx = self.tables.len() as u32;
                self.tables.push(*t);
                (TG_SCAN_TABLE, idx)
            }
            CompiledPattern::Prog(p) => {
                self.inst_count += p.insts.len();
                if self.inst_count > TG_MAX_INSTS as usize {
                    return Err(Error::only_new(format!(
                        "all patterns together need more than {TG_MAX_INSTS} steps"
                    )));
                }
                let idx = self.progs.len() as u32;
                self.progs.push(p);
                (TG_SCAN_PROG, idx)
            }
        };
        self.pat_cache.insert(raw_pat.to_string(), res);
        Ok(res)
    }

    fn leaf(
        &mut self,
        kind: u32,
        field: u32,
        a: u32,
        b: u32,
        flags: u32,
        detail: &str,
    ) -> Result<u32, Error> {
        let detail = self.intern(detail);
        self.leaf_ref(kind, field, a, b, flags, detail)
    }

    fn leaf_ref(
        &mut self,
        kind: u32,
        field: u32,
        a: u32,
        b: u32,
        flags: u32,
        detail: TextRef,
    ) -> Result<u32, Error> {
        if self.leaves.len() >= TG_MAX_LEAVES as usize {
            return Err(Error::only_new(format!(
                "leaf count exceeds {TG_MAX_LEAVES}"
            )));
        }
        let id = self.leaves.len() as u32;
        self.leaves
            .push([kind, field, a, b, flags, detail.off, detail.len]);
        Ok(id)
    }

    fn emit_scan_leaf(
        &mut self,
        field: u32,
        raw_pat: &str,
        detail: &str,
        ps: &mut PolicyScans,
    ) -> Result<u32, Error> {
        let (kind, pat_idx) = self.compile_pat(raw_pat)?;
        let key = (field, kind, pat_idx);
        let local_idx = *ps.map.entry(key).or_insert_with(|| {
            let i = ps.scans.len() as u32;
            ps.scans.push(key);
            i
        });
        let leaf_id = self.leaf(TG_L_SCAN, field, 0, 0, 0, detail)?;
        ps.patches.push((leaf_id, local_idx));
        Ok(leaf_id)
    }

    fn scan_step(
        &mut self,
        field: u32,
        raw_pat: &str,
        detail: &str,
        ps: &mut PolicyScans,
        negate: bool,
    ) -> Result<Vec<StepRec>, Error> {
        let lid = self.emit_scan_leaf(field, raw_pat, detail, ps)?;
        Ok(if negate {
            not_leaf_step(lid)
        } else {
            leaf_step(lid)
        })
    }

    fn compile_policy(&mut self, pol: &Policy, is_system: bool) -> Result<(), Error> {
        self.allow_call_fields = is_system || pol.schema_version >= 2;
        let pol_idx = self.policies.len() as u32;
        let id_ref = self.intern(&pol.policy_id);
        let name_ref = self.intern(&pol.name);
        let tools_r = self.push_const_str_list(&pol.scope.tool_names);
        let groups_r = self.push_const_str_list(&pol.scope.tool_groups);
        let orgs_r = self.push_const_str_list(&pol.scope.org_ids);
        let agents_r = self.push_const_str_list(&pol.scope.agent_ids);

        let rules_first = self.rules.len() as u32;
        let mut ps = PolicyScans::default();

        for rule in &pol.rules {
            if !rule.is_enabled() {
                continue;
            }
            let eff = Effect::parse(&rule.effect)
                .ok_or_else(|| Error::new(format!("unknown effect {:?}", rule.effect)))?;
            let steps = self
                .compile_cond(&rule.conditions, &mut ps, false)
                .map_err(|e| {
                    e.at(format!(
                        "policy {:?} rule {:?}",
                        pol.policy_id, rule.rule_id
                    ))
                })?;
            let code_first = self.code.len() as u32;
            self.code.extend_from_slice(&steps);
            let (lh, lm, lc) = rule_log_fragments(pol, rule);
            let r_id = self.intern(&rule.rule_id);
            let r_name = self.intern(&rule.name);
            let r_exc = self.intern(&rule.citation.excerpt);
            let r_resp = self.intern(&rule.effect_config.suggested_response);
            let r_lh = self.intern(&lh);
            let r_lm = self.intern(&lm);
            let r_lc = self.intern(&lc);
            self.rules.push([
                r_id.off,
                r_id.len,
                r_name.off,
                r_name.len,
                r_exc.off,
                r_exc.len,
                r_resp.off,
                r_resp.len,
                r_lh.off,
                r_lh.len,
                r_lm.off,
                r_lm.len,
                r_lc.off,
                r_lc.len,
                pol_idx,
                eff.code(),
                code_first,
                steps.len() as u32,
            ]);
        }

        // Sort this policy's scans by field id and patch TG_L_SCAN leaves to final global scan indices.
        let mut order: Vec<usize> = (0..ps.scans.len()).collect();
        order.sort_by_key(|&i| (ps.scans[i].0, i));
        let scans_first = self.scans.len() as u32;
        let mut local_to_global = vec![0u32; ps.scans.len()];
        for (pos, &orig_idx) in order.iter().enumerate() {
            let (field, kind, index) = ps.scans[orig_idx];
            local_to_global[orig_idx] = scans_first + (pos as u32);
            self.scans.push([field, kind, index]);
        }
        for (leaf_idx, local_idx) in ps.patches {
            self.leaves[leaf_idx as usize][2] = local_to_global[local_idx as usize];
        }

        let mode = if self.settings.watch || matches!(pol.mode, PolicyMode::Shadow) {
            TG_SHADOW
        } else {
            TG_ENFORCE
        };
        let flags = if is_system && !self.settings.watch {
            TG_POL_SYSTEM
        } else {
            0
        };
        let version = u32::try_from(pol.version).map_err(|_| {
            Error::only_new(format!(
                "policy {:?}: version {} must fit in 32 bits (0..={})",
                pol.policy_id,
                pol.version,
                u32::MAX
            ))
        })?;
        self.policies.push([
            id_ref.off,
            id_ref.len,
            name_ref.off,
            name_ref.len,
            version,
            mode,
            flags,
            tools_r.first,
            tools_r.count,
            groups_r.first,
            groups_r.count,
            orgs_r.first,
            orgs_r.count,
            agents_r.first,
            agents_r.count,
            rules_first,
            (self.rules.len() as u32) - rules_first,
            scans_first,
            ps.scans.len() as u32,
        ]);
        Ok(())
    }

    fn compile_cond(
        &mut self,
        c: &Condition,
        ps: &mut PolicyScans,
        negated: bool,
    ) -> Result<Vec<StepRec>, Error> {
        self.emit_condition(c, ps, negated).map_err(|e| {
            c.at(
                if c.plugin.is_some() {
                    "plugin"
                } else {
                    "value"
                },
                e,
            )
        })
    }
    fn emit_condition(
        &mut self,
        c: &Condition,
        ps: &mut PolicyScans,
        negated: bool,
    ) -> Result<Vec<StepRec>, Error> {
        if !c.and.is_empty() {
            let parts = c
                .and
                .iter()
                .map(|sub| self.compile_cond(sub, ps, negated))
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(emit_and(parts));
        }
        if !c.or.is_empty() {
            let parts =
                c.or.iter()
                    .map(|sub| self.compile_cond(sub, ps, negated))
                    .collect::<Result<Vec<_>, _>>()?;
            return Ok(emit_or(parts));
        }
        if let Some(ref sub) = c.not {
            if condition_contains_plugin(sub) {
                return Err(Error::new("a plug-in condition may not stand under `not`"));
            }
            if let Some(op) = condition_contains_path_op(sub) {
                let alt = if op == "inside" { "outside" } else { "inside" };
                return Err(Error::new(format!(
                    "operator {op:?} may not stand under `not`; use {alt:?} instead"
                )));
            }
            let mut steps = self.compile_cond(sub, ps, !negated)?;
            steps.push([TG_OP_NOT, 0]);
            return Ok(steps);
        }

        // Classifiers
        if let Some(ref dialect) = c.sql_classify {
            return Err(Error::only_new(format!(
                "sql_classify (dialect {:?}) is removed in 0.9.0; replace it with the SQL policy file for your dialect (e.g. policies/sql/{}.yaml)",
                dialect,
                if dialect.is_empty() { "postgres" } else { dialect.as_str() }
            )));
        }
        if let Some(ref pc) = c.path_classify {
            return self.compile_path_classify(pc, ps);
        }
        if let Some(ref wc) = c.write_classify {
            return self.compile_write_classify(wc, ps);
        }
        if let Some(ref hc) = c.http_classify {
            return self.compile_http_classify(hc, ps);
        }
        if let Some(ref sc) = c.shell_classify {
            return self.compile_shell_classify(sc, ps);
        }
        if let Some(ref plugin) = c.plugin {
            let settings =
                serde_json::to_string(&plugin.settings).map_err(|e| Error::new(e.to_string()))?;
            return self.compile_plugin(&plugin.name, &plugin.fields, &settings, 0, "");
        }
        if let Some(ref lc) = c.llm_classify {
            return self.compile_llm_classify(lc);
        }
        if let Some(mask) = c.type_mask {
            let field = self.intern_field(&c.field)?;
            return Ok(leaf_step(self.leaf(TG_L_TYPE, field, mask, 0, 0, "")?));
        }
        if c.field.is_empty() && c.operator.is_empty() {
            return Ok(vec![[TG_OP_TRUE, 0]]);
        }
        if self.allow_call_fields && c.field == "call.writes" {
            return self.compile_call_writes_cond(c, ps);
        }
        if matches!(c.operator.as_str(), "inside" | "outside") {
            if !self.allow_call_fields {
                return Err(Error::new(format!(
                    "operator {:?} requires schema_version 2",
                    c.operator
                )));
            }
            let prefixes = self.folder_prefixes(c)?;
            let field = self.intern_field(&c.field)?;
            let is_call_stream = matches!(
                c.field.as_str(),
                "call.shell_writes" | "call.file_targets" | "call.patch_files"
            );
            let abs_only = if c.field == "call.file_targets" {
                TG_LF_ABS_ONLY
            } else {
                0
            };
            let flags = (c.open.len() as u32) << TG_LF_OPEN_SHIFT | outside_flag(c) | abs_only;
            let folders = [c.open.as_slice(), &prefixes].concat();
            return self.emit_path_op(field, &folders, flags, is_call_stream, ps);
        }

        let field = self.intern_field(&c.field)?;
        let ptr_f = match ptr_struct_zero(&c.field) {
            Some((pk, zv)) => Some((self.intern_ptr_parent(pk)?, zv)),
            None => None,
        };
        match c.operator.as_str() {
            "eq" | "neq" | "gt" | "gte" | "lt" | "lte" => {
                let val = c
                    .value
                    .as_ref()
                    .ok_or_else(|| Error::new("missing value for comparison"))?;
                let cid = self.push_const_value(val);
                let cmp = match c.operator.as_str() {
                    "eq" => TG_EQ,
                    "neq" => TG_NE,
                    "gt" => TG_GT,
                    "gte" => TG_GE,
                    "lt" => TG_LT,
                    "lte" => TG_LE,
                    _ => unreachable!(),
                };
                let base = leaf_step(self.leaf(TG_L_CMP, field, cid, cmp, 0, "")?);
                match ptr_f {
                    Some((pf, zv)) => self.wrap_ptr_default(
                        field,
                        Some(pf),
                        eval_cmp_zero(zv, val, cmp, negated),
                        base,
                    ),
                    None => Ok(base),
                }
            }
            "gt_field" | "lt_field" => {
                let Some(Value::String(other_name)) = c.value.as_ref() else {
                    return Err(Error::new("gt_field/lt_field requires string field name"));
                };
                let other = self.intern_field(other_name)?;
                let ptr_g = match ptr_struct_zero(other_name) {
                    Some((pk, zv)) => Some((self.intern_ptr_parent(pk)?, zv)),
                    None => None,
                };
                let (cmp, rev_cmp) = if c.operator == "gt_field" {
                    (TG_GT, TG_LT)
                } else {
                    (TG_LT, TG_GT)
                };
                let mut alts = vec![leaf_step(self.leaf(
                    TG_L_CMP_FIELD,
                    field,
                    other,
                    cmp,
                    0,
                    "",
                )?)];
                if let Some((pf, zf)) = ptr_f {
                    let zc = self.push_const_zero(zf);
                    alts.push(emit_and(vec![
                        leaf_step(self.leaf(TG_L_EXISTS, pf, 0, 0, 0, "")?),
                        not_leaf_step(self.leaf(TG_L_EXISTS, field, 0, 0, 0, "")?),
                        leaf_step(self.leaf(TG_L_CMP, other, zc, rev_cmp, 0, "")?),
                    ]));
                }
                if let Some((pg, zg)) = ptr_g {
                    let zc = self.push_const_zero(zg);
                    alts.push(emit_and(vec![
                        leaf_step(self.leaf(TG_L_EXISTS, pg, 0, 0, 0, "")?),
                        not_leaf_step(self.leaf(TG_L_EXISTS, other, 0, 0, 0, "")?),
                        leaf_step(self.leaf(TG_L_CMP, field, zc, cmp, 0, "")?),
                    ]));
                }
                if let (Some((pf, zf)), Some((pg, zg))) = (ptr_f, ptr_g) {
                    if eval_cmp_zero(zf, &zg.to_value(), cmp, negated) {
                        alts.push(emit_and(vec![
                            leaf_step(self.leaf(TG_L_EXISTS, pf, 0, 0, 0, "")?),
                            not_leaf_step(self.leaf(TG_L_EXISTS, field, 0, 0, 0, "")?),
                            leaf_step(self.leaf(TG_L_EXISTS, pg, 0, 0, 0, "")?),
                            not_leaf_step(self.leaf(TG_L_EXISTS, other, 0, 0, 0, "")?),
                        ]));
                    }
                }
                Ok(emit_or(alts))
            }
            "in" | "not_in" => {
                let items = extract_in_items(c.value.as_ref())?;
                let is_not = c.operator == "not_in";
                if items.is_empty() {
                    return Ok(vec![[if is_not { TG_OP_TRUE } else { TG_OP_FALSE }, 0]]);
                }
                let first = self.consts.len() as u32;
                for it in items {
                    self.push_const_value(it);
                }
                let mut steps =
                    leaf_step(self.leaf(TG_L_IN, field, first, items.len() as u32, 0, "")?);
                if let Some((pf, zv)) = ptr_f {
                    let zt = items.iter().any(|it| eval_eq_zero(zv, it));
                    steps = self.wrap_ptr_default(field, Some(pf), zt, steps)?;
                }
                if is_not {
                    steps.push([TG_OP_NOT, 0]);
                }
                Ok(steps)
            }
            "contains" | "not_contains" => {
                let Some(Value::String(s)) = c.value.as_ref() else {
                    return Err(Error::new("contains requires string value"));
                };
                let mut steps = self.scan_step(field, &regex_escape(s), "", ps, false)?;
                if let Some((pf, zv)) = ptr_f {
                    steps = self.wrap_ptr_default(
                        field,
                        Some(pf),
                        zv.as_text().contains(s.as_str()),
                        steps,
                    )?;
                }
                if c.operator == "not_contains" {
                    steps.push([TG_OP_NOT, 0]);
                }
                Ok(steps)
            }
            "starts_with" | "ends_with" => {
                let is_start = c.operator == "starts_with";
                let Some(Value::String(s)) = c.value.as_ref() else {
                    return Err(Error::new(format!("{} requires string value", c.operator)));
                };
                let pat = if is_start {
                    format!("\\A{}", regex_escape(s))
                } else {
                    format!("{}\\z", regex_escape(s))
                };
                let base = self.scan_step(field, &pat, "", ps, false)?;
                match ptr_f {
                    Some((pf, zv)) => {
                        let zt = if is_start {
                            zv.as_text().starts_with(s.as_str())
                        } else {
                            zv.as_text().ends_with(s.as_str())
                        };
                        self.wrap_ptr_default(field, Some(pf), zt, base)
                    }
                    None => Ok(base),
                }
            }
            "regex" => {
                let Some(Value::String(s)) = c.value.as_ref() else {
                    return Err(Error::new("regex requires string value"));
                };
                let (kind, pidx) = self.compile_pat(s)?;
                let base = self.scan_step(field, s, "", ps, false)?;
                match ptr_f {
                    Some((pf, zv)) => {
                        let zt = self.eval_compiled_pat(kind, pidx, zv.as_text().as_bytes());
                        self.wrap_ptr_default(field, Some(pf), zt, base)
                    }
                    None => Ok(base),
                }
            }
            "exists" => {
                let want = match c.value.as_ref() {
                    None | Some(Value::Null) => true,
                    Some(Value::Bool(b)) => *b,
                    _ => return Err(Error::new("exists requires optional bool value")),
                };
                let lid = self.leaf(TG_L_EXISTS, ptr_f.map_or(field, |(pf, _)| pf), 0, 0, 0, "")?;
                Ok(if want {
                    leaf_step(lid)
                } else {
                    not_leaf_step(lid)
                })
            }
            other => Err(Error::new(format!("unsupported operator {other:?}"))),
        }
    }
}

fn extract_in_items(v: Option<&Value>) -> Result<&[Value], Error> {
    match v {
        Some(Value::Array(xs)) => Ok(xs),
        _ => Err(Error::new("in/not_in requires a list value")),
    }
}

fn condition_contains_path_op(c: &Condition) -> Option<&str> {
    c.nodes()
        .map(|n| n.operator.as_str())
        .find(|s| matches!(*s, "inside" | "outside"))
}
fn condition_contains_plugin(c: &Condition) -> bool {
    c.nodes()
        .any(|n| n.llm_classify.is_some() || n.plugin.is_some())
}

fn approved_sorted(policies: &[Policy]) -> Vec<&Policy> {
    let mut out: Vec<&Policy> = policies
        .iter()
        .filter(|p| p.status == PolicyStatus::Approved)
        .collect();
    out.sort_by_key(|p| if p.priority == 0 { 100 } else { p.priority });
    out
}

/// Compiles policies + system policies + settings into a format 2 `.tgp` byte vector.
pub fn compile(
    policies: &[Policy],
    system: &[Policy],
    settings: &Settings,
    quick: bool,
) -> Result<Vec<u8>, Error> {
    let mut b = Builder::new(settings, quick);
    let phash = policy_set_hash(policies);

    // System policies first (always approved & TG_POL_SYSTEM), then approved regular policies
    // sorted stably by effective priority (0 -> 100).
    let sys_approved = approved_sorted(system);
    let reg_approved = approved_sorted(policies);
    if sys_approved.len() + reg_approved.len() > TG_MAX_POLICIES as usize {
        return Err(Error::only_new(format!(
            "approved policy count exceeds {TG_MAX_POLICIES}"
        )));
    }
    for p in sys_approved {
        b.compile_policy(p, true)?;
    }
    for p in reg_approved {
        if p.schema_version == 2 {
            let (expanded, _) = crate::version2::prepare(p)?;
            b.compile_policy(&expanded, false)
                .map_err(|e| e.locate(&p.source_path, &p.source_lines))?;
        } else {
            b.compile_policy(p, false)?;
        }
    }

    let agent_defs = load_agent_defs(settings)?;
    let (nodes_out, agent_roots, tools_out, tool_ranges) = b.build_agent_trees(&agent_defs)?;

    // Intern settings and agent texts before finalizing STRINGS.
    let s_engine = b.intern(&settings.engine_version);
    let s_hash = b.intern(&phash);
    let s_log = b.intern(&settings.log_path);

    let mut agent_words: Vec<u32> = Vec::with_capacity(agent_defs.len() * AGENT_WORDS);
    for (idx, ad) in agent_defs.iter().enumerate() {
        let a_name = b.intern(&ad.name);
        let a_aid = b.intern(&ad.agent_id);
        let a_sid = b.intern(&ad.session_id);
        let a_oid = b.intern(&ad.org_id);
        let a_dt = b.intern(&ad.default_tool);
        let a_dg = b.intern(&ad.default_group);
        let tr = tool_ranges[idx];
        let aflags = if ad.keep_name { TG_AG_KEEP_NAME } else { 0 };
        agent_words.extend_from_slice(&[
            a_name.off,
            a_name.len,
            a_aid.off,
            a_aid.len,
            a_sid.off,
            a_sid.len,
            a_oid.off,
            a_oid.len,
            a_dt.off,
            a_dt.len,
            a_dg.off,
            a_dg.len,
            tr.first,
            tr.count,
            agent_roots[idx],
            aflags,
        ]);
        let mut push_ans = |ans: &AnswerDef| {
            let (h, t) = (b.intern(&ans.head), b.intern(&ans.tail));
            agent_words.extend_from_slice(&[h.off, h.len, t.off, t.len, ans.flags, ans.exit_code]);
        };
        push_ans(select_agent_allow(ad, settings));
        push_ans(select_agent_ask(ad, settings));
        push_ans(&ad.deny);
    }

    // Build DATA section and TABLES descriptors.
    let mut data_sec: Vec<u8> = Vec::new();
    let mut tables_words: Vec<[u32; TABLE_WORDS]> = Vec::with_capacity(b.tables.len());
    for t in &b.tables {
        align4(&mut data_sec);
        let data_off = data_sec.len() as u32;
        data_sec.extend_from_slice(&t.byte_class);
        for &entry in &t.trans {
            data_sec.extend_from_slice(&entry.to_le_bytes());
        }
        let last_off = data_sec.len() as u32;
        data_sec.extend_from_slice(&t.last);
        tables_words.push([data_off, last_off, t.states, t.classes, t.stride, t.start]);
    }

    // Build INSTS and PROGS sections.
    let mut insts_all: Vec<[u32; INST_WORDS]> = Vec::with_capacity(b.inst_count);
    let mut progs_words: Vec<[u32; PROG_WORDS]> = Vec::with_capacity(b.progs.len());
    let mut sets = HashMap::new();
    for p in &b.progs {
        let first = insts_all.len() as u32;
        let mut offsets = Vec::with_capacity(p.sets.len());
        for ranges in &p.sets {
            let a = *sets.entry(ranges).or_insert_with(|| {
                let offset = b.indexes.len() as u32;
                b.indexes.extend_from_slice(ranges);
                offset
            });
            if b.indexes.len() > TG_MAX_INDEXES as usize {
                return Err(Error::only_new(format!(
                    "range data exceeds {TG_MAX_INDEXES} indexes"
                )));
            }
            offsets.push(a);
        }
        for inst in &p.insts {
            let a = if inst.op == TG_I_SET {
                offsets[inst.a as usize]
            } else {
                inst.a
            };
            insts_all.push([inst.op, a, inst.b, inst.next]);
        }
        progs_words.push([first, p.insts.len() as u32, p.start, p.anchored]);
    }
    for (what, n, max) in [
        ("rules", b.rules.len(), TG_MAX_RULES),
        ("condition steps", b.code.len(), TG_MAX_CODE),
        ("conditions", b.leaves.len(), TG_MAX_LEAVES),
        ("values", b.consts.len(), TG_MAX_CONSTS),
        ("list entries", b.indexes.len(), TG_MAX_INDEXES),
        ("scans", b.scans.len(), TG_MAX_SCANS),
        ("tool names", tools_out.len(), TG_MAX_TOOLS),
    ] {
        if n > max as usize {
            return Err(Error::only_new(format!(
                "the policies need {n} {what}, the limit is {max}"
            )));
        }
    }

    // Assemble file: header placeholder + all 18 sections (each 4-byte aligned).
    let mut out = vec![0u8; HEADER_BYTES];
    let mut sec_meta = [(0u32, 0u32); TG_S_COUNT];

    let sflags = (if settings.log_required && !settings.watch {
        TG_SET_LOG_REQUIRED
    } else {
        0
    }) | (if settings.windows_paths {
        TG_SET_WINDOWS
    } else {
        0
    }) | (if settings.watch { TG_SET_WATCH } else { 0 })
        | (if settings.fold_paths { TG_SET_FOLD } else { 0 });
    let caller_mode = if settings.watch || matches!(settings.caller_mode, PolicyMode::Shadow) {
        TG_SHADOW
    } else {
        TG_ENFORCE
    };
    let on_unreadable = if settings.watch {
        TG_ALLOW
    } else {
        match settings.on_unreadable {
            Effect::Allow => TG_ALLOW,
            Effect::Escalate => TG_ASK,
            Effect::Deny | Effect::Flag => TG_DENY,
        }
    };
    write_records(
        &mut out,
        &mut sec_meta,
        TG_S_SETTINGS,
        &[[
            s_engine.off,
            s_engine.len,
            s_hash.off,
            s_hash.len,
            s_log.off,
            s_log.len,
            sflags,
            caller_mode,
            on_unreadable,
            settings.time_ms,
        ]],
    );
    write_records(&mut out, &mut sec_meta, TG_S_POLICIES, &b.policies);
    write_records(&mut out, &mut sec_meta, TG_S_RULES, &b.rules);
    write_records(&mut out, &mut sec_meta, TG_S_CODE, &b.code);
    write_records(&mut out, &mut sec_meta, TG_S_LEAVES, &b.leaves);
    write_records(&mut out, &mut sec_meta, TG_S_FIELDS, &b.fields);
    write_records(&mut out, &mut sec_meta, TG_S_NODES, &nodes_out);
    write_records(&mut out, &mut sec_meta, TG_S_CONSTS, &b.consts);
    begin_section(&mut out, &mut sec_meta, TG_S_INDEXES, b.indexes.len());
    put_words(&mut out, &b.indexes);
    write_records(&mut out, &mut sec_meta, TG_S_SCANS, &b.scans);
    write_records(&mut out, &mut sec_meta, TG_S_TABLES, &tables_words);
    write_records(&mut out, &mut sec_meta, TG_S_PROGS, &progs_words);
    write_records(&mut out, &mut sec_meta, TG_S_INSTS, &insts_all);
    write_records(&mut out, &mut sec_meta, TG_S_PLUGINS, &b.plugins);
    write_records(&mut out, &mut sec_meta, TG_S_TOOLS, &tools_out);
    begin_section(&mut out, &mut sec_meta, TG_S_AGENTS, agent_defs.len());
    put_words(&mut out, &agent_words);
    begin_section(&mut out, &mut sec_meta, TG_S_STRINGS, b.strings.len());
    out.extend_from_slice(&b.strings);
    begin_section(&mut out, &mut sec_meta, TG_S_DATA, data_sec.len());
    out.extend_from_slice(&data_sec);
    align4(&mut out);

    if out.len() > TG_MAX_FILE {
        if !quick {
            // Without tables the patterns need less room.
            return compile(policies, system, settings, true);
        }
        return Err(Error::only_new(format!(
            "compiled file size {} exceeds limit {TG_MAX_FILE}",
            out.len()
        )));
    }

    // Write header with digest and checksum zeroed first, compute SHA-256 and tg_checksum.
    let total_size = out.len() as u32;
    out[0..4].copy_from_slice(&TG_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&TG_FORMAT.to_le_bytes());
    out[8..12].copy_from_slice(&total_size.to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes());
    for (i, &(off, count)) in sec_meta.iter().enumerate() {
        let base = 56 + i * 8;
        out[base..base + 4].copy_from_slice(&off.to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&count.to_le_bytes());
    }

    let digest: [u8; 32] = Sha256::digest(&out).into();
    let ck = tg_checksum(&out[HEADER_BYTES..]);
    out[16..48].copy_from_slice(&digest);
    out[48..52].copy_from_slice(&((ck & 0xffff_ffff) as u32).to_le_bytes());
    out[52..56].copy_from_slice(&((ck >> 32) as u32).to_le_bytes());

    Ok(out)
}
