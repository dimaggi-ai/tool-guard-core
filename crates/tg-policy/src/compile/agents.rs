//! Agent JSON definitions, JSON field extraction trees (`NODES`), and hook field binding.

use super::classify::{go_to_lower_pattern, trim_go_space, GO_WS_CLASS};
use super::envelope::{bind_envelope_schema_types, known_envelope_field};
use super::{nf, Builder};
use crate::domain::{OnAllow, OnAsk, Settings};
use crate::format::*;
use crate::Error;
use serde::Deserialize;

const AGENT_ENVELOPE_JSON: &str = include_str!("../../agents/envelope.json");
const AGENT_CLAUDE_JSON: &str = include_str!("../../agents/claude.json");
const AGENT_CODEX_JSON: &str = include_str!("../../agents/codex.json");
const AGENT_ANTIGRAVITY_JSON: &str = include_str!("../../agents/antigravity.json");
const AGENT_COMPAT_JSON: &str = include_str!("../../agents/compat.json");
const TOOLS_COMMON_JSON: &str = include_str!("../../agents/tools_common.json");

#[derive(Deserialize)]
pub(super) struct AgentDef {
    pub(super) name: String,
    pub(super) agent_id: String,
    pub(super) session_id: String,
    pub(super) org_id: String,
    pub(super) default_tool: String,
    pub(super) default_group: String,
    pub(super) keep_name: bool,
    #[serde(default)]
    pub(super) tools_ref: Option<String>,
    #[serde(default)]
    pub(super) tools: Vec<[String; 3]>,
    pub(super) allow: Option<AnswerDef>,
    pub(super) allow_pass: Option<AnswerDef>,
    pub(super) allow_approve: Option<AnswerDef>,
    pub(super) ask: Option<AnswerDef>,
    pub(super) ask_deny: Option<AnswerDef>,
    pub(super) ask_ask: Option<AnswerDef>,
    pub(super) deny: AnswerDef,
}

#[derive(Deserialize, Clone)]
pub(super) struct AnswerDef {
    pub(super) head: String,
    pub(super) tail: String,
    pub(super) flags: u32,
    pub(super) exit_code: u32,
}

#[derive(Clone, Default)]
pub(super) struct NodeTree {
    key: String,
    flags: u32,
    fields: Vec<u32>,
    children: Vec<NodeTree>,
}

impl NodeTree {
    pub(super) fn ensure_path(&mut self, path: &[(&str, u32)]) -> &mut NodeTree {
        let mut cur = self;
        for &(key, flags) in path {
            let low = flags & 0xff;
            let pos = cur
                .children
                .iter()
                .position(|c| c.key == key && (c.flags & 0xff) == low);
            let idx = match pos {
                Some(i) => {
                    if (flags >> TG_N_TYPES) != 0 {
                        cur.children[i].flags |= flags & !0xff;
                    }
                    i
                }
                None => {
                    cur.children.push(NodeTree {
                        key: key.to_string(),
                        flags,
                        ..Default::default()
                    });
                    cur.children.len() - 1
                }
            };
            cur = &mut cur.children[idx];
        }
        cur
    }

    pub(super) fn bind(&mut self, path: &[(&str, u32)], field_id: u32) {
        let node = self.ensure_path(path);
        if !node.fields.contains(&field_id) {
            node.fields.push(field_id);
        }
    }

    fn bind_under(&mut self, root: &[(&str, u32)], tail: &[(&str, u32)], field_id: u32) {
        let mut p = root.to_vec();
        p.extend_from_slice(tail);
        self.bind(&p, field_id);
    }
}

#[derive(Clone)]
pub(super) enum FieldBinding {
    Fixed,
    EnvelopePath(Vec<(&'static str, u32)>),
    ParamExact(String),
    AgentSupplied(String),
    WriteTargets(Option<String>),
    WriteTargetsPfStr,
    WriteContent(Option<String>),
    ArgvRaw(String),
    ArgvEach(String),
    ArgvFirst(String),
    AgentArgvRaw(String),
    AgentArgvEach(String),
    AgentArgvFirst(String),
    CallShellWrites,
    CallShellCommand,
    CallFileTargets,
    CallPatchFiles,
}

pub(super) type AgentTreesOut = (
    Vec<[u32; NODE_WORDS]>,
    Vec<u32>,
    Vec<[u32; TOOL_WORDS]>,
    Vec<RangeRef>,
);

pub(super) fn load_agent_defs(settings: &Settings) -> Result<Vec<AgentDef>, Error> {
    let common_tools: Vec<[String; 3]> = serde_json::from_str(TOOLS_COMMON_JSON)
        .map_err(|e| Error::only_new(format!("parse embedded common tools: {e}")))?;
    let mut agent_defs = Vec::with_capacity(5);
    for raw in [
        AGENT_ENVELOPE_JSON,
        AGENT_CLAUDE_JSON,
        AGENT_CODEX_JSON,
        AGENT_ANTIGRAVITY_JSON,
        AGENT_COMPAT_JSON,
    ] {
        let mut ad: AgentDef = serde_json::from_str(raw)
            .map_err(|e| Error::only_new(format!("parse embedded agent definition: {e}")))?;
        if let Some(ref r) = ad.tools_ref {
            if r != "common" {
                return Err(Error::only_new(format!(
                    "unknown tools_ref {r:?} in agent {:?}",
                    ad.name
                )));
            }
            let mut merged = common_tools.clone();
            merged.extend(ad.tools);
            ad.tools = merged;
        }
        if ad.name != "envelope" {
            if let Some(id) = settings.agent_ids.get(&ad.name).filter(|s| !s.is_empty()) {
                ad.agent_id = id.clone();
            } else if !settings.agent_id.is_empty() {
                ad.agent_id = settings.agent_id.clone();
            }
        }
        agent_defs.push(ad);
    }
    Ok(agent_defs)
}

pub(super) fn select_agent_allow<'a>(ad: &'a AgentDef, settings: &Settings) -> &'a AnswerDef {
    if ad.name == "claude" {
        if settings.watch || matches!(settings.on_allow, OnAllow::Pass) {
            ad.allow_pass.as_ref().unwrap()
        } else {
            ad.allow_approve.as_ref().unwrap()
        }
    } else {
        ad.allow.as_ref().unwrap()
    }
}

/// Single place where an agent's ask answer is chosen (Chapter E: Antigravity maps ask -> deny
/// unless settings.on_ask == OnAsk::Ask).
pub(super) fn select_agent_ask<'a>(ad: &'a AgentDef, settings: &Settings) -> &'a AnswerDef {
    if ad.name == "antigravity" {
        match settings.on_ask {
            OnAsk::Deny => ad.ask_deny.as_ref().unwrap(),
            OnAsk::Ask => ad.ask_ask.as_ref().unwrap(),
        }
    } else {
        ad.ask.as_ref().unwrap()
    }
}

impl<'a> Builder<'a> {
    pub(super) fn build_agent_trees(
        &mut self,
        agent_defs: &[AgentDef],
    ) -> Result<AgentTreesOut, Error> {
        let mut nodes_out: Vec<[u32; NODE_WORDS]> = Vec::new();
        let mut roots: Vec<u32> = Vec::with_capacity(agent_defs.len());
        let mut tools_out: Vec<[u32; TOOL_WORDS]> = Vec::new();
        let mut tool_ranges: Vec<RangeRef> = Vec::with_capacity(agent_defs.len());
        let bindings = self.field_bindings.clone();

        for ad in agent_defs {
            let t_first = tools_out.len() as u32;
            for [nat, tl, grp] in &ad.tools {
                let (r0, r1, r2) = (self.intern(nat), self.intern(tl), self.intern(grp));
                tools_out.push([r0.off, r0.len, r1.off, r1.len, r2.off, r2.len]);
            }
            tool_ranges.push(RangeRef {
                first: t_first,
                count: ad.tools.len() as u32,
            });

            let mut tree = NodeTree::default();
            let f_txt = nf(TG_N_FOLD, TG_T_TEXT);
            let f_obj = nf(TG_N_FOLD, TG_T_OBJECT | TG_T_NULL);
            match ad.name.as_str() {
                "envelope" => {
                    bind_envelope_schema_types(&mut tree);
                    for &(k, fid) in &[
                        ("tool_name", TG_F_TOOL),
                        ("tool_group", TG_F_GROUP),
                        ("agent_id", TG_F_AGENT),
                        ("session_id", TG_F_SESSION),
                        ("org_id", TG_F_ORG),
                        ("envelope_id", TG_F_ENVELOPE),
                        ("cwd", TG_F_CWD),
                    ] {
                        tree.bind(&[(k, f_txt)], fid);
                    }
                    tree.bind(&[("parameters", TG_N_FOLD), ("amount", 0)], TG_F_AMOUNT);
                    let p_root = [("parameters", TG_N_FOLD)];
                    let context = nf(TG_N_FOLD | TG_N_MERGE, TG_T_OBJECT);
                    let as_root = [("context", context), ("agent_supplied", TG_N_FOLD)];
                    for (fid, b) in bindings.iter().enumerate() {
                        let fid = fid as u32;
                        match b {
                            FieldBinding::Fixed => {}
                            FieldBinding::EnvelopePath(path) => tree.bind(path, fid),
                            FieldBinding::AgentSupplied(p) => {
                                bind_param(&mut tree, &as_root, p, fid, false);
                            }
                            FieldBinding::WriteTargets(extra) => {
                                bind_write_targets(
                                    &mut tree,
                                    &p_root,
                                    extra.as_deref(),
                                    fid,
                                    false,
                                );
                                if let Some(pf) = extra.as_deref() {
                                    if let Some(rest) = pf.strip_prefix("context.agent_supplied.") {
                                        bind_param(&mut tree, &as_root, rest, fid, false);
                                    } else if let Some((path, _, _, _)) = known_envelope_field(pf) {
                                        tree.bind(&path, fid);
                                    }
                                }
                            }
                            FieldBinding::AgentArgvRaw(p) => {
                                tree.bind_under(&as_root, &[(p.as_str(), 0)], fid);
                            }
                            FieldBinding::AgentArgvEach(p) => {
                                tree.bind_under(&as_root, &[(p.as_str(), 0), ("", TG_N_EACH)], fid);
                            }
                            FieldBinding::AgentArgvFirst(p) => {
                                tree.bind_under(
                                    &as_root,
                                    &[(p.as_str(), 0), ("", TG_N_FIRST)],
                                    fid,
                                );
                            }
                            _ => bind_hook_field(&mut tree, &p_root, b, fid, false),
                        }
                    }
                }
                "claude" | "codex" | "compat" => {
                    tree.bind(&[("tool_name", f_txt)], TG_F_TOOL);
                    tree.ensure_path(&[("tool_input", f_obj)]);
                    tree.bind(&[("cwd", f_txt)], TG_F_CWD);
                    tree.bind(&[("session_id", f_txt)], TG_F_SESSION);
                    tree.bind(&[("tool_input", f_obj), ("amount", 0)], TG_F_AMOUNT);
                    for (fid, b) in bindings.iter().enumerate() {
                        bind_hook_field(&mut tree, &[("tool_input", f_obj)], b, fid as u32, false);
                    }
                }
                "antigravity" => {
                    let ag_args = [("toolCall", f_obj), ("args", f_obj)];
                    tree.bind(&[("toolCall", f_obj), ("name", f_txt)], TG_F_TOOL);
                    tree.ensure_path(&ag_args);
                    tree.bind(&[("tool_name", f_txt)], TG_F_TOOL);
                    tree.ensure_path(&[("tool_input", f_obj)]);
                    tree.bind(&[("cwd", f_txt)], TG_F_CWD);
                    tree.bind(&[("session_id", f_txt)], TG_F_SESSION);
                    tree.bind(&[("conversationId", f_txt)], TG_F_SESSION);
                    tree.bind_under(&ag_args, &[("amount", 0)], TG_F_AMOUNT);
                    tree.bind(&[("tool_input", f_obj), ("amount", 0)], TG_F_AMOUNT);
                    for (fid, b) in bindings.iter().enumerate() {
                        let fid = fid as u32;
                        bind_hook_field(&mut tree, &ag_args, b, fid, true);
                        bind_hook_field(&mut tree, &[("tool_input", f_obj)], b, fid, true);
                        // Chapter E: antigravity also accepts top-level command / cmd / CommandLine.
                        let is_top_cmd = matches!(b, FieldBinding::ParamExact(p) if p == "command")
                            || matches!(
                                b,
                                FieldBinding::CallShellWrites
                                    | FieldBinding::CallShellCommand
                                    | FieldBinding::CallPatchFiles
                            );
                        if is_top_cmd {
                            for k in ["command", "cmd", "CommandLine"] {
                                tree.bind(&[(k, 0)], fid);
                            }
                        }
                    }
                }
                _ => {}
            }

            roots.push(self.serialize_node_tree(&tree, &mut nodes_out)?);
        }

        Ok((nodes_out, roots, tools_out, tool_ranges))
    }

    fn serialize_node_tree(
        &mut self,
        node: &NodeTree,
        out: &mut Vec<[u32; NODE_WORDS]>,
    ) -> Result<u32, Error> {
        if out.len() >= TG_MAX_NODES as usize {
            return Err(Error::only_new(format!(
                "node count exceeds {TG_MAX_NODES}"
            )));
        }
        let my_idx = out.len() as u32;
        let key_ref = self.intern(&node.key);
        let (f_first, f_count) = if node.fields.is_empty() {
            (0, 0)
        } else {
            let first = self.indexes.len() as u32;
            self.indexes.extend_from_slice(&node.fields);
            (first, node.fields.len() as u32)
        };
        out.push([
            key_ref.off,
            key_ref.len,
            node.flags,
            TG_NONE,
            TG_NONE,
            f_first,
            f_count,
        ]);

        let mut child_ids = Vec::with_capacity(node.children.len());
        for ch in &node.children {
            child_ids.push(self.serialize_node_tree(ch, out)?);
        }
        if let Some(&first_child) = child_ids.first() {
            out[my_idx as usize][3] = first_child;
            for pair in child_ids.windows(2) {
                out[pair[0] as usize][4] = pair[1];
            }
        }
        Ok(my_idx)
    }
}

fn bind_hook_field(
    tree: &mut NodeTree,
    root: &[(&str, u32)],
    b: &FieldBinding,
    fid: u32,
    is_ag: bool,
) {
    match b {
        FieldBinding::ParamExact(p) => bind_param(tree, root, p, fid, is_ag),
        FieldBinding::WriteTargets(extra) => {
            bind_write_targets(tree, root, extra.as_deref(), fid, is_ag)
        }
        FieldBinding::WriteTargetsPfStr => {
            for k in ["paths", "files"] {
                tree.bind_under(root, &[(k, 0)], fid);
            }
        }
        FieldBinding::WriteContent(extra) => {
            bind_write_content(tree, root, extra.as_deref(), fid, is_ag)
        }
        FieldBinding::ArgvRaw(p) => tree.bind_under(root, &[(p.as_str(), 0)], fid),
        FieldBinding::ArgvEach(p) => {
            tree.bind_under(root, &[(p.as_str(), 0), ("", TG_N_EACH)], fid)
        }
        FieldBinding::ArgvFirst(p) => {
            tree.bind_under(root, &[(p.as_str(), 0), ("", TG_N_FIRST)], fid)
        }
        FieldBinding::CallShellWrites | FieldBinding::CallShellCommand => {
            let keys: &[&str] = if is_ag {
                &["command", "cmd", "CommandLine"]
            } else {
                &["command", "cmd"]
            };
            for &k in keys {
                tree.bind_under(root, &[(k, 0)], fid);
            }
        }
        FieldBinding::CallFileTargets => bind_file_target_keys(tree, root, fid, true, is_ag, true),
        FieldBinding::CallPatchFiles => {
            let keys: &[&str] = if is_ag {
                &["command", "patch", "input", "CommandLine"]
            } else {
                &["command", "patch", "input"]
            };
            for &k in keys {
                tree.bind_under(root, &[(k, 0)], fid);
            }
        }
        _ => {}
    }
}

fn bind_file_target_keys(
    tree: &mut NodeTree,
    root: &[(&str, u32)],
    fid: u32,
    bind_flat_paths_files: bool,
    is_ag: bool,
    bind_ag_each: bool,
) {
    for k in [
        "file_path",
        "path",
        "file",
        "filename",
        "dest",
        "destination",
        "target",
        "output",
        "out_path",
        "notebook_path",
    ] {
        tree.bind_under(root, &[(k, 0)], fid);
        tree.bind_under(root, &[(k, 0), ("", TG_N_EACH)], fid);
    }
    for k in ["paths", "files"] {
        if bind_flat_paths_files {
            tree.bind_under(root, &[(k, 0)], fid);
        }
        tree.bind_under(root, &[(k, 0), ("", TG_N_EACH)], fid);
    }
    for arr in ["edits", "files", "changes", "operations"] {
        for sub in ["file_path", "path", "file"] {
            tree.bind_under(root, &[(arr, 0), ("", TG_N_EACH), (sub, 0)], fid);
        }
    }
    if is_ag {
        for k in [
            "Path",
            "TargetFile",
            "AbsolutePath",
            "SearchPath",
            "DirectoryPath",
        ] {
            tree.bind_under(root, &[(k, 0)], fid);
            if bind_ag_each {
                tree.bind_under(root, &[(k, 0), ("", TG_N_EACH)], fid);
            }
        }
    }
}

fn bind_param(tree: &mut NodeTree, root: &[(&str, u32)], param: &str, fid: u32, is_ag: bool) {
    tree.bind_under(root, &[(param, 0)], fid);
    if is_ag {
        let aliases: &[&str] = match param {
            "command" => &["CommandLine"],
            "file_path" => &[
                "Path",
                "TargetFile",
                "AbsolutePath",
                "SearchPath",
                "DirectoryPath",
            ],
            "content" => &["Content"],
            _ => &[],
        };
        for &al in aliases {
            tree.bind_under(root, &[(al, 0)], fid);
        }
    }
}

fn bind_write_targets(
    tree: &mut NodeTree,
    root: &[(&str, u32)],
    extra: Option<&str>,
    fid: u32,
    is_ag: bool,
) {
    if let Some(rest) = extra.and_then(|pf| pf.strip_prefix("parameters.")) {
        bind_param(tree, root, rest, fid, is_ag);
    }
    bind_file_target_keys(tree, root, fid, false, is_ag, false);
}

fn bind_write_content(
    tree: &mut NodeTree,
    root: &[(&str, u32)],
    extra: Option<&str>,
    fid: u32,
    is_ag: bool,
) {
    if let Some(rest) = extra.and_then(|cf| cf.strip_prefix("parameters.")) {
        bind_param(tree, root, rest, fid, is_ag);
        return;
    }
    for k in [
        "content",
        "new_string",
        "new_str",
        "new_source",
        "contents",
        "text",
        "body",
        "patch",
    ] {
        tree.bind_under(root, &[(k, 0)], fid);
    }
    if is_ag {
        tree.bind_under(root, &[("Content", 0)], fid);
    }
}

/// Read-only tools, outside of compatibility mode also those of the `filesystem` group.
pub(crate) fn readonly_tool_names(compat: bool) -> Vec<String> {
    let mut names: Vec<String> = [
        "read",
        "readfile",
        "read_file",
        "glob",
        "grep",
        "ls",
        "list",
        "cat",
        "view",
        "search",
        "get",
        "fetch",
        "webfetch",
        "websearch",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    if !compat {
        if let Ok(common) = serde_json::from_str::<Vec<[String; 3]>>(TOOLS_COMMON_JSON) {
            for [native, tool, grp] in common {
                if grp == "filesystem" {
                    for cand in [native, tool] {
                        if !names.iter().any(|n| n.eq_ignore_ascii_case(&cand)) {
                            names.push(cand);
                        }
                    }
                }
            }
        }
    }
    names
}

/// Regex matching any tool name in `names`, trimmed of Go whitespace and compared with Go `unicode.ToLower`.
pub(crate) fn tool_list_regex(names: &[String]) -> String {
    let alts: Vec<String> = names
        .iter()
        .map(|raw| trim_go_space(raw))
        .filter(|t| !t.is_empty())
        .map(go_to_lower_pattern)
        .collect();
    if alts.is_empty() {
        return r"\A\b\B".to_string();
    }
    format!(
        r"(?s)\A{GO_WS_CLASS}*(?:{}){GO_WS_CLASS}*\z",
        alts.join("|")
    )
}
