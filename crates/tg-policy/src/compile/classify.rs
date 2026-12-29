//! Classifier compilation (path, write, http, shell, llm, plugin, call.writes) and regex helpers.

use super::agents::{readonly_tool_names, tool_list_regex, FieldBinding};
use super::{emit_and, emit_or, leaf_step, not_leaf_step, Builder, PolicyScans, StepRec};
use crate::domain::*;
use crate::format::*;
use crate::pattern::regex_escape;
use crate::plugin;
use crate::Error;
use regex_syntax::hir::{ClassUnicode, ClassUnicodeRange};

/// All 25 code points where Go unicode.IsSpace returns true.
pub(super) const GO_WS_CLASS: &str = r"[\t\n\x0b\x0c\r \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}]";
const HTTP_SCHEME: &str = r"[A-Za-z][A-Za-z0-9+.-]*";
const HTTP_USER: &str = r"(?:[A-Za-z0-9._:~!$&'()*+,;=@-]|%[0-9A-Fa-f]{2})*";
/// Allowed host characters (no '%' and no Go whitespace, stricter than 0.8.1 on purpose).
const HTTP_HOST_CHAR: &str = r#"[A-Za-z0-9_.~!$&'()*+,;=<>\"\x{80}-\x{84}\x{86}-\x{9f}\x{a1}-\x{167f}\x{1681}-\x{1fff}\x{200b}-\x{2027}\x{202a}-\x{202e}\x{2030}-\x{205e}\x{2060}-\x{2fff}\x{3001}-\x{10ffff}-]"#;
const HTTP_PATH: &str = r"(?:[^%?#\x00-\x1f\x7f]|%[0-9A-Fa-f]{2})*";
const HTTP_QUERY: &str = r"[^#\x00-\x1f\x7f]*";
const HTTP_FRAG: &str = r"(?:[^%]|%[0-9A-Fa-f]{2})*";

pub(super) fn outside_flag(c: &Condition) -> u32 {
    if c.operator == "outside" {
        TG_LF_OUTSIDE
    } else {
        0
    }
}

impl<'a> Builder<'a> {
    pub(super) fn folder_prefixes(&self, c: &Condition) -> Result<Vec<String>, Error> {
        let set = self.settings;
        let mut folders = crate::version2::folders(c, &set.home, set.windows_paths)?;
        if c.operator == "outside" && set.follow_allowed {
            add_real_folders(&mut folders, set.windows_paths);
        }
        Ok(path_prefixes(&folders, set.windows_paths))
    }

    pub(super) fn emit_path_op(
        &mut self,
        field: u32,
        folders: &[String],
        flags: u32,
        is_call_stream: bool,
        ps: &mut PolicyScans,
    ) -> Result<Vec<StepRec>, Error> {
        let r = self.push_const_str_list(folders);
        let flags = flags | TG_LF_CLEAN | TG_LF_MAKE_ABS | TG_LF_RESOLVE;
        let mut clauses: Vec<Vec<StepRec>> = Vec::new();
        if !is_call_stream && flags & TG_LF_OUTSIDE != 0 {
            clauses.push(not_leaf_step(self.leaf(TG_L_EXISTS, field, 0, 0, 0, "")?));
        }
        if flags & TG_LF_ABS_ONLY == 0 {
            clauses.push(self.scan_step(field, r"\x00", "", ps, false)?);
        }
        clauses.push(leaf_step(
            self.leaf(TG_L_PATH, field, r.first, r.count, flags, "")?,
        ));
        Ok(emit_or(clauses))
    }

    pub(super) fn compile_call_writes_cond(
        &mut self,
        c: &Condition,
        ps: &mut PolicyScans,
    ) -> Result<Vec<StepRec>, Error> {
        let f_shell = self.intern_field("call.shell_writes")?;
        let f_files = self.intern_field("call.file_targets")?;
        let f_patch = self.intern_field("call.patch_files")?;
        let ro_pat = tool_list_regex(&readonly_tool_names(false));
        let not_ro = self.scan_step(TG_F_TOOL, &ro_pat, "", ps, true)?;
        match c.operator.as_str() {
            "inside" | "outside" => {
                let side = outside_flag(c);
                let prefixes = self.folder_prefixes(c)?;
                let s_shell = self.emit_path_op(f_shell, &prefixes, side, true, ps)?;
                let s_files =
                    self.emit_path_op(f_files, &prefixes, side | TG_LF_ABS_ONLY, true, ps)?;
                let s_patch = self.emit_path_op(f_patch, &prefixes, side, true, ps)?;
                Ok(emit_and(vec![
                    not_ro,
                    emit_or(vec![s_shell, s_files, s_patch]),
                ]))
            }
            "exists" => {
                let want = match c.value.as_ref() {
                    None | Some(Value::Null) => true,
                    Some(Value::Bool(b)) => *b,
                    _ => return Err(Error::new("exists requires optional bool value")),
                };
                let mut steps = emit_and(vec![
                    not_ro,
                    emit_or(vec![
                        leaf_step(self.leaf(TG_L_EXISTS, f_shell, 0, 0, 0, "")?),
                        leaf_step(self.leaf(TG_L_TYPE, f_files, TG_T_TEXT, 0, 0, "")?),
                        leaf_step(self.leaf(TG_L_EXISTS, f_patch, 0, 0, 0, "")?),
                    ]),
                ]);
                if !want {
                    steps.push([TG_OP_NOT, 0]);
                }
                Ok(steps)
            }
            other => Err(Error::new(format!(
                "call.writes supports only inside, outside, or exists (got {other:?})"
            ))),
        }
    }

    pub(super) fn compile_path_classify(
        &mut self,
        pc: &PathClassify,
        ps: &mut PolicyScans,
    ) -> Result<Vec<StepRec>, Error> {
        let field = self.intern_field(&pc.field)?;
        let req = &pc.require;
        // Fail closed on missing or non-string field.
        let mut clauses: Vec<Vec<StepRec>> = vec![
            not_leaf_step(self.leaf(
                TG_L_EXISTS,
                field,
                0,
                0,
                0,
                "path_classify: path field missing",
            )?),
            leaf_step(self.leaf(
                TG_L_TYPE,
                field,
                TG_T_ALL & !TG_T_TEXT,
                0,
                0,
                "path_classify: path field is not a string",
            )?),
        ];

        if req.absolute_only {
            let abs_pat = if self.settings.windows_paths {
                r"\A(/|[A-Za-z]:[/\\]|\\\\)"
            } else {
                r"\A/"
            };
            clauses.push(self.scan_step(
                field,
                abs_pat,
                "path_classify: path is not absolute",
                ps,
                true,
            )?);
        }
        if req.deny_shell_metas {
            let meta_pat = if req.include_backslash {
                "[;&|$`\\n\\r\\t\\x00<>\\\\]"
            } else {
                "[;&|$`\\n\\r\\t\\x00<>]"
            };
            clauses.push(self.scan_step(
                field,
                meta_pat,
                "path_classify: path contains shell metacharacter",
                ps,
                false,
            )?);
        }
        if req.max_path_length > 0 {
            clauses.push(leaf_step(self.leaf(
                TG_L_SIZE,
                field,
                req.max_path_length as u32,
                0,
                0,
                "path_classify: path exceeds max_path_length",
            )?));
        }

        let no_resolve = (if req.clean_first { TG_LF_CLEAN } else { 0 })
            | (if req.deny_on_resolve_failure {
                TG_LF_FAIL_FITS
            } else {
                0
            });
        let resolve = no_resolve | TG_LF_RESOLVE | TG_LF_MAKE_ABS;
        let has_path = !req.denied_canonical_prefixes.is_empty()
            || !req.allowed_canonical_prefixes.is_empty()
            || (req.resolve_symlinks && req.deny_on_resolve_failure);
        if has_path {
            clauses.push(self.scan_step(
                field,
                r"\x00",
                "path_classify: path contains NUL byte",
                ps,
                false,
            )?);
        }

        let mut push_path_leaves =
            |this: &mut Self, a: u32, b: u32, extra: u32, det: &str| -> Result<(), Error> {
                let d = this.intern(det);
                clauses.push(leaf_step(this.leaf_ref(
                    TG_L_PATH,
                    field,
                    a,
                    b,
                    no_resolve | extra,
                    d,
                )?));
                if req.resolve_symlinks {
                    clauses.push(leaf_step(this.leaf_ref(
                        TG_L_PATH,
                        field,
                        a,
                        b,
                        resolve | extra,
                        d,
                    )?));
                }
                Ok(())
            };

        for (list, extra, msg) in [
            (
                &req.denied_canonical_prefixes,
                0u32,
                "path_classify: path matches denied prefix",
            ),
            (
                &req.allowed_canonical_prefixes,
                TG_LF_OUTSIDE,
                "path_classify: path outside allowed prefixes",
            ),
        ] {
            if !list.is_empty() {
                let r = self.push_const_str_list(&path_prefixes(list, self.settings.windows_paths));
                push_path_leaves(self, r.first, r.count, extra, msg)?;
            }
        }
        if req.denied_canonical_prefixes.is_empty()
            && req.allowed_canonical_prefixes.is_empty()
            && req.resolve_symlinks
            && req.deny_on_resolve_failure
        {
            push_path_leaves(self, 0, 0, 0, "path_classify: symlink resolution failed")?;
        }
        Ok(emit_or(clauses))
    }

    pub(super) fn compile_write_classify(
        &mut self,
        wc: &WriteClassify,
        ps: &mut PolicyScans,
    ) -> Result<Vec<StepRec>, Error> {
        let req = &wc.require;
        let mut clauses: Vec<Vec<StepRec>> = Vec::new();

        if !req.denied_path_prefixes.is_empty() || !req.allowed_path_prefixes.is_empty() {
            let extra = (!wc.path_field.is_empty()).then(|| wc.path_field.clone());
            let key = extra.as_ref().map_or_else(
                || "$write_targets".to_string(),
                |pf| format!("$write_targets:{pf}"),
            );
            let tfield = self.intern_synthetic_field(&key, FieldBinding::WriteTargets(extra))?;
            let pf_str = self
                .intern_synthetic_field("$write_targets_pf_str", FieldBinding::WriteTargetsPfStr)?;

            let nonblank_pat = r"[^\t\n\x0b\x0c\r \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}]";
            let l_t_nonblank = self.emit_scan_leaf(
                tfield,
                nonblank_pat,
                "write_classify: no write path found",
                ps,
            )?;
            let l_pf_is_text = self.leaf(
                TG_L_TYPE,
                pf_str,
                TG_T_TEXT,
                0,
                0,
                "write_classify: no write path found",
            )?;
            let l_pf_nonblank = self.emit_scan_leaf(
                pf_str,
                nonblank_pat,
                "write_classify: no write path found",
                ps,
            )?;
            let mut no_pf_nonblank =
                emit_and(vec![leaf_step(l_pf_is_text), leaf_step(l_pf_nonblank)]);
            no_pf_nonblank.push([TG_OP_NOT, 0]);
            clauses.push(emit_and(vec![not_leaf_step(l_t_nonblank), no_pf_nonblank]));
            clauses.push(leaf_step(self.leaf(
                TG_L_TYPE,
                tfield,
                TG_T_ALL & !TG_T_TEXT,
                0,
                0,
                "write_classify: write path is not a string",
            )?));
            clauses.push(self.scan_step(
                tfield,
                r"\x00",
                "write_classify: write path contains NUL byte",
                ps,
                false,
            )?);

            let pflags = TG_LF_CLEAN | TG_LF_MAKE_ABS | TG_LF_RESOLVE;
            let denied: Vec<String> = req
                .denied_path_prefixes
                .iter()
                .map(|s| trim_go_space(s).to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let mut allowed: Vec<String> = Vec::new();
            for raw in &req.allowed_path_prefixes {
                let s = trim_go_space(raw);
                if s.is_empty() {
                    continue;
                }
                if s.starts_with('*') {
                    // Here "**/x" opens folders below the working directory only, as in 0.8.1.
                    allowed.push(format!("./{s}"));
                    continue;
                }
                if !allowed.iter().any(|x| x == s) {
                    allowed.push(s.to_string());
                }
            }
            add_real_folders(&mut allowed, self.settings.windows_paths);

            let mut pf_checks: Vec<Vec<StepRec>> = vec![self.scan_step(
                pf_str,
                r"\x00",
                "write_classify: write path contains NUL byte",
                ps,
                false,
            )?];
            for (list, extra_flag, msg) in [
                (
                    &denied,
                    0u32,
                    "write_classify: write target under denied prefix",
                ),
                (
                    &allowed,
                    TG_LF_OUTSIDE,
                    "write_classify: write target outside allowed prefixes",
                ),
            ] {
                if !list.is_empty() {
                    let r = self.push_const_str_list(list);
                    let det = self.intern(msg);
                    clauses.push(leaf_step(self.leaf_ref(
                        TG_L_PATH,
                        tfield,
                        r.first,
                        r.count,
                        pflags | extra_flag,
                        det,
                    )?));
                    pf_checks.push(leaf_step(self.leaf_ref(
                        TG_L_PATH,
                        pf_str,
                        r.first,
                        r.count,
                        pflags | extra_flag,
                        det,
                    )?));
                }
            }
            clauses.push(emit_and(vec![
                leaf_step(l_pf_is_text),
                leaf_step(l_pf_nonblank),
                emit_or(pf_checks),
            ]));
        }

        if req.max_bytes > 0 || !req.denied_content_regex.is_empty() {
            let cfield = if wc.content_field.is_empty() {
                self.intern_synthetic_field("$write_content", FieldBinding::WriteContent(None))?
            } else {
                self.intern_field(&wc.content_field)?
            };
            clauses.push(not_leaf_step(self.leaf(
                TG_L_EXISTS,
                cfield,
                0,
                0,
                0,
                "write_classify: no readable content field found",
            )?));
            clauses.push(leaf_step(self.leaf(
                TG_L_TYPE,
                cfield,
                TG_T_ALL & !TG_T_TEXT,
                0,
                0,
                "write_classify: content field is not a string",
            )?));
            if req.max_bytes > 0 {
                clauses.push(leaf_step(self.leaf(
                    TG_L_SIZE,
                    cfield,
                    req.max_bytes as u32,
                    0,
                    0,
                    "write_classify: content exceeds max_bytes",
                )?));
            }
            for pat in &req.denied_content_regex {
                clauses.push(self.scan_step(
                    cfield,
                    pat,
                    "write_classify: content matches denied pattern",
                    ps,
                    false,
                )?);
            }
        }

        if clauses.is_empty() {
            return Ok(vec![[TG_OP_FALSE, 0]]);
        }
        Ok(emit_or(clauses))
    }

    pub(super) fn compile_http_classify(
        &mut self,
        hc: &HttpClassify,
        ps: &mut PolicyScans,
    ) -> Result<Vec<StepRec>, Error> {
        let req = &hc.require;
        let has_allow = !req.allowed_hosts.is_empty()
            || !req.allowed_schemes.is_empty()
            || !req.allowed_methods.is_empty()
            || !req.allowed_ports.is_empty();
        let url_field = self.intern_field(if hc.url_field.is_empty() {
            "parameters.url"
        } else {
            &hc.url_field
        })?;
        let method_field = self.intern_field(if hc.method_field.is_empty() {
            "parameters.method"
        } else {
            &hc.method_field
        })?;

        let mut checks = vec![self.scan_step(
            url_field,
            &build_http_valid_regex(has_allow),
            "http_classify: unparseable url",
            ps,
            true,
        )?];
        for (list, neg, msg) in [
            (
                &req.denied_hosts,
                false,
                "http_classify: host is on denied list",
            ),
            (
                &req.allowed_hosts,
                true,
                "http_classify: host is not on allowed list",
            ),
        ] {
            if !list.is_empty() {
                checks.push(self.scan_step(
                    url_field,
                    &build_http_hosts_regex(list),
                    msg,
                    ps,
                    neg,
                )?);
            }
        }
        if !req.allowed_schemes.is_empty() {
            let pat = build_http_schemes_regex(&req.allowed_schemes);
            checks.push(self.scan_step(
                url_field,
                &pat,
                "http_classify: scheme is not allowed",
                ps,
                true,
            )?);
        }
        for (ports, neg, msg) in [
            (&req.denied_ports, false, "http_classify: port is denied"),
            (
                &req.allowed_ports,
                true,
                "http_classify: port is not allowed",
            ),
        ] {
            if !ports.is_empty() {
                checks.push(self.scan_step(
                    url_field,
                    &build_http_ports_regex(ports),
                    msg,
                    ps,
                    neg,
                )?);
            }
        }
        if !req.denied_methods.is_empty() {
            let pat = build_http_methods_regex(&req.denied_methods);
            checks.push(self.scan_step(
                method_field,
                &pat,
                "http_classify: method is denied",
                ps,
                false,
            )?);
        }
        if !req.allowed_methods.is_empty() {
            let l = self.leaf(
                TG_L_EXISTS,
                method_field,
                0,
                0,
                0,
                "http_classify: method missing",
            )?;
            checks.push(not_leaf_step(l));
            let pat = build_http_methods_regex(&req.allowed_methods);
            checks.push(self.scan_step(
                method_field,
                &pat,
                "http_classify: method is not allowed",
                ps,
                true,
            )?);
        }

        let body = emit_or(checks);
        let det_um = self.intern("http_classify: url missing or non-string");
        let l_url_ex = self.leaf_ref(TG_L_EXISTS, url_field, 0, 0, 0, det_um)?;
        let l_url_text = self.leaf_ref(TG_L_TYPE, url_field, TG_T_TEXT, 0, 0, det_um)?;
        let blank_pat = format!(r"(?s)\A{GO_WS_CLASS}*\z");
        let l_blank =
            self.emit_scan_leaf(url_field, &blank_pat, "http_classify: url is empty", ps)?;

        if has_allow {
            let l_not_text =
                self.leaf_ref(TG_L_TYPE, url_field, TG_T_ALL & !TG_T_TEXT, 0, 0, det_um)?;
            Ok(emit_or(vec![
                not_leaf_step(l_url_ex),
                leaf_step(l_not_text),
                leaf_step(l_blank),
                body,
            ]))
        } else {
            Ok(emit_and(vec![
                leaf_step(l_url_ex),
                leaf_step(l_url_text),
                not_leaf_step(l_blank),
                body,
            ]))
        }
    }

    pub(super) fn compile_shell_classify(
        &mut self,
        sc: &ShellClassify,
        ps: &mut PolicyScans,
    ) -> Result<Vec<StepRec>, Error> {
        let (f_raw, f_each, f_head) = if let Some(p) = sc.field.strip_prefix("parameters.") {
            let s = p.to_string();
            (
                self.intern_synthetic_field(
                    &format!("$argv_raw:{p}"),
                    FieldBinding::ArgvRaw(s.clone()),
                )?,
                self.intern_synthetic_field(
                    &format!("$argv_each:{p}"),
                    FieldBinding::ArgvEach(s.clone()),
                )?,
                self.intern_synthetic_field(
                    &format!("$argv_head:{p}"),
                    FieldBinding::ArgvFirst(s),
                )?,
            )
        } else if let Some(r) = sc.field.strip_prefix("context.agent_supplied.") {
            let s = r.to_string();
            (
                self.intern_synthetic_field(
                    &format!("$as_argv_raw:{r}"),
                    FieldBinding::AgentArgvRaw(s.clone()),
                )?,
                self.intern_synthetic_field(
                    &format!("$as_argv_each:{r}"),
                    FieldBinding::AgentArgvEach(s.clone()),
                )?,
                self.intern_synthetic_field(
                    &format!("$as_argv_head:{r}"),
                    FieldBinding::AgentArgvFirst(s),
                )?,
            )
        } else {
            let f = self.intern_field(&sc.field)?;
            (f, f, f)
        };

        let det_shape = self.intern("shell_classify: argv must be a non-empty array of strings");
        let mut clauses: Vec<Vec<StepRec>> = vec![
            not_leaf_step(self.leaf_ref(TG_L_EXISTS, f_raw, 0, 0, 0, det_shape)?),
            leaf_step(self.leaf_ref(TG_L_TYPE, f_raw, TG_T_ALL & !TG_T_LIST, 0, 0, det_shape)?),
            not_leaf_step(self.leaf_ref(TG_L_EXISTS, f_each, 0, 0, 0, det_shape)?),
            leaf_step(self.leaf_ref(TG_L_TYPE, f_each, TG_T_ALL & !TG_T_TEXT, 0, 0, det_shape)?),
        ];

        let req = &sc.require;
        if req.max_argc > 0 {
            clauses.push(leaf_step(self.leaf(
                TG_L_COUNT,
                f_each,
                req.max_argc as u32,
                0,
                0,
                "shell_classify: argc exceeds max_argc",
            )?));
        }
        if !req.argv0_allowlist.is_empty() {
            let pat = build_filepath_base_regex(&req.argv0_allowlist);
            clauses.push(self.scan_step(
                f_head,
                &pat,
                "shell_classify: argv[0] not in allowlist",
                ps,
                true,
            )?);
        }
        for pat in &req.argv_deny_patterns {
            clauses.push(self.scan_step(
                f_each,
                pat,
                "shell_classify: argv matches denied pattern",
                ps,
                false,
            )?);
        }
        if !req.denied_argv_paths.is_empty() {
            clauses.push(self.scan_step(
                f_each,
                r"(?s)\A/.*\x00",
                "shell_classify: absolute argv path contains NUL byte",
                ps,
                false,
            )?);
            let r = self.push_const_str_list(&path_prefixes(
                &req.denied_argv_paths,
                self.settings.windows_paths,
            ));
            let pflags = TG_LF_CLEAN
                | TG_LF_ABS_ONLY
                | if req.resolve_symlinks {
                    TG_LF_RESOLVE
                } else {
                    0
                };
            clauses.push(leaf_step(self.leaf(
                TG_L_PATH,
                f_each,
                r.first,
                r.count,
                pflags,
                "shell_classify: argv path matches denied prefix",
            )?));
        }
        if !req.argv_env_pattern_deny.is_empty() {
            let s_wrap = self.scan_step(
                f_head,
                r"(?s)\A(?:.*/)?(?:env|sudo|nice|ionice|chroot|doas)/*\z",
                "",
                ps,
                false,
            )?;
            let s_gt1 = leaf_step(self.leaf(TG_L_COUNT, f_each, 1, 0, 0, "")?);
            let s_env = self.scan_step(
                f_each,
                &req.argv_env_pattern_deny,
                "shell_classify: env wrapper argument matches denied pattern",
                ps,
                false,
            )?;
            clauses.push(emit_and(vec![s_wrap, s_gt1, s_env]));
        }
        Ok(emit_or(clauses))
    }

    pub(super) fn compile_llm_classify(&mut self, lc: &LlmClassify) -> Result<Vec<StepRec>, Error> {
        let backend = if lc.backend.is_empty() {
            "ollama"
        } else {
            lc.backend.as_str()
        };
        let model = if lc.model.is_empty() {
            if backend == "systemone" {
                "jev-latest"
            } else {
                "gemma4:e4b"
            }
        } else {
            lc.model.as_str()
        };
        let mut settings = std::collections::BTreeMap::from([
            ("backend", serde_json::json!(backend)),
            ("model", serde_json::json!(model)),
            ("forbidden", serde_json::json!(lc.forbidden)),
            ("prompt_field", serde_json::json!(lc.prompt_field)),
        ]);
        let mut fields = vec![lc.prompt_field.clone()];
        if !lc.image_url_field.is_empty() {
            settings.insert("image_url_field", serde_json::json!(lc.image_url_field));
            fields.push(lc.image_url_field.clone());
        }
        if !lc.ollama_url.is_empty() {
            settings.insert("ollama_url", serde_json::json!(lc.ollama_url));
        }
        let settings_json =
            serde_json::to_string(&settings).map_err(|e| Error::new(e.to_string()))?;
        self.compile_plugin(
            "llm-classify",
            &fields,
            &settings_json,
            lc.timeout_seconds as u32 * 1000,
            "llm_classify: forbidden content detected",
        )
    }

    pub(super) fn compile_plugin(
        &mut self,
        key: &str,
        fields: &[String],
        settings_json: &str,
        timeout_ms: u32,
        detail: &str,
    ) -> Result<Vec<StepRec>, Error> {
        let cfg = self
            .settings
            .plugins
            .iter()
            .find(|p| p.name == key && !p.path.is_empty())
            .cloned()
            .or_else(|| {
                let find = || plugin::bundled(&self.settings.program_dir);
                (key == plugin::LLM_CLASSIFY)
                    .then(|| self.bundled.get_or_init(find).clone())
                    .flatten()
            })
            .ok_or_else(|| {
                Error::only_new(format!(
                    "plug-in {key:?} has no program, configure it under plugins: in install.yaml"
                ))
            })?;
        if cfg.sha256.len() != 64 || !cfg.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::only_new(format!(
                "plug-in {key:?} needs the sha256 of its program (64 hex digits)"
            )));
        }
        let field_ids = fields
            .iter()
            .map(|field| self.intern_field(field))
            .collect::<Result<Vec<_>, _>>()?;
        let field = *field_ids
            .first()
            .ok_or("supply at least one plug-in field")?;
        let name = self.intern(key);
        let settings = self.intern(settings_json);
        let time_ms = if timeout_ms != 0 {
            timeout_ms
        } else if cfg.time_ms != 0 {
            cfg.time_ms
        } else {
            30_000
        };

        // The engine caches a single answer per record for the whole call.
        let existing = self.plugins.iter().position(|p| {
            let first = p[8] as usize;
            let count = p[9] as usize;
            p[0] == name.off
                && p[1] == name.len
                && p[6] == settings.off
                && p[7] == settings.len
                && p[12] == time_ms
                && self.indexes[first..first + count] == field_ids
        });
        let p_id = if let Some(id) = existing {
            id as u32
        } else {
            if self.plugins.len() >= TG_MAX_PLUGINS as usize {
                return Err(Error::only_new(format!(
                    "plugin count exceeds {TG_MAX_PLUGINS}"
                )));
            }
            let path = self.intern(&cfg.path);
            let sha256 = self.intern(&cfg.sha256);
            let f_first = self.indexes.len() as u32;
            let f_count = field_ids.len() as u32;
            self.indexes.extend(field_ids);
            let names = normalize_plugin_env(&cfg.env)?;
            let env = self.push_const_str_list(&names);
            let max_output = if cfg.max_output > 0 {
                cfg.max_output
            } else {
                65536
            };
            self.plugins.push([
                name.off,
                name.len,
                path.off,
                path.len,
                sha256.off,
                sha256.len,
                settings.off,
                settings.len,
                f_first,
                f_count,
                env.first,
                env.count,
                time_ms,
                max_output,
            ]);
            (self.plugins.len() - 1) as u32
        };
        let lid = self.leaf(TG_L_PLUGIN, field, p_id, 0, 0, detail)?;
        Ok(leaf_step(lid))
    }
}

fn is_go_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\x0b'
            | '\x0c'
            | '\r'
            | ' '
            | '\u{0085}'
            | '\u{00a0}'
            | '\u{1680}'
            | '\u{2000}'
            ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

pub(crate) fn trim_go_space(s: &str) -> &str {
    s.trim_matches(is_go_space)
}

fn is_win_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

pub(crate) fn is_absolute_path(s: &str, allow_windows: bool) -> bool {
    s.starts_with('/') || (allow_windows && (is_win_drive_path(s) || s.starts_with("\\\\")))
}

fn http_ipv6_pattern() -> String {
    let h = "[0-9A-Fa-f]{1,4}";
    let dec = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])";
    let ipv4 = format!(r"{dec}\.{dec}\.{dec}\.{dec}");
    let ls32 = format!("(?:{h}:{h}|{ipv4})");
    format!(
        "(?:(?:{h}:){{6}}{ls32}\
        |::(?:{h}:){{5}}{ls32}\
        |(?:{h})?::(?:{h}:){{4}}{ls32}\
        |(?:(?:{h}:)?{h})?::(?:{h}:){{3}}{ls32}\
        |(?:(?:{h}:){{0,2}}{h})?::(?:{h}:){{2}}{ls32}\
        |(?:(?:{h}:){{0,3}}{h})?::{h}:{ls32}\
        |(?:(?:{h}:){{0,4}}{h})?::{ls32}\
        |(?:(?:{h}:){{0,5}}{h})?::{h}\
        |(?:(?:{h}:){{0,6}}{h})?::)"
    )
}

fn build_http_valid_regex(require_scheme: bool) -> String {
    let scheme = if require_scheme {
        format!("(?:{HTTP_SCHEME}:)")
    } else {
        format!("(?:{HTTP_SCHEME}:)?")
    };
    let ipv6 = http_ipv6_pattern();
    format!(
        r"(?s)\A{GO_WS_CLASS}*{scheme}//(?:{HTTP_USER}@)?(?:{HTTP_HOST_CHAR}+|\[{ipv6}\])(?::[0-9]*)?(?:/{HTTP_PATH})?(?:\?{HTTP_QUERY})?(?:#{HTTP_FRAG})?{GO_WS_CLASS}*\z"
    )
}

/// Go's strings.ToLower: every letter alone, so the sigma at the end of a word stays σ.
pub fn lower(s: &str) -> String {
    s.chars().map(lower_letter).collect()
}

/// Go's unicode.ToLower. Only İ has more than one letter here, and Go keeps the first.
fn lower_letter(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// A pattern for every text with the same `lower` as `s`. `(?i)` would accept more.
pub(super) fn go_to_lower_pattern(s: &str) -> String {
    let mut out = String::new();
    for lo in s.chars().map(lower_letter) {
        let mut class = ClassUnicode::new([ClassUnicodeRange::new(lo, lo)]);
        class.case_fold_simple();
        let fold = class.iter().flat_map(|r| r.start()..=r.end());
        // The lower case of İ is i, but a case fold leaves İ alone.
        let same: Vec<_> = fold
            .chain(['\u{130}'])
            .filter(|c| lower_letter(*c) == lo)
            .map(|c| regex_escape(c.encode_utf8(&mut [0; 4])))
            .collect();
        match &same[..] {
            [one] => out.push_str(one),
            _ => out.push_str(&format!("[{}]", same.concat())),
        }
    }
    out
}

fn build_http_hosts_regex(entries: &[String]) -> String {
    let mut alts = Vec::new();
    for raw in entries {
        let trimmed = trim_go_space(raw);
        let e = trimmed.strip_suffix('.').unwrap_or(trimmed);
        if e.is_empty() {
            continue;
        }
        if e.contains(':') {
            if let Some(bare) = e.strip_prefix('.') {
                alts.push(format!(r"\[(?:[^\]]*\.)?{}\]", go_to_lower_pattern(bare)));
            } else {
                alts.push(format!(r"\[{}\]", go_to_lower_pattern(e)));
            }
        } else if let Some(bare) = e.strip_prefix('.') {
            if bare.is_empty() {
                alts.push(format!(r"(?:{HTTP_HOST_CHAR}*\.)\.{{0,2}}"));
            } else {
                alts.push(format!(
                    r"(?:{HTTP_HOST_CHAR}*\.)?{}\.{{0,2}}",
                    go_to_lower_pattern(bare)
                ));
            }
        } else {
            alts.push(format!(r"{}\.{{0,2}}", go_to_lower_pattern(e)));
        }
    }
    if alts.is_empty() {
        return r"\A\b\B".to_string(); // never matches
    }
    format!(
        r"(?s)\A{GO_WS_CLASS}*(?:{HTTP_SCHEME}:)?//(?:{HTTP_USER}@)?(?:{})(?::[0-9]*)?(?:[/?#]|{GO_WS_CLASS}*\z)",
        alts.join("|")
    )
}

fn build_http_schemes_regex(entries: &[String]) -> String {
    let mut alts = Vec::new();
    for raw in entries {
        let mut pat = String::new();
        let mut ok = !raw.is_empty();
        for c in raw.chars() {
            match c {
                'k' | 'K' | '\u{212a}' => pat.push_str("[kK]"),
                's' | 'S' | '\u{017f}' => pat.push_str("[sS]"),
                'a'..='z' | 'A'..='Z' => {
                    pat.push('[');
                    pat.push(c.to_ascii_lowercase());
                    pat.push(c.to_ascii_uppercase());
                    pat.push(']');
                }
                '0'..='9' | '+' | '.' | '-' => {
                    let mut buf = [0u8; 4];
                    pat.push_str(&regex_escape(c.encode_utf8(&mut buf)));
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && !pat.is_empty() {
            alts.push(pat);
        }
    }
    if alts.is_empty() {
        return r"\A\b\B".to_string();
    }
    format!(r"(?s)\A{GO_WS_CLASS}*(?:{})://", alts.join("|"))
}

fn build_http_ports_regex(ports: &[i64]) -> String {
    let host_any = format!(r"(?:\[[^\]]+\]|{HTTP_HOST_CHAR}+)");
    let mut alts = Vec::new();
    for &p in ports {
        if p <= 0 {
            continue;
        }
        alts.push(format!(
            r"(?:{HTTP_SCHEME}:)?//(?:{HTTP_USER}@)?{host_any}:0*{p}(?:[/?#]|{GO_WS_CLASS}*\z)"
        ));
        if p == 80 {
            alts.push(format!(
                r"[hH][tT][tT][pP]://(?:{HTTP_USER}@)?{host_any}:?(?:[/?#]|{GO_WS_CLASS}*\z)"
            ));
        }
        if p == 443 {
            alts.push(format!(
                r"[hH][tT][tT][pP][sS]://(?:{HTTP_USER}@)?{host_any}:?(?:[/?#]|{GO_WS_CLASS}*\z)"
            ));
        }
    }
    if alts.is_empty() {
        return r"\A\b\B".to_string();
    }
    format!(r"(?s)\A{GO_WS_CLASS}*(?:{})", alts.join("|"))
}

fn build_http_methods_regex(entries: &[String]) -> String {
    let mut alts = Vec::new();
    for raw in entries {
        if raw.is_empty() || raw.contains('\u{0131}') {
            // Empty entry never fits; U+0131 cannot be produced by Go ToUpper.
            continue;
        }
        let mut pat = String::new();
        for c in raw.chars() {
            if c == 'i' || c == 'I' {
                pat.push_str(r"[iI\x{0131}]");
            } else {
                let mut buf = [0u8; 4];
                pat.push_str(&regex_escape(c.encode_utf8(&mut buf)));
            }
        }
        alts.push(pat);
    }
    if alts.is_empty() {
        return r"\A\b\B".to_string();
    }
    format!(r"(?is)\A(?:{})\z", alts.join("|"))
}

/// The folders of a list. The engine itself reads a network or device name on Windows. Elsewhere such a name is one
/// more entry, because a call can come from a Windows computer.
fn path_prefixes(list: &[String], windows: bool) -> Vec<String> {
    let mut out = Vec::new();
    for raw in list {
        let network = raw.starts_with("\\\\");
        if network || (windows && raw.starts_with("//")) {
            out.push(raw.clone());
        }
        if !windows || out.last() != Some(raw) {
            out.push(clean_path_prefix(raw));
        }
    }
    out
}

/// Mirrors Go 0.8.1 `matchPathPrefix` normalization: converts Windows drive/UNC `\` -> `/`
/// and applies POSIX `path.Clean` to any prefix starting with `/` (even when `clean_first: false`).
fn clean_path_prefix(prefix: &str) -> String {
    let norm = if is_win_drive_path(prefix) || prefix.starts_with("\\\\") {
        prefix.replace('\\', "/")
    } else {
        prefix.to_string()
    };
    if !norm.starts_with('/') {
        return norm;
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

/// Exact POSIX Go `filepath.Base(head) == allow` regex for `argv0_allowlist`.
fn build_filepath_base_regex(entries: &[String]) -> String {
    let mut alts = Vec::new();
    for allow in entries {
        if allow.is_empty() {
            continue;
        }
        if allow == "/" {
            alts.push(r"/+".to_string());
        } else if allow.contains('/') {
            // filepath.Base never contains '/' unless it is "/".
            continue;
        } else if allow == "." {
            alts.push(r"|(?:/|.*/)?\./*".to_string());
        } else {
            alts.push(format!(r"(?:.*/)?{}/*", regex_escape(allow)));
        }
    }
    if alts.is_empty() {
        return r"\A\b\B".to_string();
    }
    format!(r"(?s)\A(?:{})\z", alts.join("|"))
}

/// An allowed folder may be a link, as `/tmp` on macOS. Adds the places that such folders lead to.
fn add_real_folders(folders: &mut Vec<String>, windows: bool) {
    for i in 0..folders.len() {
        let folder = &folders[i];
        // On Windows "/x" belongs to the drive of each call.
        let any_drive = windows && folder.starts_with('/') && !folder.starts_with("//");
        if any_drive || !is_absolute_path(folder, windows) {
            continue;
        }
        if let Some(real) = resolve_symlinks_best_effort(folder, windows) {
            if !folders.contains(&real) {
                folders.push(real);
            }
        }
    }
}

pub(crate) fn resolve_symlinks_best_effort(raw: &str, windows: bool) -> Option<String> {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    // A star stands for any name. It never is the name of a link.
    let separator = |c: char| c == '/' || (windows && c == '\\');
    let plain: usize = raw
        .split_inclusive(separator)
        .take_while(|part| !matches!(part.trim_end_matches(separator), "*" | "**"))
        .map(str::len)
        .sum();
    let (raw, pattern) = raw.split_at(plain);
    if !pattern.is_empty() {
        let real = resolve_symlinks_best_effort(raw, windows)?;
        return Some(format!("{}/{pattern}", real.trim_end_matches(separator)));
    }

    let clean = |s: &str| {
        if !windows && s.starts_with('/') {
            return clean_path_prefix(s);
        }
        // Windows puts `\\?\` in front of a real name.
        match s.strip_prefix(r"\\?\") {
            Some(rest) if is_win_drive_path(rest) => rest.to_string(),
            _ => s.to_string(),
        }
    };
    let cleaned = clean(raw);
    let start = Path::new(&cleaned);
    if let Ok(r) = std::fs::canonicalize(start) {
        return r.to_str().map(clean);
    }
    let mut cur = start;
    let mut suffix: Vec<OsString> = Vec::new();
    while let Some(parent) = cur.parent() {
        if parent == cur {
            break;
        }
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        }
        cur = parent;
        if let Ok(r) = std::fs::canonicalize(cur) {
            let mut out: PathBuf = r;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return out.to_str().map(clean);
        }
    }
    None
}

/// Builds the plug-in environment allow-list: `PATH`, `HOME`, `TMPDIR`, `SystemRoot`
/// plus configured names, sorted without ASCII case, deduplicated without ASCII case,
/// validated for empty/`=`/`\0`, at most `TG_MAX_ENV`.
fn normalize_plugin_env(extra: &[String]) -> Result<Vec<String>, Error> {
    let mut names: Vec<String> = ["PATH", "HOME", "TMPDIR", "SystemRoot"]
        .into_iter()
        .map(String::from)
        .collect();
    for raw in extra {
        if raw.is_empty() || raw.contains('=') || raw.contains('\0') {
            return Err(Error::only_new(format!(
                "invalid plug-in environment variable name {raw:?}"
            )));
        }
        if !names.iter().any(|n| n.eq_ignore_ascii_case(raw)) {
            names.push(raw.clone());
        }
    }
    names.sort_by_key(|a| a.to_ascii_lowercase());
    if names.len() > TG_MAX_ENV as usize {
        return Err(Error::only_new(format!(
            "a plug-in may see at most {TG_MAX_ENV} environment variables"
        )));
    }
    Ok(names)
}
