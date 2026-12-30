#![forbid(unsafe_code)]

//! `tg-proxy`: Tool Guard 0.9.0 HTTP runtime policy proxy.

mod chain;
mod config;
mod escalation;
mod evaluate;
mod http;
mod metrics;
mod ratelimit;
#[cfg(test)]
mod tests;
mod velocity;

use std::env;
use std::process;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tg_audit::{DecisionReceipt, Timestamp, Trace};
use tg_engine::Engine;
use tg_policy::{compile, load_dir, policy_set_hash, program_dir, Policy, Settings};

use crate::chain::{AuditChain, AuditError};
use crate::config::{listen, parse_args, system_policies, usage_text, Config, ENGINE_VERSION};
use crate::escalation::EscalationStore;
use crate::http::{serve, Request, Response, ServerControl};
use crate::metrics::Metrics;
use crate::ratelimit::RateLimiter;
use crate::velocity::VelocityTracker;

pub struct PolicySnapshot {
    pub policies: Vec<Policy>,
    pub policy_set_hash: String,
    pub engine: Engine,
}

pub struct Proxy {
    pub cfg: Config,
    pub snapshot: ArcSwap<PolicySnapshot>,
    pub audit: AuditChain,
    pub escalations: EscalationStore,
    pub rate_limit: Option<RateLimiter>,
    pub velocity: Option<VelocityTracker>,
    pub metrics: Metrics,
    pub started_at: Timestamp,
    pub started_mono: Instant,
}

impl PolicySnapshot {
    fn load(cfg: &Config) -> Result<Self, String> {
        let policies = load_dir(&cfg.policy_dir).map_err(|e| e.to_string())?;
        let system = system_policies(cfg, &policies)?;
        let settings = Settings {
            engine_version: ENGINE_VERSION.to_string(),
            home: env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default(),
            // Proxy evaluates remote/other-user shell commands; keep shell_home empty
            // so agent `~`, `$HOME`, and bare `cd` stay unknown and fail closed.
            shell_home: String::new(),
            windows_paths: cfg!(windows),
            fold_paths: cfg!(target_os = "macos"),
            caller_mode: cfg.default_mode,
            program_dir: program_dir(),
            plugins: cfg.plugins.clone(),
            ..Settings::default()
        };
        let bytes = compile(&policies, &system, &settings, false).map_err(|e| e.to_string())?;
        Ok(Self {
            policy_set_hash: policy_set_hash(&policies),
            policies,
            engine: Engine::open(bytes).map_err(|e| e.to_string())?,
        })
    }
}

impl Proxy {
    pub fn new(mut cfg: Config) -> Result<Self, String> {
        cfg.audit_log = tg_audit::resolve_log_path(
            &cfg.audit_log,
            cfg.protect_self.then_some(&mut cfg.protect_paths),
        )
        .map_err(|e| format!("audit log: {e}"))?
        .into();
        let snapshot = PolicySnapshot::load(&cfg)?;
        let audit = AuditChain::open(
            &cfg.audit_log,
            cfg.audit_sync_mode,
            cfg.audit_sync_every,
            cfg.audit_rotate_bytes,
        )?;
        let rate_limit = (cfg.rate_limit_rps > 0.0)
            .then(|| RateLimiter::new(cfg.rate_limit_rps, cfg.rate_limit_burst));
        let velocity = cfg.velocity_track.then(VelocityTracker::new);
        Ok(Self {
            started_at: Timestamp::now_utc(),
            started_mono: Instant::now(),
            snapshot: ArcSwap::from_pointee(snapshot),
            cfg,
            audit,
            escalations: EscalationStore::new(),
            rate_limit,
            velocity,
            metrics: Metrics {
                load_count: 1.into(),
                ..Metrics::default()
            },
        })
    }

    fn reload(&self) -> Result<usize, String> {
        let next = PolicySnapshot::load(&self.cfg)?;
        let count = next.policies.len();
        self.snapshot.store(Arc::new(next));
        self.metrics.load_count.fetch_add(1, Ordering::Relaxed);
        Ok(count)
    }

    fn stamp_trace_provenance(
        &self,
        trace: &mut Trace,
        override_hash: &str,
    ) -> Result<(), AuditError> {
        let snapshot;
        let hash = if override_hash.is_empty() {
            snapshot = self.snapshot.load();
            &snapshot.policy_set_hash
        } else {
            override_hash
        };
        tg_audit::stamp_provenance(trace, ENGINE_VERSION, hash)
            .map_err(|e| AuditError::plain(e.to_string()))
    }

    fn append_logged(
        &self,
        trace: &mut Trace,
        hash: &str,
        durable: bool,
        tag: &str,
    ) -> Result<(), AuditError> {
        let report = |stage: &str, err: &AuditError| {
            eprintln!("tg-proxy: {tag} {stage}: {err}");
            self.metrics
                .audit_failure_count
                .fetch_add(1, Ordering::Relaxed);
        };
        self.stamp_trace_provenance(trace, hash)
            .inspect_err(|e| report("provenance", e))?;
        self.audit
            .append(trace, durable)
            .inspect_err(|e| report("audit", e))
    }

    fn receipt_for_appended_trace(&self, trace: &Trace) -> Option<DecisionReceipt> {
        let r = tg_audit::new_decision_receipt(trace);
        if r.is_none() {
            eprintln!(
                "tg-proxy: could not construct receipt for appended trace {:?}",
                trace.trace_id
            );
        }
        r
    }

    pub fn dispatch(&self, req: &Request) -> Response {
        match req.path.as_str() {
            "/healthz" | "/readyz" | "/policies" | "/metrics" if req.method != "GET" => {
                method_not_allowed("GET")
            }
            "/healthz" => self.handle_healthz(),
            "/readyz" => self.handle_readyz(),
            "/policies" => self.handle_policies(),
            "/metrics" => Response::text(200, self.render_metrics()),
            "/evaluate" | "/reload" if req.method != "POST" => method_not_allowed("POST"),
            "/evaluate" => self.handle_evaluate(req),
            "/reload" => match self.reload() {
                Ok(loaded) => Response::json_value(200, &serde_json::json!({"loaded": loaded})),
                Err(err) => Response::err_json(500, err),
            },
            "/escalations" => self.handle_list_escalations(req),
            p if p.starts_with("/escalations/") => self.handle_escalation_by_id(req),
            _ => Response::http_error(404, "404 page not found"),
        }
    }

    fn handle_healthz(&self) -> Response {
        let started_sec = Timestamp::from_unix_utc(self.started_at.unix_secs(), 0)
            .unwrap_or(self.started_at)
            .to_string();
        Response::json_value(
            200,
            &serde_json::json!({
                "status": "ok", "started_at": started_sec,
                "uptime_s": self.started_mono.elapsed().as_secs() as i64,
            }),
        )
    }

    fn handle_readyz(&self) -> Response {
        let n = self.snapshot.load().policies.len();
        let reason = if self.audit.is_poisoned() {
            "audit writer is poisoned; restart after repairing and verifying the audit log"
        } else if n == 0 && self.cfg.fail_closed {
            "no policies loaded and -fail-closed is set"
        } else {
            return Response::json_value(
                200,
                &serde_json::json!({"status": "ready", "policies": n}),
            );
        };
        Response::json_value(
            503,
            &serde_json::json!({"status": "not_ready", "reason": reason, "policies": n}),
        )
    }

    fn handle_policies(&self) -> Response {
        let out: Vec<serde_json::Value> = self.snapshot.load().policies.iter().map(|pol| {
            serde_json::json!({
                "policy_id": pol.policy_id, "name": pol.name, "version": pol.version,
                "mode": pol.mode.as_str(), "status": pol.status.as_str(), "rule_count": pol.rules.len(),
            })
        }).collect();
        Response::json_value(200, &out)
    }
}

pub fn method_not_allowed(allowed: &'static str) -> Response {
    Response::err_json(405, format!("{allowed} only")).with_header("Allow", allowed)
}

#[cfg(unix)]
fn install_signals(proxy: Arc<Proxy>, ctrl: Arc<ServerControl>) {
    use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;
    if let Ok(mut sigs) = Signals::new([SIGHUP, SIGINT, SIGTERM]) {
        std::thread::spawn(move || {
            for sig in sigs.forever() {
                match sig {
                    SIGHUP => match proxy.reload() {
                        Ok(n) => eprintln!("tg-proxy: reloaded {n} policies"),
                        Err(e) => eprintln!("tg-proxy: SIGHUP reload failed: {e}"),
                    },
                    SIGINT | SIGTERM => {
                        eprintln!("tg-proxy: shutting down");
                        ctrl.trigger_shutdown();
                        break;
                    }
                    _ => {}
                }
            }
        });
    }
}

#[cfg(not(unix))]
fn install_signals(_proxy: Arc<Proxy>, _ctrl: Arc<ServerControl>) {}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let cfg = match parse_args(&args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            if msg.starts_with("flag ") || msg.starts_with("invalid ") {
                eprint!("{}", usage_text());
                process::exit(2);
            }
            process::exit(1);
        }
    };
    if cfg.show_help {
        eprint!("{}", usage_text());
        return;
    }
    if cfg.show_version {
        println!("tg-proxy {ENGINE_VERSION}\nengine c11+rust");
        return;
    }

    let proxy = match Proxy::new(cfg) {
        Ok(p) => Arc::new(p),
        Err(e) => {
            eprintln!("tg-proxy: {e}");
            process::exit(1);
        }
    };
    let cfg = &proxy.cfg;
    let pol_dir = cfg.policy_dir.display().to_string();
    eprintln!(
        "tg-proxy: loaded {} policies from {pol_dir:?}",
        proxy.snapshot.load().policies.len()
    );
    eprintln!(
        "tg-proxy: audit chain continues from tail {:?}",
        proxy.audit.last_hash_short()
    );

    let listener = match listen(&cfg.listen) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("tg-proxy: serve: listen {}: {e}", cfg.listen);
            process::exit(1);
        }
    };
    let ctrl = ServerControl::new();
    install_signals(Arc::clone(&proxy), Arc::clone(&ctrl));

    let (rp, rc) = (Arc::clone(&proxy), Arc::clone(&ctrl));
    std::thread::spawn(move || {
        while !rc.is_shutdown() {
            for _ in 0..300 {
                if rc.is_shutdown() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let (exp, fails) = rp
                .escalations
                .reap_expired_audited(|e| rp.emit_escalation_expiry(e));
            if !exp.is_empty() {
                eprintln!(
                    "tg-proxy: escalation reaper expired {} pending entries",
                    exp.len()
                );
            }
            for f in fails {
                eprintln!(
                    "tg-proxy: expire escalation {} audit: {}",
                    f.escalation.id, f.err
                );
            }
        }
    });

    eprintln!(
        "tg-proxy: listening on {} (default-mode={} fail-closed={} unknown-tools-deny={})",
        listener
            .local_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| cfg.listen.clone()),
        cfg.default_mode.as_str(),
        cfg.fail_closed,
        cfg.unknown_tools_deny
    );
    if let Err(e) = serve(
        listener,
        ctrl,
        Arc::new(move |req: &Request| proxy.dispatch(req)),
    ) {
        eprintln!("tg-proxy: serve: {e}");
        process::exit(1);
    }
}
