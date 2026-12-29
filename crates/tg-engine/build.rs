use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let engine_dir = manifest_dir.join("../../engine");
    let include_dir = engine_dir.join("include");
    let src_dir = engine_dir.join("src");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let is_windows = target_os == "windows";

    let mut files = vec![
        "open.c", "json.c", "value.c", "shell.c", "scan.c", "decide.c", "path.c", "reason.c",
        "sha256.c", "hook.c", "log.c",
    ];
    files.push(if is_windows { "os_win.c" } else { "os_posix.c" });

    for hdr in [
        include_dir.join("tg_format.h"),
        include_dir.join("tg_engine.h"),
        include_dir.join("tg_hook.h"),
        src_dir.join("internal.h"),
        src_dir.join("os.h"),
        src_dir.join("case.inc"),
    ] {
        println!("cargo:rerun-if-changed={}", hdr.display());
    }

    let probe_c = manifest_dir.join("src/layout_probe.c");
    println!("cargo:rerun-if-changed={}", probe_c.display());

    let mut build = cc::Build::new();
    build
        .include(&include_dir)
        .include(&src_dir)
        .opt_level(3)
        .flag("-std=c11")
        .flag("-Wall")
        .flag("-Wextra")
        .flag("-Werror")
        .flag("-Wvla")
        .flag("-Wpedantic");

    // Match engine/Makefile hardening flags where supported by the target toolchain.
    if !is_windows {
        build.flag_if_supported("-fstack-protector-strong");
        build.define("_FORTIFY_SOURCE", Some("2"));
    }

    for f in &files {
        let p = src_dir.join(f);
        println!("cargo:rerun-if-changed={}", p.display());
        build.file(p);
    }
    build.file(probe_c);

    build.compile("tgengine");
}
