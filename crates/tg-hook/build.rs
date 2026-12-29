fn main() {
    println!("cargo:rerun-if-changed=../../engine/src");
    println!("cargo:rerun-if-changed=../../engine/include");
    cc::Build::new()
        .file("../../engine/src/main.c")
        .include("../../engine/include")
        .opt_level(3)
        .std("c11")
        .flag_if_supported("-Wall")
        .flag_if_supported("-Wextra")
        .flag_if_supported("-D_FORTIFY_SOURCE=2")
        .flag_if_supported("-fstack-protector-strong")
        .compile("hookmain");
}
