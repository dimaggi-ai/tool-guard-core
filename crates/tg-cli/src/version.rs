//! `tg version` command.

pub const ENGINE_VERSION: &str = "0.9.0";

pub fn run() -> i32 {
    println!("tg {ENGINE_VERSION}");
    println!("engine c11+rust");
    0
}
