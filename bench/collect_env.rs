---
[package]
edition = "2024"
[dependencies]
serde_json = "1"
---

#[allow(dead_code)]
mod benchmark_env;

fn main() {
    println!("{}", benchmark_env::proxy());
}
