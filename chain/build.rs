//! Compiles `contracts/` with forge so `sol!` can load the ABI + bytecode artifact.
use std::path::Path;
use std::process::Command;

const ARTIFACT: &str = "out/ProofRegistry.sol/ProofRegistry.json";

fn main() {
    println!("cargo:rerun-if-changed=contracts");
    println!("cargo:rerun-if-changed=foundry.toml");
    let status = Command::new("forge").args(["build", "--skip", "test"]).status();
    match status {
        Ok(s) if s.success() => {}
        _ if Path::new(ARTIFACT).exists() => {
            println!("cargo:warning=forge build failed or forge missing; using existing {ARTIFACT}");
        }
        _ => panic!("`forge build` failed and {ARTIFACT} is missing; install Foundry (foundryup)"),
    }
}
