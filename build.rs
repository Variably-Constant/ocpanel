//! Builds the user portal's RemoteApp client, remoteapp/, a workspace of its
//! own, for the browser, writing only under OUT_DIR so a read-only source
//! tree builds too: the client's sources are copied to OUT_DIR/remoteapp-src,
//! patches/apply.sh makes the patched crates beside them, cargo builds the
//! client for wasm32 in OUT_DIR/remoteapp-target, and wasm-bindgen writes
//! remoteapp.js and remoteapp_bg.wasm into OUT_DIR/remoteapp, which
//! src/assets.rs embeds. It needs sh, curl or wget, sha256sum, tar and patch,
//! which Git for Windows provides on Windows.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// What of remoteapp/ the build reads: its manifest, lock file, cargo
/// configuration, sources and patches.
const CLIENT_FILES: [&str; 5] = ["Cargo.toml", "Cargo.lock", ".cargo", "src", "patches"];

fn main() {
    if let Err(error) = build() {
        println!("cargo::error={error}");
        std::process::exit(1);
    }
}

fn build() -> Result<(), String> {
    for watched in [
        "remoteapp/Cargo.toml",
        "remoteapp/Cargo.lock",
        "remoteapp/.cargo/config.toml",
        "remoteapp/src",
        "remoteapp/patches",
    ] {
        println!("cargo::rerun-if-changed={watched}");
    }
    let client = PathBuf::from(variable("CARGO_MANIFEST_DIR")?).join("remoteapp");
    let out = PathBuf::from(variable("OUT_DIR")?);
    let work = out.join("remoteapp-src");
    let target_dir = out.join("remoteapp-target");
    let glue = out.join("remoteapp");
    for name in CLIENT_FILES {
        copy(&client.join(name), &work.join(name))?;
    }

    let mut apply = Command::new("sh");
    apply.arg(work.join("patches").join("apply.sh"));
    run(&mut apply, "the RemoteApp client's crate patches")?;

    let mut cargo = Command::new(variable("CARGO")?);
    cargo
        .current_dir(&work)
        .args([
            "build",
            "--locked",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
        ])
        .arg("--target-dir")
        .arg(&target_dir)
        .env_remove("RUSTFLAGS")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            "--cfg\u{1f}getrandom_backend=\"wasm_js\"",
        );
    run(&mut cargo, "the RemoteApp client's wasm32 build")?;

    let wasm = target_dir
        .join("wasm32-unknown-unknown")
        .join("release")
        .join("ocpanel_remoteapp.wasm");
    bindgen(&wasm, &glue)
}

/// Copies the file or directory `from` to `to`, replacing files already
/// there.
fn copy(from: &Path, to: &Path) -> Result<(), String> {
    let failed = |error: std::io::Error| format!("{} -> {}: {error}", from.display(), to.display());
    if from.is_dir() {
        fs::create_dir_all(to).map_err(failed)?;
        for entry in fs::read_dir(from).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            copy(&entry.path(), &to.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).map_err(failed)?;
    }
    fs::copy(from, to).map_err(failed)?;
    Ok(())
}

/// The environment variable `name`, which cargo sets for build scripts.
fn variable(name: &str) -> Result<String, String> {
    env::var(name).map_err(|error| format!("{name}: {error}"))
}

/// Runs `command`, naming `what` when it cannot start or fails.
fn run(command: &mut Command, what: &str) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|error| format!("{what} could not start: {error}"))?;
    match status.success() {
        true => Ok(()),
        false => Err(format!("{what} failed with {status}")),
    }
}

/// Writes the JavaScript glue for the module `wasm` into `out`, as an ES
/// module the page imports.
fn bindgen(wasm: &Path, out: &Path) -> Result<(), String> {
    wasm_bindgen_cli_support::Bindgen::new()
        .input_path(wasm)
        .web(true)
        .map_err(|error| format!("wasm-bindgen: {error}"))?
        .typescript(false)
        .out_name("remoteapp")
        .generate(out)
        .map_err(|error| format!("wasm-bindgen: {error}"))
}
