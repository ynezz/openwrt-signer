use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=OPENWRT_SIGNER_GIT_SHA");
    let head_path = std::path::Path::new("../.git/HEAD");
    if head_path.exists() {
        println!("cargo:rerun-if-changed=../.git/HEAD");
        if let Ok(head) = std::fs::read_to_string(head_path) {
            if let Some(ref_path) = head.trim().strip_prefix("ref: ") {
                println!("cargo:rerun-if-changed=../.git/{ref_path}");
            }
        }
    }
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".into());
    println!("cargo:rustc-env=OPENWRT_SIGNER_TARGET={target}");

    let git_sha = std::env::var("OPENWRT_SIGNER_GIT_SHA")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short=12", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=OPENWRT_SIGNER_GIT_SHA={git_sha}");
}
