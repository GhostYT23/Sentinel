use std::{env, path::PathBuf, process::Command};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=ebpf/events.c");
    println!("cargo:rerun-if-env-changed=CLANG");
    println!("cargo:rerun-if-changed=../proto/sentinel.proto");
    let obj = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("events.o");
    let status = Command::new(env::var_os("CLANG").unwrap_or_else(|| "clang".into()))
        .args([
            "-target",
            "bpfel",
            "-O2",
            "-Wall",
            "-Werror",
            "-c",
            "ebpf/events.c",
            "-o",
        ])
        .arg(obj)
        .status()?;
    assert!(
        status.success(),
        "BPF build failed (requires Clang with BPF support)"
    );
    tonic_prost_build::configure()
        .build_server(false)
        .compile_protos(&["../proto/sentinel.proto"], &["../proto"])?;
    Ok(())
}
