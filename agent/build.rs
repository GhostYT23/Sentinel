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
        // Needed by protoc 3.12 (Ubuntu 22.04) and ignored by newer ones.
        .protoc_arg("--experimental_allow_proto3_optional")
        .compile_protos(&["../proto/sentinel.proto"], &["../proto"])?;
    Ok(())
}
