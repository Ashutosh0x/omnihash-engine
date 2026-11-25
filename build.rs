use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=CMakeLists.txt");
    println!("cargo:rerun-if-changed=include/omnihash_bridge.h");
    println!("cargo:rerun-if-changed=src/sha256_scalar.hpp");
    println!("cargo:rerun-if-changed=src/cpu_engine.cpp");
    println!("cargo:rerun-if-changed=src/telemetry.cpp");
    println!("cargo:rerun-if-changed=src/gpu_opencl.cpp");
    println!("cargo:rerun-if-changed=src/gpu_engine.cu");
    println!("cargo:rerun-if-changed=src/net_tls.cpp");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let cmake_build_dir = out_dir.join("cmake_build");
    let lib_out_dir = out_dir.join("cmake_lib");

    std::fs::create_dir_all(&cmake_build_dir).expect("Failed to create cmake build dir");
    std::fs::create_dir_all(&lib_out_dir).expect("Failed to create cmake lib dir");

    let lib_out_str = lib_out_dir.to_string_lossy().to_string();

    let mut cfg = Command::new("cmake");
    cfg.arg("-S")
        .arg(&manifest_dir)
        .arg("-B")
        .arg(&cmake_build_dir)
        .arg("-DCMAKE_BUILD_TYPE=Release")
        .arg(format!("-DCMAKE_ARCHIVE_OUTPUT_DIRECTORY={}", lib_out_str))
        .arg(format!(
            "-DCMAKE_ARCHIVE_OUTPUT_DIRECTORY_RELEASE={}",
            lib_out_str
        ));

    let cfg_status = cfg
        .status()
        .expect("Failed to invoke cmake. Ensure CMake is installed and on PATH.");
    if !cfg_status.success() {
        panic!("CMake configure step failed with status: {}", cfg_status);
    }

    let bld_status = Command::new("cmake")
        .arg("--build")
        .arg(&cmake_build_dir)
        .arg("--config")
        .arg("Release")
        .arg("--parallel")
        .status()
        .expect("Failed to run cmake --build");
    if !bld_status.success() {
        panic!("CMake build step failed with status: {}", bld_status);
    }

    println!("cargo:rerun-if-changed=include/randomx_engine.hpp");
    println!("cargo:rerun-if-changed=src/randomx_engine.cpp");
    println!("cargo:rustc-link-search=native={}", lib_out_str);
    println!("cargo:rustc-link-lib=static=omnihash_native");
    println!("cargo:rustc-link-lib=static=randomx");
    #[cfg(target_os = "windows")]
    println!("cargo:rustc-link-lib=dylib=advapi32");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        println!("cargo:rustc-link-lib=ws2_32");
        println!("cargo:rustc-link-lib=secur32");
        println!("cargo:rustc-link-lib=winhttp");
    } else if target_os == "linux" {
        println!("cargo:rustc-link-lib=stdc++");
        println!("cargo:rustc-link-lib=dl");
        println!("cargo:rustc-link-lib=pthread");
    } else if target_os == "macos" {
        println!("cargo:rustc-link-lib=c++");
    }
}
