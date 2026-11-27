// Compiles the OpenVPN3 core + userspace memory TUN C-ABI shim (native/) into
// a shared library via CMake + Ninja, links it into the Rust binary, and stages
// the runtime shared libraries next to the executable so the artifact is
// self-contained. No UAC elevation manifest is embedded because the memory TUN
// runs entirely in userspace without TAP/DCO drivers or OS route edits.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let native = manifest_dir.join("native");

    for f in [
        "ovpn_shim.cpp",
        "ovpn_ffi.h",
        "ovpnffi.def",
        "CMakeLists.txt",
        "compat/tap-windows.h",
    ] {
        println!("cargo:rerun-if-changed={}", native.join(f).display());
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=VCPKG_ROOT");
    println!("cargo:rerun-if-env-changed=MSYS2_UCRT64_ROOT");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    if let Ok(vcpkg_root) = env::var("VCPKG_ROOT")
        && !vcpkg_root.trim().is_empty()
    {
        build_with_vcpkg(&native, &vcpkg_root, &target_os, &target_arch);
    } else if target_os == "windows" {
        build_with_msys2_ucrt64(&native);
    } else {
        panic!(
            "VCPKG_ROOT must point at a vcpkg checkout with the OpenVPN3 deps installed \
             (asio fmt jsoncpp lz4 openssl xxhash pkgconf)"
        );
    }
}

fn build_with_vcpkg(native: &Path, vcpkg_root: &str, target_os: &str, target_arch: &str) {
    let vcpkg_root = PathBuf::from(vcpkg_root.replace('\\', "/"));
    let toolchain = vcpkg_root.join("scripts/buildsystems/vcpkg.cmake");

    let vc_arch = match target_arch {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    let triplet = match target_os {
        "windows" => format!("{vc_arch}-windows"),
        "macos" => format!("{vc_arch}-osx"),
        _ => format!("{vc_arch}-linux-dynamic"),
    };

    let mut cfg = cmake::Config::new(native);
    cfg.generator("Ninja")
        .profile("Release")
        .define("CMAKE_TOOLCHAIN_FILE", toolchain.to_string_lossy().as_ref())
        .define("VCPKG_TARGET_TRIPLET", &triplet);
    let dst = cfg.build();

    println!(
        "cargo:rustc-link-search=native={}",
        dst.join("lib").display()
    );
    println!("cargo:rustc-link-lib=dylib=ovpnffi");

    if target_os == "linux" && target_arch == "aarch64" {
        let vcpkg_lib_dir = vcpkg_root.join("installed").join(&triplet).join("lib");
        println!("cargo:rustc-link-search=native={}", vcpkg_lib_dir.display());
        println!("cargo:rustc-link-arg=-Wl,--no-as-needed");
        println!("cargo:rustc-link-lib=dylib=jsoncpp");
        println!("cargo:rustc-link-lib=dylib=stdc++");
        println!("cargo:rustc-link-arg=-Wl,--as-needed");
    }

    match target_os {
        "linux" => println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN"),
        "macos" => println!("cargo:rustc-link-arg=-Wl,-rpath,@loader_path"),
        _ => {}
    }

    stage_vcpkg_runtime_libs(&dst, &vcpkg_root, &triplet, target_os);
}

fn build_with_msys2_ucrt64(native: &Path) {
    let ucrt_root = find_msys2_ucrt64().expect(
        "Neither VCPKG_ROOT nor MSYS2 UCRT64 (e.g. C:\\Envir\\msys64\\ucrt64) was found. \
         Set VCPKG_ROOT or MSYS2_UCRT64_ROOT.",
    );
    let ucrt_bin = ucrt_root.join("bin");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let build_dir = out_dir.join("ovpnffi-build");
    let install_dir = out_dir.join("ovpnffi-install");

    let current_path = env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![ucrt_bin.clone()];
    paths.extend(env::split_paths(&current_path));
    let combined_path = env::join_paths(paths).unwrap();

    let status = Command::new(ucrt_bin.join("cmake.exe"))
        .env("PATH", &combined_path)
        .arg("-S")
        .arg(native)
        .arg("-B")
        .arg(&build_dir)
        .arg("-G")
        .arg("Ninja")
        .arg("-DCMAKE_BUILD_TYPE=Release")
        .arg(format!(
            "-DCMAKE_C_COMPILER={}",
            ucrt_bin
                .join("gcc.exe")
                .display()
                .to_string()
                .replace('\\', "/")
        ))
        .arg(format!(
            "-DCMAKE_CXX_COMPILER={}",
            ucrt_bin
                .join("g++.exe")
                .display()
                .to_string()
                .replace('\\', "/")
        ))
        .arg(format!(
            "-DCMAKE_PREFIX_PATH={}",
            ucrt_root.display().to_string().replace('\\', "/")
        ))
        .arg(format!(
            "-DCMAKE_INSTALL_PREFIX={}",
            install_dir.display().to_string().replace('\\', "/")
        ))
        .status()
        .expect("failed to invoke MSYS2 cmake.exe");
    assert!(status.success(), "CMake configure for ovpnffi failed");

    let status = Command::new(ucrt_bin.join("cmake.exe"))
        .env("PATH", &combined_path)
        .arg("--build")
        .arg(&build_dir)
        .status()
        .expect("failed to invoke MSYS2 cmake --build");
    assert!(status.success(), "CMake build for ovpnffi failed");

    let status = Command::new(ucrt_bin.join("cmake.exe"))
        .env("PATH", &combined_path)
        .arg("--install")
        .arg(&build_dir)
        .status()
        .expect("failed to invoke MSYS2 cmake --install");
    assert!(status.success(), "CMake install for ovpnffi failed");

    // Generate an MSVC-compatible ovpnffi.lib import library from ovpnffi.def.
    let lib_dir = install_dir.join("lib");
    fs::create_dir_all(&lib_dir).unwrap();
    let import_lib = lib_dir.join("ovpnffi.lib");
    let def_file = native.join("ovpnffi.def");
    let dlltool_status = Command::new(ucrt_bin.join("dlltool.exe"))
        .env("PATH", &combined_path)
        .arg("-d")
        .arg(&def_file)
        .arg("-l")
        .arg(&import_lib)
        .arg("-D")
        .arg("ovpnffi.dll")
        .status()
        .expect("failed to invoke dlltool.exe");
    assert!(
        dlltool_status.success(),
        "dlltool failed to generate ovpnffi.lib"
    );

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=dylib=ovpnffi");

    // Stage ovpnffi.dll and the exact UCRT64 runtime DLLs beside the executable.
    let Some(exe_dir) = exe_dir_from_out_dir(&out_dir) else {
        return;
    };
    let ovpn_dll = install_dir.join("bin").join("ovpnffi.dll");
    let _ = fs::copy(&ovpn_dll, exe_dir.join("ovpnffi.dll"));

    for dll in [
        "libcrypto-3-x64.dll",
        "libssl-3-x64.dll",
        "liblz4.dll",
        "libfmt-12.dll",
        "libjsoncpp-26.dll",
        "libxxhash.dll",
        "libstdc++-6.dll",
        "libgcc_s_seh-1.dll",
        "libwinpthread-1.dll",
    ] {
        let src = ucrt_bin.join(dll);
        if src.exists() {
            let _ = fs::copy(&src, exe_dir.join(dll));
        }
    }
    // Also copy any versioned libfmt*.dll / libjsoncpp*.dll if versions differ.
    if let Ok(entries) = fs::read_dir(&ucrt_bin) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if (name_str.starts_with("libfmt") || name_str.starts_with("libjsoncpp"))
                && name_str.ends_with(".dll")
            {
                let _ = fs::copy(entry.path(), exe_dir.join(name_str));
            }
        }
    }
}

fn find_msys2_ucrt64() -> Option<PathBuf> {
    if let Ok(custom) = env::var("MSYS2_UCRT64_ROOT") {
        let path = PathBuf::from(custom);
        if path.join("bin/cmake.exe").exists() {
            return Some(path);
        }
    }
    for candidate in [r"C:\Envir\msys64\ucrt64", r"C:\msys64\ucrt64"] {
        let path = PathBuf::from(candidate);
        if path.join("bin/cmake.exe").exists() {
            return Some(path);
        }
    }
    None
}

fn exe_dir_from_out_dir(out_dir: &Path) -> Option<PathBuf> {
    // OUT_DIR = target/<profile>/build/<pkg>-<hash>/out -> exe dir is 3 up.
    out_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

fn stage_vcpkg_runtime_libs(install_dir: &Path, vcpkg_root: &Path, triplet: &str, target_os: &str) {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let Some(exe_dir) = exe_dir_from_out_dir(&out_dir) else {
        return;
    };

    let is_shared_lib: fn(&str) -> bool = match target_os {
        "windows" => |n| n.ends_with(".dll"),
        "macos" => |n| n.ends_with(".dylib"),
        _ => |n| n.contains(".so"),
    };

    let mut libs = Vec::new();
    collect_libs(install_dir, &is_shared_lib, &mut libs);
    collect_libs(&install_dir.join("build"), &is_shared_lib, &mut libs);
    if target_os != "windows" {
        let vc_installed = vcpkg_root.join("installed").join(triplet);
        collect_libs(&vc_installed.join("bin"), &is_shared_lib, &mut libs);
        collect_libs(&vc_installed.join("lib"), &is_shared_lib, &mut libs);
    }

    let mut seen = HashSet::new();
    for lib in libs {
        let Some(name) = lib.file_name() else {
            continue;
        };
        if !seen.insert(name.to_owned()) {
            continue;
        }
        let _ = fs::copy(&lib, exe_dir.join(name));
    }
}

fn collect_libs(dir: &Path, is_shared_lib: &fn(&str) -> bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_libs(&path, is_shared_lib, out);
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_shared_lib)
        {
            out.push(path);
        }
    }
}
