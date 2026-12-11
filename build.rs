fn main() {
    println!("cargo:rerun-if-changed=assets/rmule.rc");
    println!("cargo:rerun-if-changed=assets/rmule-app-icon.ico");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        embed_windows_icon();
    }
}

fn embed_windows_icon() {
    let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let res_path = out_dir.join("rmule.res");
    let rc_path = std::path::Path::new("assets/rmule.rc");

    // Try MSVC rc.exe, then llvm-rc, then GNU windres
    let compiled = std::process::Command::new("rc.exe")
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(rc_path)
        .status()
        .is_ok_and(|s| s.success())
        || std::process::Command::new("llvm-rc")
            .arg("/FO")
            .arg(&res_path)
            .arg(rc_path)
            .status()
            .is_ok_and(|s| s.success())
        || std::process::Command::new("windres")
            .arg(rc_path)
            .arg("-O")
            .arg("coff")
            .arg("-o")
            .arg(&res_path)
            .status()
            .is_ok_and(|s| s.success());

    if compiled {
        println!("cargo:rustc-link-arg-bin=rmule={}", res_path.display());
    } else {
        println!(
            "cargo:warning=Windows resource compiler (rc.exe/llvm-rc/windres) not found; rmule.exe will build without embedded icon."
        );
    }
}
