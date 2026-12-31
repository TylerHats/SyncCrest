fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    // <repo>/rust/crates/synccrest-svc -> <repo>
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("Failed to locate repo root");

    let rc_path = repo_root.join("src/service/service.rc");
    let inc_service = repo_root.join("src/service");
    let inc_common = repo_root.join("src/common");
    let manifest_xml = repo_root.join("src/service/service.manifest");
    let version_rh = repo_root.join("src/common/version_common.rh");
    let icon_path = repo_root.join("assets/app.ico");

    println!("cargo:rerun-if-changed={}", rc_path.display());
    println!("cargo:rerun-if-changed={}", manifest_xml.display());
    println!("cargo:rerun-if-changed={}", version_rh.display());
    println!("cargo:rerun-if-changed={}", icon_path.display());

    let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let res_path = out_dir.join("service.res");

    let status = std::process::Command::new("x86_64-w64-mingw32-windres")
        .arg("-I")
        .arg(&inc_service)
        .arg("-I")
        .arg(&inc_common)
        .arg(&rc_path)
        .arg("-O")
        .arg("res")
        .arg("-o")
        .arg(&res_path)
        .status();

    let ok = match status {
        Ok(s) if s.success() => true,
        _ => {
            // Fallback to llvm-rc if windres is unavailable
            std::process::Command::new("llvm-rc")
                .arg("/FO")
                .arg(&res_path)
                .arg(format!("/I{}", inc_service.display()))
                .arg(format!("/I{}", inc_common.display()))
                .arg(&rc_path)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
    };

    if !ok {
        panic!("Failed to compile Windows resources ({})", rc_path.display());
    }

    println!("cargo:rustc-link-arg-bin=SyncCrestSvc={}", res_path.display());
}
