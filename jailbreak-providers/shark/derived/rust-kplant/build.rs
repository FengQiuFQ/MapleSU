use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ndk = env::var("ANDROID_NDK_HOME")
        .unwrap_or_else(|_| "/opt/android-sdk/ndk/28.2.13676358".to_string());
    let host = if cfg!(target_os = "macos") {
        "darwin-x86_64"
    } else if cfg!(target_os = "windows") {
        "windows-x86_64"
    } else {
        "linux-x86_64"
    };
    let suffix = if cfg!(target_os = "windows") { ".cmd" } else { "" };
    let cc = format!(
        "{}/toolchains/llvm/prebuilt/{}/bin/aarch64-linux-android31-clang{}",
        ndk, host, suffix
    );
    let feats = ["K61269", "K61238", "K61258", "V2502", "V2502W", "CPH2841", "V2562", "K66118", "K61821P"];
    let feat = feats
        .iter()
        .find(|f| env::var_os(format!("CARGO_FEATURE_{f}")).is_some())
        .unwrap_or_else(|| panic!("pick one of {feats:?}"));
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    /* The derived tree keeps the unmodified 2.6.4 snapshot in
     * ../../upstream-2.6.4; set SHARK_UPSTREAM_SRC for another layout. */
    let src_root = env::var("SHARK_UPSTREAM_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest.join("../../upstream-2.6.4/exploit/src"));

    /* V2502 is the vivo X300 Pro timer chain.  It carries its own plant (the
     * x300p timer PoC) and links the x300p ko_patch against it, so it needs
     * two objects; V2502W is the wacom chain on the same device and stays a
     * single self-contained plant. */
    let v2502 = *feat == "V2502";
    let sources: Vec<(PathBuf, Vec<&str>)> = if v2502 {
        vec![
            (src_root.join("V2502_plant.c"), vec![]),
            (
                src_root.join("v2502/ko_patch.c"),
                vec!["-Dmain=ko_patch_cli"],
            ),
        ]
    } else if *feat == "V2502W" {
        vec![(
            src_root.join("V2502_99491_plant.c"),
            vec!["-Dmain=kplant_main"],
        )]
    } else {
        vec![(
            src_root.join(format!("{feat}_plant.c")),
            vec!["-Dmain=kplant_main"],
        )]
    };

    for (i, (src, extra)) in sources.iter().enumerate() {
        let obj = out.join(format!("kplant{i}.o"));
        let mut args = vec![
            "-c",
            "-O2",
            "-fPIC",
            "-fno-stack-protector",
            "-D_GNU_SOURCE",
            "-pthread",
        ];
        args.extend(extra.iter().copied());

        let mut cmd = if cfg!(target_os = "windows") {
            let mut c = Command::new("cmd");
            c.arg("/C").arg(&cc);
            c
        } else {
            Command::new(&cc)
        };
        let status = cmd
            .args(&args)
            .arg("-o")
            .arg(&obj)
            .arg(src)
            .status()
            .unwrap_or_else(|e| panic!("failed to run {cc}: {e}"));
        if !status.success() {
            panic!("C plant compile failed for {}: {status}", src.display());
        }

        println!("cargo:rustc-link-arg={}", obj.display());
        println!("cargo:rerun-if-changed={}", src.display());
    }

    for extra in [
        "../src/V2502_99491_plant.c",
        "../src/plant_core.inc",
        "../src/ko_patch.inc",
        "../src/kernel_profile.h",
        "../src/trace_ids.h",
        "../src/vuln_precheck.h",
        "../src/lifecycle.h",
        "../../payload/v2502_ksu.ko",
        "../../payload/v2502_syms.txt",
        "../../payload/v2502w_finasu.ko",
        "../../payload/v2502w_ksu.ko",
        "../../payload/v2502w_syms_g653286294.txt",
        "../../payload/v2502w_syms_all_g653286294.txt",
        "../../payload/v2502w_syms_g7dd0640b.txt",
        "../../payload/v2502w_syms_all_g7dd0640b.txt",
        "../../payload/v2562_ksu.ko",
        "../../payload/v2562_syms.txt",
        "../../payload/v2562_syms_ga0924fec.txt",
        "../../payload/v2562_syms_all.txt",
        "../../payload/v2562_syms_all_ga0924fec.txt",
        "../../payload/yukisu_ksu.ko",
    ] {
        let path = match extra.strip_prefix("../src/") {
            Some(rest) => src_root.join(rest),
            None => manifest.join(extra),
        };
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!("cargo:rerun-if-env-changed=ANDROID_NDK_HOME");
}

