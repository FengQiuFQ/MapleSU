use anyhow::{Context, Result};
use log::{info, warn};
use rustix::cstr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::{process::Command, time::Instant};

use crate::module::{ScriptWait, handle_updated_modules, prune_modules};
use crate::{assets, defs, init_event, metamodule, restorecon, utils};

const MAPLESU_DE_DIR: &str = "/data/user_de/0/dev.maplesu.manager";
const EXTERNAL_HANDOVER_ENV: &str = "maplesu-external-handover.env";
const EXTERNAL_STAGE2_FILE: &str = "maplesu_stage2.ko";
const BOOTSTRAP_SO_NAME: &str = "libmaplesu_dirtyfrag_bootstrap.so";

fn generate_attempt_uuid() -> String {
    let mut b = [0u8; 16];
    let filled = fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .is_ok();
    if !filled {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| d.as_nanos());
        let pid = u128::from(std::process::id());
        let mixed = now ^ (pid << 64) ^ 0x9e37_79b9_7f4a_7c15_u128;
        b.copy_from_slice(&mixed.to_le_bytes());
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn parse_external_env(text: &str) -> (&'static str, Option<String>, Option<PathBuf>) {
    let mut target = "ultra";
    let mut stage2_sha256: Option<String> = None;
    let mut bootstrap_path: Option<PathBuf> = None;
    for token in text.split_whitespace() {
        if let Some((k, v)) = token.split_once('=') {
            match k {
                "target" => {
                    if v == "normal" {
                        target = "normal";
                    } else if v == "ultra" {
                        target = "ultra";
                    }
                }
                "stage2_sha256" if v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()) => {
                    stage2_sha256 = Some(v.to_ascii_lowercase());
                }
                "bootstrap_path"
                    if v.starts_with("/data/app/")
                        && v.ends_with(BOOTSTRAP_SO_NAME)
                        && !v.contains("..") =>
                {
                    bootstrap_path = Some(PathBuf::from(v));
                }
                _ => {}
            }
        }
    }
    (target, stage2_sha256, bootstrap_path)
}

fn trusted_bootstrap_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.uid() == 0 || meta.uid() == 1000) && (meta.mode() & 0o022) == 0
}

fn find_bootstrap_binary(hint: Option<&Path>) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(BOOTSTRAP_SO_NAME);
        if trusted_bootstrap_file(&sibling) {
            return Some(sibling);
        }
    }
    if let Some(candidate) = hint
        && trusted_bootstrap_file(candidate)
    {
        return Some(candidate.to_path_buf());
    }
    // Fallback when an external escalator copied libksud.so to /data/local/tmp or /data/adb.
    if let Ok(entries) = fs::read_dir("/data/app") {
        for outer in entries.flatten() {
            let outer_path = outer.path();
            let direct = outer_path.join("lib/arm64").join(BOOTSTRAP_SO_NAME);
            if outer_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("dev.maplesu.manager-"))
                && trusted_bootstrap_file(&direct)
            {
                return Some(direct);
            }
            if let Ok(inner_entries) = fs::read_dir(&outer_path) {
                for inner in inner_entries.flatten() {
                    if inner
                        .file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with("dev.maplesu.manager-"))
                    {
                        let candidate = inner.path().join("lib/arm64").join(BOOTSTRAP_SO_NAME);
                        if trusted_bootstrap_file(&candidate) {
                            return Some(candidate);
                        }
                    }
                }
            }
        }
    }
    None
}

fn write_private_file(path: &Path, content: &str, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
    let _ = fs::remove_file(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(content.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    let _ = file.sync_all();
    drop(file);
    if let (Some(u), Some(g)) = (uid, gid) {
        let c_path = std::ffi::CString::new(path.to_string_lossy().as_bytes())
            .context("invalid path for chown")?;
        // SAFETY: c_path is NUL-terminated; chown sets ownership for bootstrap's hook_read_env check.
        let rc = unsafe { libc::chown(c_path.as_ptr(), u, g) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            warn!("chown {} to {u}:{g} failed: {err}", path.display());
        }
    }
    Ok(())
}

/// Intercept external escalation `late-load` calls and route to Ultra (default) or Normal
/// according to MapleSU's pre-selected `maplesu-external-handover.env` preference.
/// Returns `Ok(true)` when Ultra handover completed and KernelSU late-load must be skipped.
fn try_external_ultra_handover() -> Result<bool> {
    if std::env::var("MAPLESU_FORCE_NORMAL_LATE_LOAD").as_deref() == Ok("1") {
        return Ok(false);
    }
    if ksuinit::has_kernelsu() {
        return Ok(false);
    }
    let de_dir = Path::new(MAPLESU_DE_DIR);
    let Ok(de_meta) = fs::metadata(de_dir) else {
        return Ok(false);
    };
    if !de_meta.is_dir() {
        return Ok(false);
    }

    let env_path = de_dir.join(EXTERNAL_HANDOVER_ENV);
    let env_present = env_path.is_file();
    let (target, expected_sha, bootstrap_hint) = if env_present {
        let text = fs::read_to_string(&env_path).unwrap_or_default();
        parse_external_env(&text)
    } else {
        ("ultra", None, None)
    };

    if target == "normal" {
        info!("external handover target=normal; proceeding with Normal late-load");
        return Ok(false);
    }

    let stage2_path = de_dir.join(EXTERNAL_STAGE2_FILE);
    if !stage2_path.is_file() {
        if env_present {
            anyhow::bail!(
                "Ultra handover requested but {} is missing; open MapleSU once to pre-stage L3",
                stage2_path.display()
            );
        }
        warn!(
            "external handover env and {} both absent; falling back to Normal late-load",
            stage2_path.display()
        );
        return Ok(false);
    }

    let Some(bootstrap) = find_bootstrap_binary(bootstrap_hint.as_deref()) else {
        if env_present {
            anyhow::bail!("Ultra handover requested but {BOOTSTRAP_SO_NAME} not found");
        }
        warn!("{BOOTSTRAP_SO_NAME} not found; falling back to Normal late-load");
        return Ok(false);
    };

    let stage2_bytes = fs::read(&stage2_path)
        .with_context(|| format!("read {}", stage2_path.display()))?;
    let stage2_sha256 = sha256::digest(&stage2_bytes);
    if let Some(want) = expected_sha
        && want != stage2_sha256
    {
        anyhow::bail!("staged L3 sha256 mismatch: expected {want}, got {stage2_sha256}");
    }

    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("read boot_id")?
        .trim()
        .to_string();
    let attempt = generate_attempt_uuid();
    let entry_enforcing = fs::read_to_string("/sys/fs/selinux/enforce")
        .ok()
        .and_then(|s| s.chars().next())
        .filter(|c| *c == '0' || *c == '1')
        .unwrap_or('0');

    // Clear stale evidence files so bootstrap's O_EXCL attest record creation cannot collide.
    for stale in [
        "maplesu-hook-daemon.json",
        "maplesu-hook.json",
        "maplesu-hook-unload.json",
        "maplesu-handover.json",
    ] {
        let _ = fs::remove_file(de_dir.join(stale));
    }

    let hook_env = format!(
        "schema=maplesu.hook.env.v1 boot={boot_id} attempt={attempt} expected=1 source=baseline\n"
    );
    write_private_file(
        &de_dir.join("maplesu-hook-env"),
        &hook_env,
        Some(de_meta.uid()),
        Some(de_meta.gid()),
    )?;

    let handover_env = format!(
        "schema=maplesu.handover.env.v1 boot={boot_id} attempt={attempt} target=ultra provider=external root_sha256={stage2_sha256} stage2_sha256={stage2_sha256}\n"
    );
    write_private_file(&de_dir.join("maplesu-handover-env"), &handover_env, None, None)?;

    info!(
        "external handover -> Ultra: bootstrap={} attempt={} enforcing={entry_enforcing}",
        bootstrap.display(),
        &attempt[..8],
    );
    let status = Command::new(&bootstrap)
        .args([
            "--handover",
            "--target",
            "ultra",
            "--phase",
            "pre",
            "--attempt",
            &attempt,
            "--boot",
            &boot_id,
            "--entry-enforcing",
            &entry_enforcing.to_string(),
        ])
        .status()
        .with_context(|| format!("exec {}", bootstrap.display()))?;

    if !status.success() {
        let code = status.code();
        anyhow::bail!("Ultra handover bootstrap exited with status {code:?}");
    }

    info!("external Ultra handover succeeded; notifying MapleSU Manager");
    let _ = Command::new("am")
        .args([
            "start",
            "-n",
            "dev.maplesu.manager/com.maplesu.core.ui.MainActivity",
            "--ez",
            "maplesu_external_handover",
            "true",
        ])
        .status();
    Ok(true)
}

fn dump_process_info(label: &str) {
    use rustix::process::{getgid, getgroups, getpid, getuid};

    let pid = getpid().as_raw_nonzero();
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    let groups: Vec<String> = getgroups()
        .unwrap_or_default()
        .iter()
        .map(|g| g.as_raw().to_string())
        .collect();
    let selinux = std::fs::read_to_string("/proc/self/attr/current")
        .unwrap_or_else(|_| "unknown".to_string());
    let seccomp = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Seccomp:"))
                .map(|l| l.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string());

    info!(
        "[{label}] pid={pid}, uid={uid}, gid={gid}, groups=[{}], selinux={}, {seccomp}",
        groups.join(","),
        selinux.trim(),
    );
}

fn prepare_jailbreak_selinux_hide() {
    if !crate::ksucalls::is_late_load() {
        return;
    }
    let requested =
        u64::from(std::env::var("MAPLESU_JAILBREAK_SELINUX_HIDE").as_deref() != Ok("0"));
    let id = crate::feature_id::FeatureId::SelinuxHide as u32;
    match crate::ksucalls::set_feature(id, requested) {
        Ok(()) => info!("jailbreak selinux hide: requested={requested} applied=true"),
        Err(error) => {
            warn!("jailbreak selinux hide: requested={requested} applied=false: {error:#}")
        }
    }
}

pub fn run(package_name: &String, kmi: Option<String>, allow_shell: bool) -> Result<()> {
    utils::daemonize(false)?;
    info!("late-load command triggered!");
    dump_process_info("late-load start");

    if try_external_ultra_handover()? {
        return Ok(());
    }

    // 1. Check if KernelSU is already loaded
    if ksuinit::has_kernelsu() {
        info!("KernelSU already loaded, skip loading ko");
    } else {
        // 2. Detect current KMI version
        let kmi = kmi.map_or_else(
            || crate::boot_patch::get_current_kmi().context("Failed to detect current KMI version"),
            Ok,
        )?;
        info!("Detected KMI: {kmi}");

        // 3. Get kernelsu.ko from embedded assets
        let ko_name = format!("{kmi}_kernelsu.ko");
        let ko_data = assets::get_asset_data(&ko_name)
            .with_context(|| format!("Failed to get {ko_name} from assets"))?;

        // 4. Load kernelsu.ko from memory with manual relocation
        info!("Loading kernelsu.ko for KMI {kmi}...");
        // bundled flag is meaningless in jailbreak mode since we can't flash boot to update it.
        let params = if allow_shell {
            cstr!("allow_shell=1")
        } else {
            cstr!("")
        };
        ksuinit::load_module(&ko_data, params).context("Failed to load kernelsu.ko")?;
        info!("kernelsu.ko loaded successfully!");
        dump_process_info("after load_module");
    }

    // We need to reset stdin/stdout/stderr; otherwise, sending file descriptors via cmd transactions
    // will be blocked by SELinux because its fsec->sid is still u:r:su:s0 instead of u:r:ksu:s0.
    utils::reset_std()?;

    utils::umask(0);

    if let Err(e) = crate::module_config::clear_all_temp_configs() {
        warn!("clear temp configs failed: {e}");
    }

    utils::install(None, None, false).context("Failed to install ksud")?;

    crate::hot_install::clean_trash();

    // 5. Handle module updates
    if let Err(e) = handle_updated_modules() {
        warn!("handle updated modules failed: {e}");
    }

    if let Err(e) = prune_modules() {
        warn!("prune modules failed: {e}");
    }

    if let Err(e) = restorecon::restorecon() {
        warn!("restorecon failed: {e}");
    }

    // 6. Load SELinux rules
    if crate::module::load_sepolicy_rule().is_err() {
        warn!("load sepolicy.rule failed");
    }

    if let Err(e) = crate::profile::apply_sepolies() {
        warn!("apply root profile sepolicy failed: {e}");
    }

    // 7. Initialize features
    crate::feature::init_forced_features();
    if let Err(e) = crate::feature::init_features() {
        warn!("init features failed: {e}");
    }

    // Preserve the backup before boot-completed can release it. The manager
    // verifies the result after its authenticated jailbreak session is ready.
    prepare_jailbreak_selinux_hide();

    // 8. Execute late-load stage scripts with a shared boot deadline
    let wait = ScriptWait::Until(Instant::now() + defs::BOOT_STAGE_TIMEOUT);
    init_event::run_stage("late-load", wait);

    // 9. Load system.prop
    if let Err(e) = crate::module::load_system_prop() {
        warn!("load system.prop failed: {e}");
    }

    // 10. Execute metamodule mount script (OverlayFS)
    if let Err(e) = metamodule::exec_mount_script(defs::MODULE_DIR) {
        warn!("execute metamodule mount failed: {e}");
    }

    // 11. Execute post-mount stage scripts using the same deadline
    init_event::run_stage("post-mount", wait);

    // 12. Execute service stage scripts (non-blocking)
    init_event::run_stage("service", ScriptWait::NoWait);

    // 13. Execute boot-completed stage scripts (non-blocking)
    init_event::run_stage("boot-completed", ScriptWait::NoWait);

    // MapleSU's shared handover must publish and verify its receipt before the
    // UI chooses whether to restart. Force-stopping here kills that owner.
    if package_name == defs::DEFAULT_PACKAGE_NAME {
        info!("MapleSU handover owns manager lifecycle; leaving the caller running");
        return Ok(());
    }

    // 14. Restart Manager so it gets a fresh ksu fd from the newly loaded kernel module
    info!("Restarting KernelSU Manager {package_name}...");
    let _ = Command::new("am")
        .args(["force-stop", package_name])
        .status();
    let _ = Command::new("am")
        .args([
            "start",
            "-n",
            &format!("{package_name}/me.weishu.kernelsu.ui.MainActivity"),
        ])
        .status();

    Ok(())
}
