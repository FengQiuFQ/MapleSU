/* JellySU handover mode.
 *
 * The Shark-en runner normally installs and launches a root manager after the
 * plant delivers fake-cred root. JellySU must not install any other manager:
 * the plant's PYB110_KSUD points at our src.sh, which runs the shared
 * `bs --handover` batch (plus the OPLUS hardening) inside that same root
 * context. This mode therefore only drives the exploit and waits for the
 * batch's own terminal marker; manager discovery, ksud install, SUSFS loading
 * and the manager launcher are never reached.
 *
 * First target is k66118 (OPPO/OnePlus 6.6.118/6.6.127). Other chains need
 * their payload/stage wiring before they can use this mode.
 */
use std::env;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::{getenforce, log, plant_text, spawn_plant, tail_mem};

const MANAGER_PKG: &str = "dev.maplesu.manager";
const CRED_DEADLINE_SECS: u64 = 330;
const HANDOVER_DEADLINE_SECS: u64 = 180;

#[allow(unreachable_code)]
pub fn run(exe: &Path, dir: &str, kmi: &str) -> i32 {
    #[cfg(feature = "v2502")]
    {
        let _ = (exe, dir, kmi);
        log("JELLYSU_HANDOVER_UNSUPPORTED_CHAIN: v2502 payload wiring pending");
        return 14;
    }
    let ksud = match env::var("PYB110_KSUD") {
        Ok(value) if !value.trim().is_empty() => value,
        _ => {
            log("JELLYSU_KSUD_MISSING: PYB110_KSUD must point at src.sh");
            return 14;
        }
    };
    log(&format!("JELLYSU_HANDOVER=1 KSUD={ksud} KMI={kmi}"));
    let (mut child, plant_log) = match spawn_plant(exe, dir, &ksud, MANAGER_PKG, kmi, None) {
        Ok(value) => value,
        Err(error) => {
            log(&format!("PLANT_SPAWN_FAIL: {error}"));
            return 13;
        }
    };
    log(&format!("PLANT_PID={} (JellySU handover mode)", child.id()));

    let cred_deadline = Instant::now() + Duration::from_secs(CRED_DEADLINE_SECS);
    loop {
        let text = plant_text(&plant_log);
        if text.contains("PLANT_CRED_OK") {
            break;
        }
        if text.contains("PARKED=1") || text.contains("FAIL=") {
            log(&format!("PLANT_FAIL (enforce={})", getenforce()));
            return 13;
        }
        match child.try_wait() {
            Ok(Some(_)) => {
                if !plant_text(&plant_log).contains("PLANT_CRED_OK") {
                    log(&format!("PLANT_FAIL (enforce={})", getenforce()));
                    return 13;
                }
                break;
            }
            Ok(None) => {}
            Err(error) => {
                log(&format!("PLANT_WAIT_FAIL: {error}"));
                return 13;
            }
        }
        if Instant::now() >= cred_deadline {
            log("TEMPROOT_TIMEOUT=330s");
            return 13;
        }
        thread::sleep(Duration::from_millis(300));
    }
    log(&format!(
        "PLANT_OK: cred ready (enforce={}); JellySU batch owns the handover",
        getenforce()
    ));

    let handover_deadline = Instant::now() + Duration::from_secs(HANDOVER_DEADLINE_SECS);
    loop {
        let text = plant_text(&plant_log);
        if text.contains("JELLYSU_BATCH_EXIT=") {
            break;
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(error) => {
                log(&format!("PLANT_WAIT_FAIL: {error}"));
                return 13;
            }
        }
        if Instant::now() >= handover_deadline {
            log("JELLYSU_HANDOVER_TIMEOUT");
            break;
        }
        thread::sleep(Duration::from_millis(300));
    }

    /* The plant can exit before the reader threads flush the last lines. */
    let grace = Instant::now() + Duration::from_secs(3);
    while Instant::now() < grace && !plant_text(&plant_log).contains("JELLYSU_BATCH_EXIT=") {
        thread::sleep(Duration::from_millis(100));
    }

    let text = plant_text(&plant_log);
    let exit = text
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("JELLYSU_BATCH_EXIT="))
        .and_then(|value| value.trim().parse::<i32>().ok());
    log(&format!(
        "JELLYSU_HANDOVER_DONE exit={} enforce={}",
        exit.map(|code| code.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        getenforce()
    ));
    let tail = tail_mem(&plant_log, 20);
    if !tail.is_empty() {
        log(&tail);
    }
    match exit {
        Some(0) => 0,
        Some(code) => code,
        None => 16,
    }
}
