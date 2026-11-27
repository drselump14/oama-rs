//! Secret storage: gpg-encrypted files, or the OS keyring
//! (`security` on macOS, `secret-tool` on Linux). Same item names/layout as
//! the Haskell oama so existing credentials keep working.

use anyhow::{anyhow, bail, Context, Result};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

const ATTR: &str = "oama";

pub fn gpg_decrypt(path: &Path) -> Result<String> {
    let out = Command::new("gpg")
        .args(["--quiet", "--decrypt"])
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .context("failed to run gpg")?;
    if !out.status.success() {
        bail!("gpg decrypt of {} failed: {}", path.display(), String::from_utf8_lossy(&out.stderr).trim());
    }
    String::from_utf8(out.stdout).context("decrypted record is not UTF-8")
}

pub fn gpg_encrypt(path: &Path, data: &str, key_id: &str) -> Result<()> {
    let tmp = path.with_extension("oama.tmp");
    let mut child = Command::new("gpg")
        .args(["--batch", "--yes", "--quiet", "--encrypt", "--recipient", key_id, "-o"])
        .arg(&tmp)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to run gpg")?;
    child.stdin.take().unwrap().write_all(data.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        bail!("gpg encryption failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    std::fs::rename(&tmp, path).with_context(|| format!("can't move {} into place", tmp.display()))
}

/// `Ok(None)` when no item exists for `email`.
pub fn keyring_lookup(email: &str) -> Result<Option<String>> {
    let out = if cfg!(target_os = "macos") {
        Command::new("security")
            .args(["find-generic-password", "-s", ATTR, "-a", email, "-w"])
            .output()
            .context("failed to run security")?
    } else if cfg!(target_os = "linux") {
        Command::new("secret-tool")
            .args(["lookup", ATTR, email])
            .envs(dbus_env())
            .output()
            .context("failed to run secret-tool")?
    } else {
        bail!("Can't work in {} operating system.", std::env::consts::OS);
    };
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() && !stdout.is_empty() {
        return Ok(Some(stdout));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    // macOS: exit 44 = errSecItemNotFound; secret-tool: exit 1 with no output.
    if out.status.code() == Some(44) || stderr.contains("could not be found") || stderr.trim().is_empty() {
        return Ok(None);
    }
    Err(anyhow!("keyring lookup failed: {}", stderr.trim()))
}

pub fn keyring_store(email: &str, data: &str) -> Result<()> {
    let label = format!("oama - {email}");
    let out = if cfg!(target_os = "macos") {
        // NB: `security` takes the secret only as an argument (same as Haskell oama).
        Command::new("security")
            .args(["add-generic-password", "-l", &label, "-a", email, "-s", ATTR])
            .args(["-T", "/usr/bin/security", "-U", "-w", data])
            .output()
            .context("failed to run security")?
    } else if cfg!(target_os = "linux") {
        let mut child = Command::new("secret-tool")
            .args(["store", "--label", &label, ATTR, email])
            .envs(dbus_env())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("failed to run secret-tool")?;
        child.stdin.take().unwrap().write_all(data.as_bytes())?;
        child.wait_with_output()?
    } else {
        bail!("Can't work in {} operating system.", std::env::consts::OS);
    };
    if !out.status.success() {
        bail!("Storing secret failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// libsecret needs a session bus address.
fn dbus_env() -> Vec<(String, String)> {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
        return vec![];
    }
    let uid = unsafe { libc::getuid() };
    vec![("DBUS_SESSION_BUS_ADDRESS".into(), format!("unix:path=/run/user/{uid}/bus"))]
}
