use std::ffi::CString;

static IDENT: &[u8] = b"oama\0";

pub fn init() {
    unsafe {
        libc::openlog(IDENT.as_ptr() as *const libc::c_char, 0, libc::LOG_MAIL);
    }
}

fn syslog(pri: libc::c_int, msg: &str) {
    let Ok(c) = CString::new(msg.replace('\0', "")) else { return };
    unsafe {
        libc::syslog(pri, b"%s\0".as_ptr() as *const libc::c_char, c.as_ptr());
    }
}

pub fn notice(msg: &str) {
    syslog(libc::LOG_NOTICE, msg);
}

pub fn warning(msg: &str) {
    syslog(libc::LOG_WARNING, msg);
}

pub fn error(msg: &str) {
    syslog(libc::LOG_ERR, msg);
}

/// Print to stderr (never stdout, so `oama access` output stays clean), log, exit 1.
pub fn fatal(caller: &str, err: &dyn std::fmt::Display) -> ! {
    let msg = format!("{caller}: {err:#}");
    eprintln!("{msg}");
    error(&msg);
    std::process::exit(1);
}
