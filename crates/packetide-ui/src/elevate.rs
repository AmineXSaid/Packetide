//! Restarting Packetide as administrator, for Npcap installed in admin-only mode.

/// Relaunches this executable elevated (UAC "runas") with `args`. On success the caller
/// should quit; the elevated copy carries on.
#[cfg(windows)]
pub fn restart_elevated(args: &[String]) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }
    let exe = wide(std::env::current_exe()?.as_os_str());
    let params = wide(std::ffi::OsStr::new(
        &args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" "),
    ));
    let verb = wide(std::ffi::OsStr::new("runas"));
    // SAFETY: all pointers are NUL-terminated buffers that outlive the call.
    let ok = unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = exe.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        ShellExecuteExW(&mut info)
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn restart_elevated(_args: &[String]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "restarting as administrator is only available on Windows",
    ))
}

/// Quotes one argument for the Windows command line (CommandLineToArgvW rules).
#[cfg_attr(not(windows), allow(dead_code))]
fn quote(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut out = String::from('"');
    let mut slashes = 0;
    for c in a.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn quotes_like_commandlinetoargvw() {
        assert_eq!(super::quote(r"\Device\NPF_{AB}"), r"\Device\NPF_{AB}");
        assert_eq!(super::quote("Wi-Fi 2"), "\"Wi-Fi 2\"");
        assert_eq!(super::quote(r#"a "b""#), r#""a \"b\"""#);
        assert_eq!(super::quote(r"C:\x y\"), r#""C:\x y\\""#);
        assert_eq!(super::quote(""), "\"\"");
    }
}
