use std::ffi::CStr;
use std::io;

const REGRESSION: &str = "https://github.com/actions/runner-images/issues/15003";

fn host_release() -> Result<String, String> {
    let mut name: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut name) } < 0 {
        return Err(format!(
            "cannot inspect host kernel: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(unsafe { CStr::from_ptr(name.release.as_ptr()) }
        .to_string_lossy()
        .into_owned())
}

pub(super) fn check_host() -> Result<(), String> {
    check_release(&host_release()?)
}

/// BPF ring buffers arrived in Linux 5.8. Without them every bpftrace release
/// sends its output through one perf buffer per CPU.
pub(super) fn has_ring_buffer() -> bool {
    host_release().is_ok_and(|release| release_has_ring_buffer(&release))
}

fn release_has_ring_buffer(release: &str) -> bool {
    let mut numbers = release
        .split(|character: char| !character.is_ascii_digit())
        .map(str::parse::<u32>);
    matches!(
        (numbers.next(), numbers.next()),
        (Some(Ok(major)), Some(Ok(minor))) if (major, minor) >= (5, 8)
    )
}

fn check_release(release: &str) -> Result<(), String> {
    // This exact host release is confirmed to silently skip syscall events on
    // CPUs other than CPU 0. Do not infer support from nearby version numbers.
    if release == "7.0.0-1017-azure" {
        return Err(format!(
            "host kernel {release} has a confirmed syscall tracing regression that silently loses events; use a fixed host kernel or the unaffected 6.17 Azure kernel before capturing (changing the container image does not change its host kernel). Details: {REGRESSION}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_confirmed_kernel_regression_with_actionable_error() {
        let error = check_release("7.0.0-1017-azure").unwrap_err();
        assert!(error.contains("silently loses events"));
        assert!(error.contains("fixed host kernel"));
        assert!(error.contains(REGRESSION));
    }

    #[test]
    fn ring_buffer_support_follows_the_kernel_release() {
        for release in [
            "5.8.0",
            "5.10.0-28-amd64",
            "6.1.0-18-arm64",
            "6.18.5",
            "7.0.14-linuxkit",
        ] {
            assert!(release_has_ring_buffer(release), "{release}");
        }
        for release in [
            "5.7.19",
            "5.4.0-200-generic",
            "4.18.0-553.el8",
            "unknown",
            "",
        ] {
            assert!(!release_has_ring_buffer(release), "{release}");
        }
    }

    #[test]
    fn permits_observed_linuxkit_and_previous_azure_releases() {
        for release in ["7.0.14-linuxkit", "7.0.14", "6.17.0-1022-azure"] {
            assert!(check_release(release).is_ok(), "{release}");
        }
    }
}
