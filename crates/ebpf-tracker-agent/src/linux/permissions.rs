use std::ffi::{CStr, CString, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

/// One passwd entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Account {
    pub uid: u32,
    pub gid: u32,
    pub name: CString,
    pub home: OsString,
}

enum Lookup<'a> {
    Name(&'a CStr),
    Uid(u32),
}

fn passwd_entry(lookup: Lookup) -> Option<Account> {
    let mut buffer = vec![0u8; 65536];
    let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result = std::ptr::null_mut();
    let rc = unsafe {
        match lookup {
            Lookup::Uid(uid) => libc::getpwuid_r(
                uid,
                &mut passwd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            ),
            Lookup::Name(name) => libc::getpwnam_r(
                name.as_ptr(),
                &mut passwd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            ),
        }
    };
    if rc != 0 || result.is_null() || passwd.pw_name.is_null() || passwd.pw_dir.is_null() {
        return None;
    }
    // Both strings point into `buffer`, which is still alive here.
    let (name, home) = unsafe {
        (
            CStr::from_ptr(passwd.pw_name),
            CStr::from_ptr(passwd.pw_dir),
        )
    };
    Some(Account {
        uid: passwd.pw_uid,
        gid: passwd.pw_gid,
        name: name.to_owned(),
        home: OsString::from_vec(home.to_bytes().to_vec()),
    })
}

pub(super) fn resolve_user(name: &str) -> Result<Account, String> {
    let name_c = CString::new(name).map_err(|_| "invalid application user")?;
    let account = match name.parse::<u32>() {
        Ok(uid) => passwd_entry(Lookup::Uid(uid)),
        Err(_) => passwd_entry(Lookup::Name(&name_c)),
    }
    .ok_or("--app-user must identify an existing non-root passwd entry")?;
    if account.uid == 0 {
        return Err("--app-user must not be root (uid 0)".into());
    }
    Ok(account)
}

/// The account the agent itself runs as, when it has a passwd entry.
pub(super) fn launcher_account() -> Option<Account> {
    passwd_entry(Lookup::Uid(unsafe { libc::geteuid() }))
}

/// The groups a login as this account would have: its primary group and
/// every group in the group database that lists it.
fn account_groups(account: &Account) -> io::Result<Vec<u32>> {
    let mut capacity: libc::c_int = 64;
    loop {
        let mut groups = vec![0 as libc::gid_t; capacity as usize];
        let mut count = capacity;
        let rc = unsafe {
            libc::getgrouplist(
                account.name.as_ptr(),
                account.gid,
                groups.as_mut_ptr(),
                &mut count,
            )
        };
        if rc >= 0 && count >= 0 && count <= capacity {
            groups.truncate(count as usize);
            return Ok(groups);
        }
        // The call reports the size it needs. Grow at least twofold in case
        // a C library leaves the count unchanged.
        capacity = count.max(capacity.saturating_mul(2));
        if capacity > 65536 {
            return Err(io::Error::other("the account is in too many groups"));
        }
    }
}

fn process_groups() -> io::Result<Vec<u32>> {
    loop {
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut groups = vec![0 as libc::gid_t; count as usize];
        let written = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
        if written >= 0 {
            groups.truncate(written as usize);
            return Ok(groups);
        }
        let error = io::Error::last_os_error();
        // EINVAL: the list grew between the two calls.
        if error.raw_os_error() != Some(libc::EINVAL) {
            return Err(error);
        }
    }
}

/// The application's groups: its account's own, then the groups the agent was
/// started with that its own account does not explain.
///
/// Started directly as its user, the application would have its account's
/// groups plus whatever the container was given from outside: Docker's
/// `group_add`, or Kubernetes `supplementalGroups` and `fsGroup`. The agent
/// has to start as root, so it holds those outside groups itself, mixed with
/// root's own memberships. Root's own are the ones its account explains, and
/// they stay behind.
fn merge_groups(own: &[u32], inherited: &[u32], launcher_own: &[u32]) -> Vec<u32> {
    let mut groups = Vec::with_capacity(own.len() + inherited.len());
    let outside = inherited
        .iter()
        .filter(|group| !launcher_own.contains(group));
    for group in own.iter().chain(outside) {
        if !groups.contains(group) {
            groups.push(*group);
        }
    }
    groups
}

pub(super) fn application_groups(
    application: &Account,
    launcher: Option<&Account>,
) -> io::Result<Vec<u32>> {
    let own = account_groups(application)?;
    let inherited = process_groups()?;
    let launcher_own = match launcher {
        Some(launcher) => account_groups(launcher)?,
        None => vec![unsafe { libc::getegid() }],
    };
    Ok(merge_groups(&own, &inherited, &launcher_own))
}

/// What the application's environment should say about who it is.
///
/// A container runtime sets `HOME` from the passwd entry of the user it
/// starts. That user is now root, so the value describes root. It is replaced
/// when it is missing or is exactly the launcher's home; any other value was
/// chosen by the operator and stays. `USER` and `LOGNAME` are corrected only
/// when they name the launcher, because a runtime does not set them at all.
pub(super) fn identity_environment(
    application: &Account,
    launcher: Option<&Account>,
    current: impl Fn(&str) -> Option<OsString>,
) -> Vec<(String, String)> {
    let mut environment = Vec::new();
    let home = current("HOME");
    let describes_launcher = match (&home, launcher) {
        (None, _) => true,
        (Some(home), Some(launcher)) => *home == launcher.home,
        (Some(_), None) => false,
    };
    if describes_launcher {
        if let Some(home) = application.home.to_str().filter(|home| !home.is_empty()) {
            environment.push(("HOME".to_owned(), home.to_owned()));
        }
    }
    if let (Some(launcher), Ok(name)) = (launcher, application.name.to_str()) {
        for variable in ["USER", "LOGNAME"] {
            if current(variable).is_some_and(|value| value.as_bytes() == launcher.name.to_bytes()) {
                environment.push((variable.to_owned(), name.to_owned()));
            }
        }
    }
    environment
}

/// The standard streams that were handed to the application's user, and who
/// had each of them before.
pub(super) struct StandardStreams {
    previous: Vec<(RawFd, u32)>,
}

impl StandardStreams {
    /// Hands standard input, output and error to `user` where they are a pipe
    /// or a terminal that belongs to the agent's own user.
    ///
    /// A container runtime makes those streams outside the container, as
    /// root, and hands them to the user it starts the container as. The agent
    /// has to be started as root, so they stay with root, and a program that
    /// is not root is refused when it opens one of them again by name:
    /// `/dev/stdout`, `/dev/stderr`, `/proc/self/fd/2` and, on a terminal,
    /// `/dev/tty`. Servers are often told to log to exactly those names. So
    /// the agent does for the application's user what the runtime would have
    /// done for it.
    ///
    /// Anything else stays as it is. A file belongs to whoever made it, and a
    /// stream of another user's was not the runtime's to give: started by
    /// hand through `sudo`, the terminal is the caller's own. A refusal
    /// changes nothing either, as with the runtime.
    pub(super) fn hand_to(user: u32) -> Self {
        Self::hand_over(
            &[libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO],
            unsafe { libc::geteuid() },
            user,
        )
    }

    fn hand_over(descriptors: &[RawFd], own: u32, user: u32) -> Self {
        let mut previous = Vec::new();
        for &descriptor in descriptors {
            // Two descriptors are often one stream. The second then already
            // belongs to the user and is not noted again.
            if user != own
                && own_stream(descriptor, own)
                && unsafe { libc::fchown(descriptor, user, u32::MAX) } == 0
            {
                previous.push((descriptor, own));
            }
        }
        Self { previous }
    }
}

impl Drop for StandardStreams {
    /// A stream can outlive the run, as the terminal does when the agent was
    /// started on it by hand. It goes back to the user who had it.
    fn drop(&mut self) {
        for &(descriptor, owner) in &self.previous {
            unsafe {
                libc::fchown(descriptor, owner, u32::MAX);
            }
        }
    }
}

/// Whether `descriptor` is a pipe or a terminal that belongs to `owner`.
fn own_stream(descriptor: RawFd, owner: u32) -> bool {
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(descriptor, &mut status) } < 0 || status.st_uid != owner {
        return false;
    }
    match status.st_mode & libc::S_IFMT {
        libc::S_IFIFO => true,
        libc::S_IFCHR => unsafe { libc::isatty(descriptor) == 1 },
        _ => false,
    }
}

/// One limit on a resource: its number in the kernel, the soft limit and the
/// hard limit.
pub(super) type ResourceLimit = (u32, libc::rlim_t, libc::rlim_t);

/// The limits on resources that this process runs with.
pub(super) fn resource_limits() -> Vec<ResourceLimit> {
    // Linux numbers its limits from RLIMIT_CPU, 0, to RLIMIT_RTTIME, 15. A
    // number that this kernel does not know is left out.
    (0..16)
        .filter_map(|resource| {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            (unsafe { libc::getrlimit(resource as _, &mut limit) } == 0).then_some((
                resource,
                limit.rlim_cur,
                limit.rlim_max,
            ))
        })
        .collect()
}

/// Gives this process the limits in `limits` again.
///
/// The collector changes its own limits before it starts the workload
/// helper, and the helper inherits what it finds: bpftrace 0.17 to 0.21 lift
/// the limit on locked memory altogether. The application then locked memory
/// that its container's limit would have refused, and a capture recorded
/// that as its own behaviour. So the helper puts back the limits the agent
/// was started with, which are the container's, before it starts the
/// application.
///
/// A limit that cannot be put back stays as the collector left it. That
/// takes a collector that lowered a hard limit, and it is no reason not to
/// start the application.
pub(super) fn restore_resource_limits(limits: &[ResourceLimit]) {
    for &(resource, soft, hard) in limits {
        let limit = libc::rlimit {
            rlim_cur: soft,
            rlim_max: hard,
        };
        unsafe {
            libc::setrlimit(resource as _, &limit);
        }
    }
}

pub(super) fn capability_limit() -> io::Result<u32> {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")?
        .trim()
        .parse()
        .map_err(io::Error::other)
}

// Called only from Command::pre_exec. Keep this path allocation- and lock-free.
pub(super) unsafe fn drop_privileges(
    uid: u32,
    gid: u32,
    groups: &[u32],
    last_cap: u32,
) -> io::Result<()> {
    if uid == 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
        return Err(io::Error::last_os_error());
    }
    if libc::prctl(
        libc::PR_CAP_AMBIENT,
        libc::PR_CAP_AMBIENT_CLEAR_ALL,
        0,
        0,
        0,
    ) < 0
    {
        return Err(io::Error::last_os_error());
    }
    for capability in 0..=last_cap {
        if libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if libc::setgroups(groups.len(), groups.as_ptr()) < 0 {
        return Err(io::Error::last_os_error());
    }
    if libc::setresgid(gid, gid, gid) < 0 {
        return Err(io::Error::last_os_error());
    }
    if libc::setresuid(uid, uid, uid) < 0 {
        return Err(io::Error::last_os_error());
    }
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [Data {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    if libc::syscall(libc::SYS_capset, &header as *const Header, data.as_ptr()) < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn create_capture(path: &Path) -> io::Result<File> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let components: Vec<_> = absolute.components().collect();
    let Some(Component::Normal(filename)) = components.last() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "output must name a new regular file",
        ));
    };
    let root = unsafe { libc::open(c"/".as_ptr(), libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if root < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut directory = unsafe { OwnedFd::from_raw_fd(root) };
    for component in &components[..components.len() - 1] {
        match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => {
                let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
                let next = unsafe {
                    libc::openat(
                        directory.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next < 0 {
                    return Err(io::Error::last_os_error());
                }
                directory = unsafe { OwnedFd::from_raw_fd(next) };
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "output parent traversal is not allowed",
                ))
            }
        }
    }
    let filename = CString::new(filename.as_bytes()).map_err(io::Error::other)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            filename.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    Ok(file)
}

/// Creates the capture for one run inside `directory`, under a name no
/// earlier run can have used: `events-<UTC start>-<agent pid>.jsonl`.
///
/// A service that restarts gets a new file each time. The start time sorts
/// the files, and the process ID separates runs that begin within a second.
pub(super) fn create_capture_in(
    directory: &Path,
    unix_seconds: u64,
    pid: u32,
) -> io::Result<(File, PathBuf)> {
    let stem = format!("events-{}-{pid}", utc_stamp(unix_seconds));
    for attempt in 1..=100 {
        let name = match attempt {
            1 => format!("{stem}.jsonl"),
            _ => format!("{stem}-{attempt}.jsonl"),
        };
        let path = directory.join(name);
        match create_capture(&path) {
            Ok(file) => return Ok((file, path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no unused capture name is left for this second",
    ))
}

/// A Unix time as `20261209T222801Z`.
fn utc_stamp(unix_seconds: u64) -> String {
    let second_of_day = unix_seconds % 86_400;
    // Days since 1970 to a civil date, by Howard Hinnant's algorithm. Years
    // are counted from 1 March so that a leap day ends its year.
    let shifted = (unix_seconds / 86_400) as i64 + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        second_of_day / 3_600,
        second_of_day % 3_600 / 60,
        second_of_day % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    #[test]
    fn root_and_missing_user_are_refused() {
        assert!(resolve_user("root").is_err());
        assert!(resolve_user("0").is_err());
        assert!(resolve_user("ebpf-tracker-user-that-does-not-exist").is_err());
    }
    #[test]
    fn capture_never_follows_symlinks_or_replaces_previous_output() {
        let dir = super::super::RunDirectory::new().unwrap();
        let capture = dir.path.join("events.jsonl");
        drop(create_capture(&capture).unwrap());
        assert!(create_capture(&capture).is_err());
        symlink(&capture, dir.path.join("link")).unwrap();
        assert!(create_capture(&dir.path.join("link")).is_err());
        symlink(&dir.path, dir.path.join("directory-link")).unwrap();
        assert!(create_capture(&dir.path.join("directory-link/other.jsonl")).is_err());
    }

    #[test]
    fn each_run_in_an_output_directory_gets_its_own_capture() {
        let dir = super::super::RunDirectory::new().unwrap();
        let (_, first) = create_capture_in(&dir.path, 1_796_855_281, 4321).unwrap();
        assert_eq!(
            first,
            dir.path.join("events-20261209T222801Z-4321.jsonl"),
            "the name carries the UTC start time and the agent's process ID"
        );
        // The same second and process ID again: nothing is replaced.
        let (_, second) = create_capture_in(&dir.path, 1_796_855_281, 4321).unwrap();
        assert_eq!(
            second,
            dir.path.join("events-20261209T222801Z-4321-2.jsonl")
        );
        assert!(first.exists() && second.exists());
        // The directory itself must exist and must not be reached by a link.
        assert!(create_capture_in(&dir.path.join("missing"), 0, 1).is_err());
        symlink(&dir.path, dir.path.join("link")).unwrap();
        assert!(create_capture_in(&dir.path.join("link"), 0, 1).is_err());
    }

    #[test]
    fn capture_names_carry_the_utc_date_and_time() {
        for (unix_seconds, stamp) in [
            (0, "19700101T000000Z"),
            (951_782_400, "20000229T000000Z"),
            (1_709_251_199, "20240229T235959Z"),
            (1_709_251_200, "20240301T000000Z"),
            (1_796_855_281, "20261209T222801Z"),
            (4_102_444_799, "20991231T235959Z"),
        ] {
            assert_eq!(utc_stamp(unix_seconds), stamp);
        }
    }

    fn account(name: &str, uid: u32, gid: u32, home: &str) -> Account {
        Account {
            uid,
            gid,
            name: CString::new(name).unwrap(),
            home: OsString::from(home),
        }
    }

    #[test]
    fn an_account_is_resolved_with_its_name_home_and_groups() {
        // Whoever runs the tests has a passwd entry in every supported setup.
        let me = launcher_account().expect("the test user has a passwd entry");
        assert_eq!(me.uid, unsafe { libc::geteuid() });
        assert!(!me.name.to_bytes().is_empty());
        let groups = account_groups(&me).unwrap();
        assert!(groups.contains(&me.gid));
        // The same entry is found by name and by number.
        let by_name = passwd_entry(Lookup::Name(&me.name)).unwrap();
        assert_eq!(
            (by_name.uid, by_name.gid, &by_name.home),
            (me.uid, me.gid, &me.home)
        );
    }

    #[test]
    fn the_application_gets_its_own_groups_and_the_ones_added_from_outside() {
        // Root's own memberships (0 and 6 here) stay with root. 4242 came
        // from outside, the way Docker's group_add supplies it.
        assert_eq!(
            merge_groups(&[10001, 44], &[0, 6, 4242], &[0, 6]),
            [10001, 44, 4242]
        );
        // A group that reaches the application both ways is listed once.
        assert_eq!(merge_groups(&[10001, 44], &[0, 44], &[0]), [10001, 44]);
        // Nothing from outside: exactly the account's groups.
        assert_eq!(merge_groups(&[10001], &[0], &[0]), [10001]);
        assert_eq!(merge_groups(&[10001], &[], &[0]), [10001]);
        // Root's group is never passed on, even when it was also added.
        assert_eq!(merge_groups(&[10001], &[0, 0], &[0]), [10001]);
    }

    #[test]
    fn home_user_and_logname_describe_the_application_not_the_launcher() {
        let application = account("roots", 10001, 10001, "/home/roots");
        let root = account("root", 0, 0, "/root");
        let environment = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| OsString::from(value))
            }
        };
        let set = |pairs: &'static [(&'static str, &'static str)]| {
            identity_environment(&application, Some(&root), environment(pairs))
        };
        let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());

        // What Docker provides for a container that starts as root.
        assert_eq!(set(&[("HOME", "/root")]), [pair("HOME", "/home/roots")]);
        // No HOME at all: the runtime would have set the application's.
        assert_eq!(set(&[]), [pair("HOME", "/home/roots")]);
        // A HOME the operator chose is not the launcher's, and stays.
        assert_eq!(set(&[("HOME", "/data")]), []);
        // USER and LOGNAME are corrected where they name the launcher, and
        // are not invented where the runtime left them unset.
        assert_eq!(
            set(&[("HOME", "/root"), ("USER", "root"), ("LOGNAME", "root")]),
            [
                pair("HOME", "/home/roots"),
                pair("USER", "roots"),
                pair("LOGNAME", "roots")
            ]
        );
        assert_eq!(set(&[("HOME", "/data"), ("USER", "deploy")]), []);

        // Without a passwd entry for the launcher, only a missing HOME is set.
        assert_eq!(
            identity_environment(&application, None, environment(&[("HOME", "/root")])),
            []
        );
        assert_eq!(
            identity_environment(&application, None, environment(&[])),
            [pair("HOME", "/home/roots")]
        );
    }

    fn owner_of(descriptor: RawFd) -> u32 {
        let mut status: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(descriptor, &mut status) }, 0);
        status.st_uid
    }

    fn pipe() -> (OwnedFd, OwnedFd) {
        let mut ends = [-1; 2];
        assert_eq!(
            unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) }
    }

    fn terminal() -> (OwnedFd, OwnedFd) {
        let (mut controller, mut terminal) = (-1, -1);
        let opened = unsafe {
            libc::openpty(
                &mut controller,
                &mut terminal,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0, "{}", io::Error::last_os_error());
        unsafe {
            (
                OwnedFd::from_raw_fd(controller),
                OwnedFd::from_raw_fd(terminal),
            )
        }
    }

    #[test]
    fn only_a_pipe_or_a_terminal_of_the_agents_own_user_is_a_stream_to_hand_over() {
        let own = unsafe { libc::geteuid() };
        let (read, write) = pipe();
        assert!(own_stream(read.as_raw_fd(), own));
        assert!(own_stream(write.as_raw_fd(), own));
        let (_controller, terminal) = terminal();
        assert!(own_stream(terminal.as_raw_fd(), own));
        // Another user's stream, as the caller's terminal is under sudo.
        assert!(!own_stream(write.as_raw_fd(), own + 1));
        assert!(!own_stream(terminal.as_raw_fd(), own + 1));
        // A file, and the device that stands for no stream at all.
        let directory = super::super::RunDirectory::new().unwrap();
        let file = File::create(directory.path.join("log")).unwrap();
        assert!(!own_stream(file.as_raw_fd(), own));
        let null = File::open("/dev/null").unwrap();
        assert!(!own_stream(null.as_raw_fd(), owner_of(null.as_raw_fd())));
        // A descriptor that is not open.
        assert!(!own_stream(-1, own));
    }

    #[test]
    fn streams_stay_as_they_are_when_there_is_nobody_to_hand_them_to() {
        let own = unsafe { libc::geteuid() };
        let (read, write) = pipe();
        let descriptors = [read.as_raw_fd(), write.as_raw_fd()];
        // The application's user already has them.
        assert!(StandardStreams::hand_over(&descriptors, own, own)
            .previous
            .is_empty());
        // They are another user's.
        assert!(StandardStreams::hand_over(&descriptors, own + 1, own)
            .previous
            .is_empty());
        assert_eq!(owner_of(write.as_raw_fd()), own);
    }

    #[test]
    #[ignore = "requires root with CAP_CHOWN; the terminal capture case and the fixture also cover this"]
    fn the_application_owns_its_streams_while_it_runs_and_no_longer() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let user = resolve_user("nobody").unwrap().uid;
        let (read, write) = pipe();
        let (_controller, terminal) = terminal();
        let directory = super::super::RunDirectory::new().unwrap();
        let file = File::create(directory.path.join("log")).unwrap();
        let null = File::open("/dev/null").unwrap();
        // Both ends of the pipe are one stream, as output and error often are.
        let descriptors = [
            read.as_raw_fd(),
            write.as_raw_fd(),
            terminal.as_raw_fd(),
            file.as_raw_fd(),
            null.as_raw_fd(),
        ];
        let streams = StandardStreams::hand_over(&descriptors, 0, user);
        assert_eq!(
            streams.previous,
            [(read.as_raw_fd(), 0), (terminal.as_raw_fd(), 0)]
        );
        assert_eq!(owner_of(write.as_raw_fd()), user);
        assert_eq!(owner_of(terminal.as_raw_fd()), user);
        assert_eq!(owner_of(file.as_raw_fd()), 0);
        assert_eq!(owner_of(null.as_raw_fd()), 0);
        drop(streams);
        assert_eq!(owner_of(write.as_raw_fd()), 0);
        assert_eq!(owner_of(terminal.as_raw_fd()), 0);
    }

    #[test]
    fn the_application_gets_the_limits_the_agent_started_with() {
        use std::os::unix::process::CommandExt;
        let _lock = super::super::PROCESS_TESTS.lock().unwrap();
        let own = std::fs::read_to_string("/proc/self/limits").unwrap();
        let limits = resource_limits();
        // Every limit Linux has, each once and in the kernel's order.
        assert!(limits.iter().map(|&(resource, _, _)| resource).eq(0..16));
        // Lifting the limit on locked memory, as bpftrace does, takes a
        // privilege that a test may not have. The soft limit on core files
        // stands in for it: any process may move that one below its hard
        // limit.
        let (_, soft, hard) = limits[libc::RLIMIT_CORE as usize];
        let moved = libc::rlimit {
            rlim_cur: if soft < hard { hard } else { soft / 2 },
            rlim_max: hard,
        };
        // What a program sees that is started after the collector moved the
        // limit: with the agent's limits put back first, or without.
        let started_with = |put_back: Option<Vec<ResourceLimit>>| {
            let mut command = std::process::Command::new("/bin/cat");
            command.arg("/proc/self/limits");
            unsafe {
                command.pre_exec(move || {
                    if libc::setrlimit(libc::RLIMIT_CORE, &moved) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if let Some(limits) = &put_back {
                        restore_resource_limits(limits);
                    }
                    Ok(())
                });
            }
            let output = command.output().unwrap();
            assert!(output.status.success());
            String::from_utf8(output.stdout).unwrap()
        };
        if moved.rlim_cur != soft {
            assert_ne!(started_with(None), own);
        }
        assert_eq!(started_with(Some(limits)), own);
    }

    #[test]
    #[ignore = "requires root with CAP_SETUID, CAP_SETGID and CAP_SETPCAP; real runtime smoke also covers this"]
    fn application_has_no_capabilities_and_exactly_the_groups_it_is_given() {
        use std::os::unix::process::CommandExt;
        let _lock = super::super::PROCESS_TESTS.lock().unwrap();
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let Account { uid, gid, .. } = resolve_user("nobody").unwrap();
        let limit = capability_limit().unwrap();
        let groups = vec![gid, 4242];
        let mut command = std::process::Command::new("/bin/cat");
        command.arg("/proc/self/status");
        unsafe {
            command.pre_exec(move || drop_privileges(uid, gid, &groups, limit));
        }
        let output = command.output().unwrap();
        assert!(output.status.success());
        let status = String::from_utf8(output.stdout).unwrap();
        for key in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            assert!(status
                .lines()
                .any(|line| line == format!("{key}:\t0000000000000000")));
        }
        assert!(status.lines().any(|line| line == "NoNewPrivs:\t1"));
        let listed: Vec<u32> = status
            .lines()
            .find_map(|line| line.strip_prefix("Groups:"))
            .expect("a Groups line")
            .split_whitespace()
            .map(|group| group.parse().unwrap())
            .collect();
        assert_eq!(listed, [gid.min(4242), gid.max(4242)]);
        assert!(status
            .lines()
            .any(|line| line == format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}")));
        assert!(status
            .lines()
            .any(|line| line == format!("Gid:\t{gid}\t{gid}\t{gid}\t{gid}")));
    }
}
