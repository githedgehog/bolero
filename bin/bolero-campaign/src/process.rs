//! Running a property's command: its output copied to files, its exit status
//! passed on.

use anyhow::{Context, Result};
use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    os::unix::process::{CommandExt, ExitStatusExt},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::{Duration, Instant},
};

/// The signal that asked this process to stop, 0 for none yet.
static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_stop(signal: libc::c_int) {
    STOP_SIGNAL.store(signal, Ordering::Relaxed);
}

/// Notes SIGINT, SIGTERM and SIGHUP in [`stop_signal`] rather than dying of
/// them, so that this process can stop what it started first: the commands
/// [`run_logged`] and [`run_limited`] run, in process groups of their own,
/// which a signal to this process's group does not reach.
pub fn catch_stop_signals() {
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(signal, on_stop as *const () as libc::sighandler_t) };
    }
}

/// The signal [`catch_stop_signals`] caught, if one has.
pub fn stop_signal() -> Option<i32> {
    match STOP_SIGNAL.load(Ordering::Relaxed) {
        0 => None,
        signal => Some(signal),
    }
}

/// A `Command` for `argv`.
pub fn command(argv: &[OsString]) -> Result<Command> {
    let (program, args) = argv.split_first().context("no command to run")?;
    let mut cmd = Command::new(program);
    cmd.args(args);
    Ok(cmd)
}

/// The exit code a shell would report for `status`: the code, or 128 plus
/// the signal that killed the process.
pub fn exit_code(status: ExitStatus) -> u8 {
    match (status.code(), status.signal()) {
        (Some(code), _) => code as u8,
        (None, Some(signal)) => 128u8.wrapping_add(signal as u8),
        (None, None) => 1,
    }
}

/// Runs `cmd`, copying its stdout and stderr to `stdout_log` and
/// `stderr_log` and, if `echo`, to this process's.
pub fn run_teed(
    mut cmd: Command,
    stdout_log: &Path,
    stderr_log: &Path,
    echo: bool,
) -> Result<ExitStatus> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    let out = tee(
        child.stdout.take(),
        File::create(stdout_log)?,
        echo.then(std::io::stdout),
    );
    let err = tee(
        child.stderr.take(),
        File::create(stderr_log)?,
        echo.then(std::io::stderr),
    );
    let status = child.wait()?;
    // A grandchild can keep the pipes open after the child exits; wait for
    // them anyway, as a shell's tee would, so the logs are complete.
    out.join().expect("tee thread")?;
    err.join().expect("tee thread")?;
    Ok(status)
}

fn tee(
    from: Option<impl Read + Send + 'static>,
    mut file: File,
    mut to: Option<impl Write + Send + 'static>,
) -> thread::JoinHandle<std::io::Result<()>> {
    thread::spawn(move || {
        let Some(mut from) = from else { return Ok(()) };
        let mut buf = [0u8; 8192];
        loop {
            let n = match from.read(&mut buf) {
                Ok(0) => return file.flush(),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            file.write_all(&buf[..n])?;
            // The runner may have stopped reading; the log still matters.
            if let Some(to) = &mut to {
                let _ = to.write_all(&buf[..n]).and_then(|()| to.flush());
            }
        }
    })
}

/// Runs `cmd` with its stdout and stderr in `log`, for at most `limit` and
/// until a [`stop_signal`].  `None` if it ran out of time or was stopped.
///
/// The command runs in a process group of its own, and the whole group is
/// killed at the limit or the signal: libFuzzer's merge relaunches the test
/// binary, and the relaunch must not outlive it.
pub fn run_logged(mut cmd: Command, log: &Path, limit: Duration) -> Result<Option<ExitStatus>> {
    let file = File::create(log).with_context(|| format!("creating {}", log.display()))?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file)
        .process_group(0)
        .spawn()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    wait_or_stop(&mut child, Instant::now() + limit, Duration::ZERO)
}

/// How long [`run_limited`] gives a command between SIGTERM and SIGKILL.
pub const GRACE: Duration = Duration::from_secs(10);

/// Runs `cmd` in a process group of its own, as [`run_logged`] does, for at
/// most `limit` and until a [`stop_signal`], leaving its stdio as `cmd` has
/// it.  `None` if it ran out of time or was stopped.
///
/// The group gets SIGTERM first, and SIGKILL after [`GRACE`]: the command
/// may be a wrapper with a group of its own to stop (`wrap`'s merge), which
/// SIGKILL would leave running.
pub fn run_limited(mut cmd: Command, limit: Duration) -> Result<Option<ExitStatus>> {
    let mut child = cmd
        .process_group(0)
        .spawn()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    wait_or_stop(&mut child, Instant::now() + limit, GRACE)
}

/// Waits for `child`, the leader of its process group, until `deadline` or a
/// [`stop_signal`]; then stops the group, with SIGTERM and `grace` to act on
/// it if `grace` is not zero, and SIGKILL.
fn wait_or_stop(
    child: &mut Child,
    deadline: Instant,
    grace: Duration,
) -> Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline || stop_signal().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    // SAFETY: kill(2) with a negative pid signals that process group; the
    // child leads it (process_group(0)), and stays unreaped until the
    // SIGKILL, so the group's id cannot be another's yet.
    let group = -(child.id() as i32);
    if !grace.is_zero() {
        unsafe { libc::kill(group, libc::SIGTERM) };
        let until = Instant::now() + grace;
        while Instant::now() < until && !exited(child) {
            thread::sleep(Duration::from_millis(50));
        }
    }
    // The leader may be gone and others in its group not.
    unsafe { libc::kill(group, libc::SIGKILL) };
    child.wait()?;
    Ok(None)
}

/// Whether `child` has exited, without reaping it.
fn exited(child: &Child) -> bool {
    // SAFETY: waitid(2) with WNOWAIT only reads the child's state into
    // `info`, a zeroed siginfo_t it owns.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        libc::waitid(
            libc::P_PID,
            child.id(),
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        ) == 0
            && info.si_pid() != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    #[test]
    fn exit_codes_are_a_shells() {
        let status = |script| sh(script).status().unwrap();
        assert_eq!(exit_code(status("exit 3")), 3);
        assert_eq!(exit_code(status("kill -KILL $$")), 137);
        assert_eq!(exit_code(status("kill -TERM $$")), 143);
    }

    #[test]
    fn output_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (out, err) = (dir.path().join("out"), dir.path().join("err"));
        let status =
            run_teed(sh("echo to-out; echo to-err >&2; exit 4"), &out, &err, true).unwrap();
        assert_eq!(status.code(), Some(4));
        assert_eq!(std::fs::read_to_string(out).unwrap(), "to-out\n");
        assert_eq!(std::fs::read_to_string(err).unwrap(), "to-err\n");
    }

    #[test]
    fn a_command_over_its_limit_is_killed_with_its_children() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let pid_file = dir.path().join("pid");
        let script = format!(
            "sleep 60 & echo $! > {}; echo started; wait",
            pid_file.display()
        );
        let started = Instant::now();
        let status = run_logged(sh(&script), &log, Duration::from_millis(500)).unwrap();
        assert_eq!(status, None);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "started\n");
        let pid: i32 = std::fs::read_to_string(pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // The grandchild is gone too (or a zombie of init's, briefly).
        thread::sleep(Duration::from_millis(200));
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        assert!(!alive || state.contains(") Z "), "{state}");
    }

    #[test]
    fn a_command_within_its_limit_reports_its_status() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let status = run_logged(sh("echo hi; exit 5"), &log, Duration::from_secs(30)).unwrap();
        assert_eq!(status.and_then(|s| s.code()), Some(5));
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "hi\n");
    }
}
