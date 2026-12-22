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
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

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

/// Runs `cmd` with its stdout and stderr in `log`, for at most `limit`.
/// `None` if it ran out of time.
///
/// The command runs in a process group of its own, and the whole group is
/// killed at the limit: libFuzzer's merge relaunches the test binary, and the
/// relaunch must not outlive it.
pub fn run_logged(mut cmd: Command, log: &Path, limit: Duration) -> Result<Option<ExitStatus>> {
    let file = File::create(log).with_context(|| format!("creating {}", log.display()))?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file)
        .process_group(0)
        .spawn()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    wait_until(&mut child, Instant::now() + limit)
}

/// Runs `cmd` in a process group of its own, as [`run_logged`] does, for at
/// most `limit` or until `stop` is set, leaving its stdio as `cmd` has it.
/// `None` if it ran out of time or was stopped.
pub fn run_limited(
    mut cmd: Command,
    limit: Duration,
    stop: &AtomicBool,
) -> Result<Option<ExitStatus>> {
    let mut child = cmd
        .process_group(0)
        .spawn()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    wait_or_stop(&mut child, Instant::now() + limit, Some(stop))
}

fn wait_until(child: &mut Child, deadline: Instant) -> Result<Option<ExitStatus>> {
    wait_or_stop(child, deadline, None)
}

fn wait_or_stop(
    child: &mut Child,
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline || stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            // SAFETY: kill(2) with a negative pid signals that process group;
            // the child leads it (process_group(0)).
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            child.wait()?;
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(50));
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
