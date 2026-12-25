//! Run test commands, capture their output and propagate their exit status.

use anyhow::{Context, Result};
use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    os::{
        fd::FromRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicI32, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

/// The signal that asked this process to stop, 0 for none yet.
static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_stop(signal: libc::c_int) {
    STOP_SIGNAL.store(signal, Ordering::Relaxed);
}

/// Records SIGINT, SIGTERM and SIGHUP for orderly shutdown. Commands in
/// separate process groups need explicit signalling because signals to this
/// group do not reach them.
pub fn catch_stop_signals() {
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only stores to an atomic.
        let before = unsafe { libc::signal(signal, on_stop as *const () as libc::sighandler_t) };
        // Preserve an ignored SIGHUP inherited from `nohup`.
        if signal == libc::SIGHUP && before == libc::SIG_IGN {
            // SAFETY: as above, and without a handler.
            unsafe { libc::signal(signal, libc::SIG_IGN) };
        }
    }
}

/// The most recent stop signal, if any.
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

/// Runs `cmd` and logs stdout and stderr separately. Also echo each stream when
/// `echo` is set.
pub fn run_teed(
    mut cmd: Command,
    stdout_log: &Path,
    stderr_log: &Path,
    echo: bool,
) -> Result<ExitStatus> {
    let log =
        |path: &Path| File::create(path).with_context(|| format!("creating {}", path.display()));
    // Open both logs before spawning the child so a failure cannot leave it
    // running unsupervised.
    let (stdout_log, stderr_log) = (log(stdout_log)?, log(stderr_log)?);
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    let out = tee(child.stdout.take(), stdout_log, echo.then(std::io::stdout));
    let err = tee(child.stderr.take(), stderr_log, echo.then(std::io::stderr));
    let status = wait_passing_signals(&mut child)?;
    // Drain buffered output after the child exits. Descendants can keep the
    // pipes open indefinitely, so limit the wait to LEAK.
    let deadline = Instant::now() + LEAK;
    for tee in [out, err] {
        while !tee.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        if tee.is_finished() {
            tee.join().expect("tee thread")?;
        } else {
            eprintln!("bolero-campaign: processes the test left behind still hold its output");
        }
    }
    Ok(status)
}

/// How long a command gets to act on a [`stop_signal`] before
/// [`wait_passing_signals`] passes it on.
const PASS_ON: Duration = Duration::from_millis(500);

/// Waits for the child and forwards a stop signal if the child is still running
/// after [`PASS_ON`]. A group signal may already have reached the child, while
/// a signal sent only to the wrapper needs forwarding.
fn wait_passing_signals(child: &mut Child) -> Result<ExitStatus> {
    let started = Instant::now();
    let mut stopping = None;
    let mut passed_on = false;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if let Some(signal) = stop_signal() {
            let since = *stopping.get_or_insert_with(Instant::now);
            if !passed_on && since.elapsed() >= PASS_ON {
                // SAFETY: kill(2) on a child that is not reaped yet.
                unsafe { libc::kill(child.id() as i32, signal) };
                passed_on = true;
            }
        }
        // Poll short tests frequently and back off for longer runs.
        let pause = started.elapsed() / 10;
        thread::sleep(pause.clamp(Duration::from_millis(1), Duration::from_millis(50)));
    }
}

/// Keep draining the pipe even if a destination fails. Closing the read end
/// early could terminate the child with SIGPIPE.
fn tee(
    from: Option<impl Read + Send + 'static>,
    mut file: File,
    mut to: Option<impl Write + Send + 'static>,
) -> thread::JoinHandle<std::io::Result<()>> {
    thread::spawn(move || {
        let Some(mut from) = from else { return Ok(()) };
        let mut buf = [0u8; 8192];
        let mut logging = true;
        loop {
            let n = match from.read(&mut buf) {
                Ok(0) => return file.flush(),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if logging {
                if let Err(e) = file.write_all(&buf[..n]) {
                    eprintln!("bolero-campaign: the rest of a log is lost: {e}");
                    logging = false;
                }
            }
            // The runner may have stopped reading; the log still matters.
            if let Some(to) = &mut to {
                let _ = to.write_all(&buf[..n]).and_then(|()| to.flush());
            }
        }
    })
}

/// Runs `cmd` with both output streams redirected to `log`. On timeout or a
/// stop signal, stop the entire process group and return `None`. This includes
/// any test binary that libFuzzer relaunched during a merge.
pub fn run_logged(mut cmd: Command, log: &Path, limit: Duration) -> Result<Option<ExitStatus>> {
    let file = File::create(log).with_context(|| format!("creating {}", log.display()))?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file)
        .process_group(0)
        .spawn()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    wait_or_stop(&mut child, Instant::now().checked_add(limit), MERGE_GRACE)
}

/// How long [`run_limited`] gives a command between SIGTERM and SIGKILL.
pub const GRACE: Duration = Duration::from_secs(10);

/// Runs `cmd` in its own process group with the configured stdio. Return `None`
/// on timeout or a stop signal.
///
/// Give the wrapper up to [`GRACE`] to stop a merge in a separate process group
/// before sending SIGKILL.
pub fn run_limited(mut cmd: Command, limit: Duration) -> Result<Option<ExitStatus>> {
    let mut child = cmd
        .process_group(0)
        .spawn()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    wait_or_stop(&mut child, Instant::now().checked_add(limit), GRACE)
}

/// Allow the merge less time to stop than the wrapper's own [`GRACE`] period.
const MERGE_GRACE: Duration = Duration::from_secs(3);

/// Maximum wait for descendants to close output pipes after the command exits.
pub const LEAK: Duration = Duration::from_secs(2);

/// Creates a pipe with close-on-exec descriptors.
fn pipe() -> std::io::Result<(File, File)> {
    let mut ends = [0; 2];
    // SAFETY: pipe2(2) and pipe(2) fill `ends` with two new descriptors, which
    // the Files below then own.
    #[cfg(target_os = "linux")]
    let made = unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(target_os = "linux"))]
    let made = unsafe { libc::pipe(ends.as_mut_ptr()) };
    if made != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let (read, write) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };
    // Without pipe2, a concurrent fork and exec can inherit the descriptors
    // before fcntl runs. LEAK bounds the wait for EOF.
    #[cfg(not(target_os = "linux"))]
    for end in ends {
        // SAFETY: fcntl(2) on a descriptor that the Files above hold open.
        if unsafe { libc::fcntl(end, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok((read, write))
}

/// Like [`run_limited`], but capture the tail of stdout and stderr in one pipe
/// to preserve write order.
pub fn run_captured(mut cmd: Command, limit: Duration) -> Result<(Option<ExitStatus>, Vec<u8>)> {
    let (mut read, write) = pipe().context("making a pipe")?;
    cmd.stdout(write.try_clone()?).stderr(write);
    let mut child = cmd
        .process_group(0)
        .spawn()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    // Drop the command's copies of the write end so the reader can see EOF.
    drop(cmd);
    let output = Arc::new(Mutex::new(Some(Captured::default())));
    let reader = thread::spawn({
        let output = output.clone();
        move || {
            let mut buffer = [0; 1 << 16];
            loop {
                let n = match read.read(&mut buffer) {
                    Ok(0) => return,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return,
                };
                match &mut *output.lock().expect("no panic") {
                    Some(output) => output.add(&buffer[..n]),
                    // Nobody waits for more.
                    None => return,
                }
            }
        }
    });
    let status = wait_or_stop(&mut child, Instant::now().checked_add(limit), GRACE)?;
    // Descendants may keep the pipe open after the command exits.
    let until = Instant::now() + LEAK;
    while !reader.is_finished() && Instant::now() < until {
        thread::sleep(Duration::from_millis(1));
    }
    let left_behind = !reader.is_finished();
    let captured = output.lock().expect("no panic").take();
    let mut output = captured.unwrap_or_default().into_bytes();
    if left_behind {
        output.extend_from_slice(
            b"\n[bolero-campaign: processes the command left behind still hold its output]\n",
        );
    }
    Ok((status, output))
}

/// Bound memory use even when a command prints indefinitely.
#[derive(Default)]
struct Captured {
    bytes: Vec<u8>,
    dropped: usize,
}

impl Captured {
    /// Trim the buffer to this size when it grows past twice this size.
    const KEPT: usize = 16 << 20;

    fn add(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        if self.bytes.len() > 2 * Self::KEPT {
            let old = self.bytes.len() - Self::KEPT;
            self.bytes.drain(..old);
            self.dropped += old;
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        if self.dropped == 0 {
            return self.bytes;
        }
        let note = format!(
            "[bolero-campaign: {} bytes before this are left out]\n",
            self.dropped
        );
        [note.into_bytes(), self.bytes].concat()
    }
}

/// Waits for the group leader to exit, a deadline or a stop signal. On timeout
/// or interruption, send SIGTERM if `grace` is nonzero. Send SIGKILL to the
/// group when the leader exits or the grace period ends.
fn wait_or_stop(
    child: &mut Child,
    deadline: Option<Instant>,
    grace: Duration,
) -> Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if deadline.is_some_and(|d| Instant::now() >= d) || stop_signal().is_some() {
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
    // Other group members may outlive the leader.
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
            // macOS answers for a child that is only stopped, too.
            && [libc::CLD_EXITED, libc::CLD_KILLED, libc::CLD_DUMPED].contains(&info.si_code)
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
    fn captured_output_keeps_both_streams_in_order() {
        let (status, output) = run_captured(
            sh("echo one; echo two >&2; echo three; exit 4"),
            Duration::MAX,
        )
        .unwrap();
        assert_eq!(exit_code(status.unwrap()), 4);
        assert_eq!(output, b"one\ntwo\nthree\n");
    }

    #[test]
    fn captured_output_does_not_wait_for_what_a_command_left_behind() {
        let start = Instant::now();
        let (status, output) =
            run_captured(sh("echo started; sleep 5 & exit 0"), Duration::MAX).unwrap();
        assert!(status.unwrap().success());
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "{:?}",
            start.elapsed()
        );
        let output = String::from_utf8_lossy(&output);
        assert!(output.starts_with("started\n"), "{output}");
        assert!(output.contains("still hold its output"), "{output}");
    }

    /// A descendant may keep writing after its parent exits.
    #[test]
    fn a_process_left_behind_cannot_hold_a_run_up() {
        let dir = tempfile::tempdir().unwrap();
        let (out, err) = (dir.path().join("out"), dir.path().join("err"));
        let babble = "echo started; (for i in 1 2 3 4 5 6 7 8; do echo $i; sleep 1; done) & exit 3";
        let start = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let status = run_teed(sh(babble), &out, &err, false).unwrap();
                assert_eq!(exit_code(status), 3);
            });
            scope.spawn(|| {
                let (status, _) = run_captured(sh(babble), Duration::MAX).unwrap();
                assert_eq!(exit_code(status.unwrap()), 3);
            });
        });
        assert!(start.elapsed() < LEAK * 3, "{:?}", start.elapsed());
        assert!(std::fs::read_to_string(out)
            .unwrap()
            .starts_with("started\n"));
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
        // A terminated grandchild may briefly remain as a zombie.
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

    #[test]
    fn a_log_that_cannot_be_written_does_not_stop_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let (err, ran) = (dir.path().join("err"), dir.path().join("ran"));
        // More than a pipe holds.
        let script = format!(
            "head -c 300000 /dev/zero && echo > {} && exit 4",
            ran.display()
        );
        let run = |log: &Path| run_teed(sh(&script), log, &err, false);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(run(Path::new("/dev/full")).unwrap().code(), Some(4));
            std::fs::remove_file(&ran).unwrap();
        }
        // Failure to open a log prevents the command from starting.
        assert!(run(&dir.path().join("none/log")).is_err());
        assert!(!ran.exists());
    }

    #[test]
    fn a_process_left_behind_cannot_fill_the_memory() {
        let start = Instant::now();
        let (status, output) =
            run_captured(sh("echo started; yes & exit 0"), Duration::MAX).unwrap();
        assert!(status.unwrap().success());
        assert!(start.elapsed() < LEAK * 3, "{:?}", start.elapsed());
        assert!(output.len() < 3 * Captured::KEPT, "{}", output.len());
        assert!(output.starts_with(b"[bolero-campaign: "));
        assert!(output.ends_with(b"still hold its output]\n"));
    }
}
