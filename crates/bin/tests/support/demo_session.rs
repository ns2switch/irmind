use super::terminal_screen::TerminalScreen;
use std::{
    process::Command,
    time::{Duration, Instant},
};

pub(super) struct DemoSession {
    driver: Driver,
    screen: TerminalScreen,
    seen: Vec<u8>,
    pub(super) timeout: Duration,
    sent: bool,
}
impl DemoSession {
    pub(super) fn spawn_sized(command: &Command, columns: u16, rows: u16) -> Result<Self, String> {
        Ok(Self {
            driver: Driver::spawn(command, (columns, rows))?,
            screen: TerminalScreen::new(usize::from(rows), usize::from(columns)),
            seen: vec![],
            timeout: Duration::from_secs(20),
            sent: false,
        })
    }
    pub(super) fn expect(&mut self, needle: impl AsRef<str>) -> Result<Vec<u8>, String> {
        self.expect_screen(needle.as_ref(), true)
    }

    pub(super) fn expect_screen(&mut self, needle: &str, present: bool) -> Result<Vec<u8>, String> {
        self.expect_screen_matching(&format!("{needle} present={present}"), |screen| {
            screen.contains(needle) == present
        })?;
        Ok(self.seen.clone())
    }

    pub(super) fn expect_screen_matching(
        &mut self,
        description: &str,
        matches: impl Fn(&str) -> bool,
    ) -> Result<String, String> {
        use std::sync::mpsc::RecvTimeoutError;

        let deadline = Instant::now() + self.timeout;
        loop {
            let screen = self.screen.text();
            if !self.sent && matches(&screen) {
                return Ok(screen);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let next = if remaining.is_zero() {
                Err(RecvTimeoutError::Timeout)
            } else {
                self.driver.output.recv_timeout(remaining)
            };
            match next {
                Ok(bytes) => self.apply_output(&bytes?)?,
                Err(error) => {
                    return Err(format!(
                        "waiting for {description} ({error}); screen: {screen}"
                    ));
                }
            }
        }
    }

    fn poll(&mut self) -> Result<(), String> {
        let mut buffer = [0u8; 8192];
        let read = self.driver.read(&mut buffer)?;
        if read > 0 {
            self.apply_output(&buffer[..read])?;
        }
        Ok(())
    }

    fn apply_output(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.seen.len().saturating_add(bytes.len()) > 8 * 1024 * 1024 {
            return Err("PTY output exceeded its test bound".into());
        }
        self.screen.feed(bytes);
        // A terminal cursor query can straddle two PTY reads.
        let start = self.seen.len().saturating_sub(3);
        self.seen.extend_from_slice(bytes);
        for _ in self.seen[start..]
            .windows(4)
            .filter(|bytes| *bytes == b"\x1b[6n")
        {
            self.driver.send(b"\x1b[1;1R")?;
        }
        self.sent = false;
        Ok(())
    }

    #[allow(
        dead_code,
        reason = "Shared support; only exit-lifecycle tests need the child status."
    )]
    pub(super) fn expect_exit(&mut self) -> Result<(), String> {
        let started = Instant::now();
        loop {
            if let Some(status) = self
                .driver
                .child
                .try_wait()
                .map_err(|error| error.to_string())?
            {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("PTY process failed: {status}"))
                };
            }
            if started.elapsed() > self.timeout {
                return Err(format!(
                    "PTY process remained running: {}",
                    self.screen.text()
                ));
            }
            let _ = self.poll();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub(super) fn send(&mut self, value: impl AsRef<str>) -> Result<(), String> {
        self.driver.send(value.as_ref().as_bytes())?;
        self.sent = true;
        Ok(())
    }
}

struct Driver {
    child: Box<dyn portable_pty::Child + Send + Sync>,
    _master: Box<dyn portable_pty::MasterPty + Send>,
    input: Box<dyn std::io::Write + Send>,
    output: std::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
}
impl Driver {
    fn spawn(command: &Command, size: (u16, u16)) -> Result<Self, String> {
        use std::io::Read as _;
        let mut builder = portable_pty::CommandBuilder::new(command.get_program());
        builder.args(command.get_args());
        if let Some(directory) = command.get_current_dir() {
            builder.cwd(directory);
        }
        for (name, value) in command.get_envs() {
            if let Some(value) = value {
                builder.env(name, value);
            } else {
                builder.env_remove(name);
            }
        }
        let pair = portable_pty::native_pty_system()
            .openpty(portable_pty::PtySize {
                rows: size.1,
                cols: size.0,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|error| error.to_string())?;
        let child = pair
            .slave
            .spawn_command(builder)
            .map_err(|error| error.to_string())?;
        let master = pair.master;
        let input = master.take_writer().map_err(|error| error.to_string())?;
        let mut reader = master
            .try_clone_reader()
            .map_err(|error| error.to_string())?;
        let (sender, output) = std::sync::mpsc::sync_channel(16);
        std::thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            loop {
                let next = match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => Ok(buffer[..read].to_vec()),
                    Err(error) => Err(error.to_string()),
                };
                let failed = next.is_err();
                if sender.send(next).is_err() || failed {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            _master: master,
            input,
            output,
        })
    }
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, String> {
        match self.output.try_recv() {
            Ok(Ok(bytes)) => {
                buffer[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            Ok(Err(error)) => Err(error),
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(0),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Err("PTY process ended".into()),
        }
    }
    fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.input
            .write_all(bytes)
            .map_err(|error| error.to_string())
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
