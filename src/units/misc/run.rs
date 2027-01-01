//! Turns any other shell command into a unit: a port of the unit `run`.
//!
//! The command line is formatted with the meta variables of the chunk and given to the shell;
//! the chunk goes to the standard input of the process and its standard output is the result.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::format::{Formatter, Positional};
use crate::log::Level;
use crate::unit::{Out, Unit};

const JOIN_TIME: Duration = Duration::from_secs(2);
const WAIT_TIME: Duration = Duration::from_millis(10);

/// Turns any other shell command into a (frame-compatible) refinery unit.
#[derive(Default)]
pub struct Run;

/// `shlex.quote`.
#[cfg(not(windows))]
fn shell_quote(token: &str) -> String {
    if token.is_empty() {
        return "''".into();
    }
    if token.chars().all(|c| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c)) {
        return token.into();
    }
    format!("'{}'", token.replace('\'', "'\"'\"'"))
}

/// The command line as the reference gives it to the shell: joined with `shlex.join` on POSIX
/// systems and with every token in double quotes on Windows.
fn shell_line(tokens: &[String]) -> String {
    #[cfg(not(windows))]
    {
        tokens.iter().map(|t| shell_quote(t)).collect::<Vec<_>>().join(" ")
    }
    #[cfg(windows)]
    {
        tokens.iter().map(|t| format!("\"{}\"", t)).collect::<Vec<_>>().join(" ")
    }
}

/// `Popen(line, shell=True)`.
fn shell(line: &str) -> Result<Command> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let comspec = match std::env::var("ComSpec") {
            Ok(c) if !c.is_empty() => c,
            _ => {
                let root = std::env::var("SystemRoot").unwrap_or_default();
                let path = std::path::Path::new(&root).join("System32").join("cmd.exe");
                if !path.is_absolute() {
                    return Err(Error::Io("shell not found: neither %ComSpec% nor %SystemRoot% is set".into()));
                }
                path.to_string_lossy().into_owned()
            }
        };
        let mut command = Command::new(comspec);
        command.raw_arg(format!("/c \"{}\"", line));
        Ok(command)
    }
    #[cfg(not(windows))]
    {
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg(line);
        Ok(command)
    }
}

/// Reads a pipe in a thread and sends what it reads, like the `adapter` of the reference.
fn adapter(mut pipe: impl Read + Send + 'static) -> (Receiver<Vec<u8>>, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut buffer = vec![0u8; 0x2000];
        loop {
            match pipe.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buffer[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    (rx, handle)
}

/// `Thread.join(timeout)`: waits for the thread to end, but not longer than the timeout.
fn join(handle: Option<&JoinHandle<()>>, timeout: Duration) {
    let Some(handle) = handle else { return };
    let start = Instant::now();
    while !handle.is_finished() && start.elapsed() < timeout {
        thread::sleep(Duration::from_millis(1));
    }
}

fn spawn_error(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

fn log_lines(args: &Args, text: &[u8]) {
    let text = String::from_utf8_lossy(text);
    for line in text.lines() {
        args.log_info(line);
    }
}

impl Run {
    /// `Popen.communicate`: the plain case without streaming, merging or a timeout.
    fn communicate(&self, mut child: Child, input: Option<Vec<u8>>, args: &Args, out: &mut Out) -> Result<()> {
        let stdin = child.stdin.take();
        let writer = thread::spawn(move || {
            if let Some(mut stdin) = stdin {
                if let Some(input) = input {
                    // A process that does not read its input closes the pipe; `communicate`
                    // ignores that.
                    let _ = stdin.write_all(&input);
                }
            }
        });
        let output = child.wait_with_output().map_err(spawn_error)?;
        let _ = writer.join();
        if args.logs(Level::Info) {
            log_lines(args, &output.stderr);
        }
        out.emit(output.stdout);
        Ok(())
    }
}

impl Unit for Run {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        if args.list("commandline").is_empty() {
            return Err(Error::Value("you need to provide a command line.".into()));
        }
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut tokens = Vec::new();
        for token in args.list("commandline") {
            let Arg::Str(spec) = token else {
                return Err(Error::Critical(format!("invalid command line token: {:?}", token)));
            };
            let formatter = Formatter::new(data, vec![Positional::Chunk(data)], false);
            let formatted = formatter.format(spec, false)?;
            let formatted = String::from_utf8(formatted)
                .map_err(|e| Error::Value(format!("'utf-8' codec can't decode the formatted command line: {}", e)))?;
            tokens.push(formatted);
        }

        let input = if args.flag("noinput") {
            args.log_info("sending no input to process stdin");
            None
        } else {
            Some(data.data.clone())
        };

        let stream = args.flag("stream");
        let merge = args.flag("errors");
        let timeout = args.opt_float("timeout")?.unwrap_or(0.0);
        let line = shell_line(&tokens);
        args.log_info(&line);

        let mut command = shell(&line)?;
        command.stdin(Stdio::piped()).stdout(Stdio::piped());

        if !stream && timeout == 0.0 && !merge {
            let child = command.stderr(Stdio::piped()).spawn().map_err(spawn_error)?;
            return self.communicate(child, input, args, out);
        }

        // Merging both streams into one pipe, which is what `stderr=STDOUT` does.
        let (mut child, recvout, recverr) = if merge {
            let (reader, writer) = std::io::pipe().map_err(spawn_error)?;
            let writer2 = writer.try_clone().map_err(spawn_error)?;
            command.stdout(writer).stderr(writer2);
            let child = command.spawn().map_err(spawn_error)?;
            // The handles of the parent to the write end are dropped with `command`.
            drop(command);
            (child, adapter(reader), None)
        } else {
            command.stderr(Stdio::piped());
            let mut child = command.spawn().map_err(spawn_error)?;
            let stdout = child.stdout.take().expect("stdout is piped");
            let stderr = child.stderr.take().expect("stderr is piped");
            let recvout = adapter(stdout);
            let recverr = adapter(stderr);
            (child, recvout, Some(recverr))
        };

        if let Some(mut stdin) = child.stdin.take() {
            if let Some(input) = input.filter(|i| !i.is_empty()) {
                let _ = stdin.write_all(&input);
            }
        }
        let start = Instant::now();

        let mut result: Option<Vec<u8>> = if !stream || timeout != 0.0 { Some(Vec::new()) } else { None };
        let mut errbuf: Vec<u8> = Vec::new();
        let mut timed_out = false;
        let mut done = false;

        loop {
            // After the process has ended, everything that is left in the pipes is taken.
            // temp/bugs/leftovers.md: the reference takes only one more piece of each pipe.
            let out_piece = if done { drain(&recvout.0) } else { recvout.0.try_recv().ok() };
            let err_piece = match &recverr {
                Some((rx, _)) if done => drain(rx),
                Some((rx, _)) => rx.try_recv().ok(),
                None => None,
            };

            if let Some(err) = err_piece.as_ref().filter(|e| !e.is_empty()) {
                if args.logs(Level::Info) {
                    errbuf.extend_from_slice(err);
                    let mut lines: Vec<Vec<u8>> = split_lines_keep(&errbuf);
                    errbuf.clear();
                    if let Some(last) = lines.last() {
                        if !(done || last.ends_with(b"\n")) {
                            errbuf = lines.pop().unwrap_or_default();
                        }
                    }
                    for line in lines {
                        let line = line.strip_suffix(b"\n").unwrap_or(&line);
                        let line = trim_trailing_newlines(line);
                        if !line.is_empty() {
                            args.log_info(String::from_utf8_lossy(line));
                        }
                    }
                }
            }
            let got_out = out_piece.as_ref().is_some_and(|o| !o.is_empty());
            let got_err = err_piece.as_ref().is_some_and(|e| !e.is_empty());
            if let Some(piece) = out_piece.filter(|o| !o.is_empty()) {
                if let Some(result) = result.as_mut() {
                    result.extend_from_slice(&piece);
                }
                if stream {
                    out.emit(piece);
                }
            }

            if done {
                if recverr.as_ref().is_some_and(|(_, h)| !h.is_finished()) {
                    args.log_warn("stderr receiver thread zombied");
                }
                if !recvout.1.is_finished() {
                    args.log_warn("stdout receiver thread zombied");
                }
                break;
            } else if !got_err && !got_out {
                match child.try_wait().map_err(spawn_error)? {
                    None => thread::sleep(WAIT_TIME),
                    Some(_) => {
                        join(recverr.as_ref().map(|(_, h)| h), JOIN_TIME);
                        join(Some(&recvout.1), JOIN_TIME);
                        done = true;
                    }
                }
            } else if timeout != 0.0 {
                // The reference checks the timeout only when output has arrived.
                if start.elapsed().as_secs_f64() > timeout {
                    args.log_info("terminating process after timeout expired");
                    done = true;
                    let _ = child.kill();
                    let mut ended = false;
                    for _ in 0..4 {
                        if matches!(child.try_wait(), Ok(Some(_))) {
                            ended = true;
                            break;
                        }
                        thread::sleep(WAIT_TIME);
                    }
                    if !ended {
                        args.log_warn("process termination may have failed");
                    }
                    join(recverr.as_ref().map(|(_, h)| h), JOIN_TIME);
                    join(Some(&recvout.1), JOIN_TIME);
                    timed_out = true;
                }
            }
        }

        if timed_out {
            let result = result.unwrap_or_default();
            if result.is_empty() {
                return Err(Error::Value("timeout reached, process had no output".into()));
            }
            return Err(Error::Partial { message: "timeout reached, returning all collected output".into(), partial: result });
        }
        if let Some(result) = result {
            out.emit(result);
        }
        Ok(())
    }
}

/// Everything that is waiting in the channel, or `None` if nothing is.
fn drain(rx: &Receiver<Vec<u8>>) -> Option<Vec<u8>> {
    let mut all: Option<Vec<u8>> = None;
    while let Ok(piece) = rx.try_recv() {
        all.get_or_insert_with(Vec::new).extend_from_slice(&piece);
    }
    all
}

/// `readlines` of a binary file: the lines with their line feeds.
fn split_lines_keep(data: &[u8]) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let mut start = 0;
    for (k, &b) in data.iter().enumerate() {
        if b == b'\n' {
            lines.push(data[start..=k].to_vec());
            start = k + 1;
        }
    }
    if start < data.len() {
        lines.push(data[start..].to_vec());
    }
    lines
}

/// `bytes.rstrip(b'\n')`.
fn trim_trailing_newlines(mut line: &[u8]) -> &[u8] {
    while let Some(rest) = line.strip_suffix(b"\n") {
        line = rest;
    }
    line
}
