//! The command line entry point: `rf <unit> [arguments...]`.
//!
//! The binary can also be invoked through a link that is named like a unit, in which case that
//! unit runs. Input is read from standard input and output is written to standard output, in
//! the same framing format as the Python reference implementation uses, so that units of both
//! can be combined in one shell pipeline.

use std::io::{IsTerminal, Read, Write};
use std::process::ExitCode;

use rustfinery::args::spec::{Interface, Nargs, GENERIC_HELP};
use rustfinery::frame;
use rustfinery::unit::{self, Instance};
use rustfinery::wire;
use rustfinery::Error;

fn usage() -> ExitCode {
    eprintln!("usage: rf <unit> [arguments...]");
    eprintln!("       rf --list");
    eprintln!("       rf --install <directory> [prefix]");
    ExitCode::from(2)
}

/// Creates one link to this binary for every ported unit, named like the unit, so that units
/// can be called by name as with the Python implementation. An optional prefix is put in front
/// of every name, like the environment variable REFINERY_PREFIX does for refinery.
fn install(directory: &str, prefix: &str) -> ExitCode {
    let source = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("rf: cannot locate the binary: {}", error);
            return ExitCode::from(1);
        }
    };
    let target = std::path::Path::new(directory);
    if let Err(error) = std::fs::create_dir_all(target) {
        eprintln!("rf: cannot create {}: {}", directory, error);
        return ExitCode::from(1);
    }
    let extension = source.extension().and_then(|e| e.to_str()).map(|e| format!(".{}", e)).unwrap_or_default();
    let mut count = 0;
    for entry in rustfinery::units::entries() {
        let name = format!("{}{}{}", prefix, entry.name.replace('_', "-"), extension);
        let link = target.join(&name);
        let _ = std::fs::remove_file(&link);
        if std::fs::hard_link(&source, &link).or_else(|_| std::fs::copy(&source, &link).map(|_| ())).is_err() {
            eprintln!("rf: cannot create {}", link.display());
            return ExitCode::from(1);
        }
        count += 1;
    }
    eprintln!("rf: {} units installed in {}", count, target.display());
    ExitCode::SUCCESS
}

/// The name of the unit that the binary was called as, with an installation prefix removed.
fn unit_from_program(program: &str) -> Option<String> {
    if unit::implemented(program) {
        return Some(program.to_string());
    }
    (1..program.len())
        .filter(|k| program.is_char_boundary(*k))
        .map(|k| &program[k..])
        .find(|rest| unit::implemented(rest))
        .map(str::to_string)
}

fn list() {
    for interface in rustfinery::generated::interfaces::INTERFACES {
        let state = if unit::implemented(interface.name) { "+" } else { " " };
        let summary = interface.doc.lines().next().unwrap_or("");
        println!("{} {:<18} {}", state, interface.name.replace('_', "-"), summary);
    }
}

fn help(interface: &Interface, compact: bool) {
    let name = interface.name.replace('_', "-");
    let mut usage = format!("usage: {} [-h] [-L] [-Q] [-v]", name);
    if interface.reversible {
        usage.push_str(" [-R]");
    }
    usage.push_str(" [-T]");
    if interface.handles {
        usage.push_str(" [-F]");
    }
    for param in interface.params.iter().filter(|p| !p.positional()) {
        match param.nargs {
            Nargs::Zero => usage.push_str(&format!(" [{}]", param.flags[0])),
            _ => usage.push_str(&format!(" [{} {}]", param.flags[0], param.metavar.unwrap_or(param.dest))),
        }
    }
    for param in interface.params.iter().filter(|p| p.positional()) {
        let label = param.metavar.unwrap_or(param.dest);
        usage.push_str(&match param.nargs {
            Nargs::Optional => format!(" [{}]", label),
            Nargs::ZeroOrMore => format!(" [{} ...]", label),
            Nargs::OneOrMore => format!(" {} [{} ...]", label, label),
            Nargs::Remainder => " ...".to_string(),
            _ => format!(" {}", label),
        });
    }
    eprintln!("{}\n", usage);
    eprintln!("{}\n", interface.doc);
    let describe = |label: String, text: Option<&str>| {
        eprintln!("  {:<24} {}", label, text.unwrap_or(""));
    };
    let positionals: Vec<_> = interface.params.iter().filter(|p| p.positional()).collect();
    if !positionals.is_empty() {
        eprintln!("positional arguments:");
        for param in positionals {
            describe(param.metavar.unwrap_or(param.dest).to_string(), param.help);
        }
        eprintln!();
    }
    let options: Vec<_> = interface.params.iter().filter(|p| !p.positional() && p.help.is_some()).collect();
    if !options.is_empty() {
        eprintln!("options:");
        for param in options {
            let mut label = param.flags.join(", ");
            if param.nargs != Nargs::Zero {
                label.push(' ');
                label.push_str(param.metavar.unwrap_or(param.dest));
            }
            describe(label, param.help);
        }
        eprintln!();
    }
    eprintln!("generic options:");
    if compact {
        eprintln!("  [see usage; show descriptions with -h]");
        return;
    }
    for (flags, text) in GENERIC_HELP {
        if (flags.starts_with("-R") && !interface.reversible) || (flags.starts_with("-F") && !interface.handles) {
            continue;
        }
        describe(flags.to_string(), Some(text));
    }
}

fn main() -> ExitCode {
    let mut argv: Vec<String> = std::env::args().collect();
    let program = std::path::Path::new(&argv.remove(0))
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("rf")
        .to_string();
    let name = match unit_from_program(&program) {
        Some(name) if program != "rf" => name,
        _ => {
            if argv.is_empty() {
                return usage();
            }
            argv.remove(0)
        }
    };
    if name == "--list" {
        list();
        return ExitCode::SUCCESS;
    }
    if name == "--install" {
        let Some(directory) = argv.first() else { return usage() };
        return install(directory, argv.get(1).map(String::as_str).unwrap_or(""));
    }
    let Some(interface) = unit::interface(&name) else {
        eprintln!("rf: no unit is named {}", name);
        return ExitCode::from(2);
    };
    let display = interface.name.replace('_', "-");
    let mut instance = match Instance::assemble(&name, &argv) {
        Ok(instance) => instance,
        Err(Error::NotImplemented(what)) => {
            eprintln!("{}: not implemented in rustfinery yet: {}", display, what);
            return ExitCode::from(3);
        }
        Err(error) => {
            // Help has to work for units that exist but are not implemented, and for command
            // lines that are otherwise incomplete.
            if let Ok(parsed) = rustfinery::args::parse::parse(interface, &argv) {
                if let Some(compact) = parsed.generic.help {
                    help(interface, compact);
                    return ExitCode::SUCCESS;
                }
            }
            eprintln!("{}: {}", display, error);
            return ExitCode::from(2);
        }
    };
    if let Some(compact) = instance.args().generic.help {
        help(interface, compact);
        return ExitCode::SUCCESS;
    }
    instance.attach();

    let mut input = Vec::new();
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        if let Err(error) = stdin.lock().read_to_end(&mut input) {
            eprintln!("{}: failed to read input: {}", display, error);
            return ExitCode::from(1);
        }
    }
    let output = match frame::run(instance, wire::read(input)).and_then(|stream| stream.collect()) {
        Ok(output) => output,
        Err(error) => {
            eprintln!("{}: {}", display, error);
            return ExitCode::from(1);
        }
    };
    let stdout = std::io::stdout();
    let terminal = stdout.is_terminal();
    let mut bytes = match wire::write(&output) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("{}: {}", display, error);
            return ExitCode::from(1);
        }
    };
    if terminal && output.depth.is_none() && output.framebreak && !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    let mut lock = stdout.lock();
    if lock.write_all(&bytes).and_then(|_| lock.flush()).is_err() {
        // The reader closed the pipe; that is not an error of this unit.
        return ExitCode::SUCCESS;
    }
    ExitCode::SUCCESS
}
