//! Pipelines: several units applied one after the other.

use crate::error::{Error, Result};
use crate::frame::{self, Feed, Stream};
use crate::unit::Instance;

pub struct Pipeline {
    pub units: Vec<Instance>,
}

impl Pipeline {
    /// Builds a pipeline from one command line per unit: the unit name and its arguments.
    pub fn from_stages<S: AsRef<str>>(stages: &[Vec<S>]) -> Result<Pipeline> {
        let mut units = Vec::with_capacity(stages.len());
        for stage in stages {
            let (name, argv) = stage.split_first().ok_or_else(|| Error::Usage("empty command in pipeline".into()))?;
            units.push(Instance::assemble(name.as_ref(), argv)?);
        }
        Ok(Pipeline { units })
    }

    /// Parses a pipeline as it is written on a command line, with `|` between units.
    pub fn parse(commandline: &str) -> Result<Pipeline> {
        let mut stages = split_stages(commandline)?;
        if stages.is_empty() {
            stages.push(vec!["nop".to_string()]);
        }
        for stage in stages.iter_mut() {
            let name = std::path::Path::new(&stage[0])
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&stage[0])
                .to_string();
            stage[0] = name;
        }
        Pipeline::from_stages(&stages)
    }

    /// Connects the units to the given input; the result is computed as it is read.
    pub fn stream(self, input: Stream) -> Result<Stream> {
        let mut stream = input;
        for unit in self.units {
            stream = frame::run(unit, stream)?;
        }
        Ok(stream)
    }

    /// Runs the pipeline on the given input, which may be serialized frame data.
    pub fn run(self, input: &[u8]) -> Result<Feed> {
        self.stream(crate::wire::read(input.to_vec()))?.collect()
    }
}

/// Splits a command line into the argument lists of its stages: shell tokens, separated by
/// every `|` that is neither quoted nor escaped.
pub fn split_stages(commandline: &str) -> Result<Vec<Vec<String>>> {
    let mut stages: Vec<Vec<String>> = Vec::new();
    let mut command: Vec<String> = Vec::new();
    for token in shell_split_chars(commandline)? {
        // A `|` splits the command line only where it is neither quoted nor escaped.
        let mut part = String::new();
        let mut has_part = false;
        for (c, quoted) in token {
            let Some(c) = c else {
                has_part = true;
                continue;
            };
            if c == '|' && !quoted {
                if has_part {
                    command.push(std::mem::take(&mut part));
                }
                has_part = false;
                if !command.is_empty() {
                    stages.push(std::mem::take(&mut command));
                }
            } else {
                part.push(c);
                has_part = true;
            }
        }
        if has_part {
            command.push(part);
        }
    }
    if !command.is_empty() {
        stages.push(command);
    }
    Ok(stages)
}

/// Splits a command line like a POSIX shell does. Each token is returned with a flag that
/// tells whether any part of it was quoted or escaped.
pub fn shell_split(commandline: &str) -> Result<Vec<(String, bool)>> {
    Ok(shell_split_chars(commandline)?
        .into_iter()
        .map(|token| (token.iter().filter_map(|(c, _)| *c).collect(), token.iter().any(|(_, q)| *q)))
        .collect())
}

/// Splits a command line like a POSIX shell does; each character of a token carries whether it
/// was quoted or escaped.
fn shell_split_chars(commandline: &str) -> Result<Vec<Vec<(Option<char>, bool)>>> {
    let mut tokens = Vec::new();
    let mut current: Vec<(Option<char>, bool)> = Vec::new();
    let mut active = false;
    let mut chars = commandline.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if active {
                    tokens.push(std::mem::take(&mut current));
                    active = false;
                }
            }
            '\'' => {
                active = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => current.push((Some(c), true)),
                        None => return Err(Error::Usage("No closing quotation".into())),
                    }
                }
            }
            '"' => {
                active = true;
                current.push((None, true));
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(c) if c == '"' || c == '\\' => current.push((Some(c), true)),
                            Some(c) => {
                                current.push((Some('\\'), true));
                                current.push((Some(c), true));
                            }
                            None => return Err(Error::Usage("No closing quotation".into())),
                        },
                        Some(c) => current.push((Some(c), true)),
                        None => return Err(Error::Usage("No closing quotation".into())),
                    }
                }
            }
            '\\' => {
                active = true;
                match chars.next() {
                    Some(c) => current.push((Some(c), true)),
                    None => return Err(Error::Usage("No escaped character".into())),
                }
            }
            c => {
                active = true;
                current.push((Some(c), false));
            }
        }
    }
    if active {
        tokens.push(current);
    }
    Ok(tokens)
}
