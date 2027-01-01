//! The units `hl`, `hlg`, `hls` and `hlb`: syntax highlighting with the Pygments port in
//! `pygments`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::pygments::{self, format::Formatter, Lexer};

/// `sys.getrecursionlimit()` of the reference interpreter.
#[cfg(all(feature = "scripting-ps1", feature = "scripting-vba", feature = "scripting-js"))]
const PY_RECURSION_LIMIT: usize = 1000;

/// Frames in use when `hl.process` calls `select_backend` through `guess_language`; calibrated
/// with the oracle on nested parentheses, where PowerShell stops being readable.
#[cfg(all(feature = "scripting-ps1", feature = "scripting-vba", feature = "scripting-js"))]
const GUESS_FRAMES: usize = 9;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Variant {
    #[default]
    Plain,
    Github,
    Solarized,
    Gruvbox,
}

/// The common implementation of the four units.
#[derive(Default)]
struct Highlighter {
    variant: Variant,
    language: Option<String>,
    style: Option<String>,
    github: bool,
    solarized: bool,
    gruvbox: bool,
    dark: bool,
    light: bool,
}

/// `_pygments_name_completion` of `hl.py`.
fn complete(name: &str) -> &str {
    match name {
        "js" => "JavaScript",
        "py" => "Python",
        "vb" | "vba" | "vbs" => "VisualBasic",
        other => other,
    }
}

/// `pathlib.Path(path).suffix` for a Windows path, without the leading dot.
fn suffix(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    let name = match name.find(':') {
        Some(k) if path.len() >= 2 && path.as_bytes()[1] == b':' && !path.contains(['/', '\\']) && k == 1 => &name[2..],
        _ => name,
    };
    let chars: Vec<char> = name.chars().collect();
    match chars.iter().rposition(|c| *c == '.') {
        Some(i) if i > 0 && i < chars.len() - 1 => chars[i + 1..].iter().collect(),
        _ => String::new(),
    }
}

impl Highlighter {
    fn setup(&mut self, args: &Args, positional: &str) -> Result<()> {
        self.language = args.opt_str(positional)?.map(str::to_string);
        self.dark = args.flag("dark");
        self.light = args.flag("light");
        match self.variant {
            Variant::Plain => {
                self.style = args.opt_str("style")?.map(str::to_string);
                self.github = args.flag("github");
                self.solarized = args.flag("solarized");
                self.gruvbox = args.flag("gruvbox");
            }
            Variant::Github => self.github = true,
            Variant::Solarized => self.solarized = true,
            Variant::Gruvbox => self.gruvbox = true,
        }
        if self.dark && self.light {
            return Err(Error::Value("The \"dark\" and \"light\" options cannot simultaneously be set.".into()));
        }
        let styled = self.style.as_deref().is_some_and(|s| !s.is_empty());
        if [self.github, self.solarized, self.gruvbox, styled].iter().filter(|x| **x).count() > 1 {
            return Err(Error::Value("More than one styling option was set.".into()));
        }
        Ok(())
    }

    fn lexer(&self, data: &mut Chunk) -> Result<Lexer> {
        if let Some(language) = self.language.as_deref().filter(|l| !l.is_empty()) {
            return pygments::get_lexer_by_name(complete(language));
        }
        let mut guesses: Vec<String> = Vec::new();
        #[cfg(all(feature = "scripting-ps1", feature = "scripting-vba", feature = "scripting-js"))]
        {
            // The parsers run under the default recursion limit of the interpreter; one that runs
            // out of frames is skipped, as in the reference.
            let budget = crate::scripts::guess::FrameBudget { limit: PY_RECURSION_LIMIT, used: GUESS_FRAMES };
            if let Some(format) = crate::scripts::guess::guess_language_bytes_within(&data.data, budget)? {
                guesses.push(format.to_string());
            }
        }
        #[cfg(not(all(feature = "scripting-ps1", feature = "scripting-vba", feature = "scripting-js")))]
        {
            return Err(Error::NotImplemented(
                "hl needs the features scripting-ps1, scripting-vba and scripting-js to guess the language".into(),
            ));
        }
        #[allow(unreachable_code)]
        {
            if let Some(format) = crate::id::get_text_format(&data.data) {
                guesses.push(format.extension().to_string());
            }
            let ext = data.meta.get("ext", &data.data).map(|v| v.to_py_str()).unwrap_or_else(|| "None".into());
            guesses.push(ext);
            if let Some(path) = data.meta.get("path", &data.data).filter(|p| p.truthy()) {
                guesses.push(suffix(&path.to_py_str()));
            }
            for guess in &guesses {
                if let Ok(lexer) = pygments::get_lexer_by_name(guess) {
                    return Ok(lexer);
                }
            }
            pygments::guess_lexer(&data.data)
        }
    }

    fn formatter(&self) -> Formatter {
        let variant = if self.light { "light" } else { "dark" };
        if self.github {
            Formatter::Terminal256 { style: format!("github-{}", variant) }
        } else if self.solarized {
            Formatter::Terminal256 { style: format!("solarized-{}", variant) }
        } else if self.gruvbox {
            Formatter::Terminal256 { style: format!("gruvbox-{}", variant) }
        } else if self.light {
            Formatter::Terminal { dark: false }
        } else if self.dark {
            Formatter::Terminal { dark: true }
        } else if self.style.as_deref().is_some_and(|s| !s.is_empty()) {
            // hl.py passes the style as `colorscheme`, which Terminal256Formatter ignores; it
            // always uses the default style (temp/bugs/hl.md).
            Formatter::Terminal256 { style: "default".into() }
        } else {
            Formatter::Colorama
        }
    }

    fn process(&self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let lexer = self.lexer(data)?;
        args.log_info(format!("using lexer for {}", pygments::ure::uni::str_lower(lexer.name())));
        let mut result = pygments::highlight(&data.data, &lexer, &self.formatter())?;
        result.push_str(pygments::format::RESET_ALL);
        out.emit(result.into_bytes());
        Ok(())
    }
}

macro_rules! highlighter_unit {
    ($(#[$doc:meta])* $name:ident, $variant:expr, $positional:literal) => {
        $(#[$doc])*
        #[derive(Default)]
        pub struct $name(Highlighter);

        impl Unit for $name {
            fn setup(&mut self, args: &mut Args) -> Result<()> {
                self.0.variant = $variant;
                self.0.setup(args, $positional)
            }

            fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
                self.0.process(data, args, out)
            }
        }
    };
}

highlighter_unit!(
    /// Syntax highlighting with Pygments; outputs ANSI-colored text.
    Hl, Variant::Plain, "language"
);
highlighter_unit!(
    /// Syntax highlighting with Pygments in GitHub styling.
    Hlg, Variant::Github, "lexer"
);
highlighter_unit!(
    /// Syntax highlighting with Pygments in solarized styling.
    Hls, Variant::Solarized, "lexer"
);
highlighter_unit!(
    /// Syntax highlighting with Pygments in gruvbox styling.
    Hlb, Variant::Gruvbox, "lexer"
);
