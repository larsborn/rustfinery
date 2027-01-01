//! Port of `commands.py`: the command registry with the severity classes.

/// `XlmSeverity`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum XlmSeverity {
    Jump,
    Normal,
    Important,
}

impl XlmSeverity {
    pub fn value(self) -> i64 {
        match self {
            XlmSeverity::Jump => 0,
            XlmSeverity::Normal => 1,
            XlmSeverity::Important => 2,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            XlmSeverity::Jump => "JUMP",
            XlmSeverity::Normal => "NORMAL",
            XlmSeverity::Important => "IMPORTANT",
        }
    }
}

const JUMP_COMMANDS: &[&str] = &["GOTO", "RUN"];

const IMPORTANT_COMMANDS: &[&str] =
    &["CALL", "EXEC", "FOPEN", "FWRITE", "FREAD", "REGISTER", "IF", "WHILE", "HALT", "CLOSE", "NEXT"];

/// `_COMMAND_NAMES`.
pub const COMMAND_NAMES: &[&str] = &[
    "ABS", "ABSREF", "ACTIVE.CELL", "ADDRESS", "AND", "APP.MAXIMIZE", "CALL", "CHAR", "CLOSE", "CODE",
    "CONCATENATE", "COUNT", "COUNTA", "DAY", "DEFINE.NAME", "DIRECTORY", "ELSE", "ELSE.IF", "END.IF", "ERROR",
    "EXEC", "FACT", "FILES", "FILE.DELETE", "FOR.CELL", "FORMULA", "FORMULA.ARRAY", "FORMULA.FILL", "FOPEN",
    "FREAD", "FSIZE", "FWRITE", "FWRITELN", "GET.CELL", "GET.DOCUMENT", "GET.WINDOW", "GET.WORKSPACE", "GOTO",
    "HALT", "HLOOKUP", "IF", "INDEX", "INDIRECT", "INT", "ISERROR", "ISNUMBER", "Kernel32.RtlCopyMemory",
    "Kernel32.VirtualAlloc", "Kernel32.WriteProcessMemory", "LEN", "MAX", "MID", "MIN", "MOD", "NEXT", "NOT",
    "NOW", "OFFSET", "ON.TIME", "OR", "PRODUCT", "QUOTIENT", "RAND", "RANDBETWEEN", "REGISTER", "REGISTER.ID",
    "RETURN", "ROUND", "ROUNDUP", "ROWS", "RUN", "SEARCH", "SELECT", "SET.NAME", "SET.VALUE", "SQRT", "SUM",
    "SUMPRODUCT", "SUMXMY2", "T", "TEXT", "TRUNC", "VALUE", "WHILE", "WORKBOOK.HIDE", "_xlfn.ARABIC",
];

/// `PURE_COMMANDS`.
pub const PURE_COMMANDS: &[&str] = &[
    "ABS", "ABSREF", "ADDRESS", "AND", "CHAR", "CODE", "CONCATENATE", "COUNT", "COUNTA", "FACT", "HLOOKUP",
    "INDEX", "INDIRECT", "INT", "ISNUMBER", "LEN", "MAX", "MID", "MIN", "MOD", "NOT", "OR", "PRODUCT",
    "QUOTIENT", "ROUND", "ROUNDUP", "ROWS", "SEARCH", "SQRT", "SUM", "SUMPRODUCT", "SUMXMY2", "T", "TEXT",
    "TRUNC", "VALUE", "_xlfn.ARABIC",
];

/// Whether the registry knows the command (`name in XLM_COMMANDS`).
pub fn is_command(name: &str) -> bool {
    COMMAND_NAMES.contains(&name)
}

/// `severity`.
pub fn severity(name: &str) -> XlmSeverity {
    if !is_command(name) {
        return XlmSeverity::Normal;
    }
    if JUMP_COMMANDS.contains(&name) {
        XlmSeverity::Jump
    } else if IMPORTANT_COMMANDS.contains(&name) {
        XlmSeverity::Important
    } else {
        XlmSeverity::Normal
    }
}

/// `XlmCellWrite`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XlmCellWrite {
    pub source: usize,
    pub destination: usize,
    pub installs: bool,
}

/// `CELL_WRITERS`.
pub fn cell_writer(name: &str) -> Option<XlmCellWrite> {
    match name {
        "FORMULA" | "FORMULA.ARRAY" | "FORMULA.FILL" => Some(XlmCellWrite { source: 0, destination: 1, installs: true }),
        "SET.VALUE" => Some(XlmCellWrite { source: 1, destination: 0, installs: false }),
        _ => None,
    }
}
