//! Token types: the hierarchy of `pygments.token`, interned.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// A token type such as `Token.Name.Builtin`. The root `Token` has the empty path.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TokenType(u32);

struct Interner {
    names: Vec<String>,
    parents: Vec<Option<TokenType>>,
    ids: HashMap<String, u32>,
}

fn interner() -> &'static Mutex<Interner> {
    static INTERNER: OnceLock<Mutex<Interner>> = OnceLock::new();
    INTERNER.get_or_init(|| {
        let mut ids = HashMap::new();
        ids.insert(String::new(), 0);
        Mutex::new(Interner { names: vec![String::new()], parents: vec![None], ids })
    })
}

impl TokenType {
    /// The root token type `Token`.
    pub const ROOT: TokenType = TokenType(0);

    /// The token type with the given dotted path below `Token`, like `Name.Builtin`. A leading
    /// `Token.` is accepted and ignored.
    pub fn new(path: &str) -> TokenType {
        let path = path.strip_prefix("Token.").unwrap_or(if path == "Token" { "" } else { path });
        let mut guard = interner().lock().unwrap();
        intern(&mut guard, path)
    }

    /// The dotted path below `Token`.
    pub fn path(self) -> String {
        interner().lock().unwrap().names[self.0 as usize].clone()
    }

    /// `str(tokentype)`, like `Token.Name.Builtin`.
    pub fn repr(self) -> String {
        let path = self.path();
        if path.is_empty() {
            "Token".to_string()
        } else {
            format!("Token.{}", path)
        }
    }

    /// The parent token type; `None` for the root.
    pub fn parent(self) -> Option<TokenType> {
        interner().lock().unwrap().parents[self.0 as usize]
    }

    /// Whether this is the root `Token`, which is false in Python.
    pub fn is_root(self) -> bool {
        self.0 == 0
    }

    /// `ttype in other`: whether this type is `other` or below it.
    pub fn is_in(self, other: TokenType) -> bool {
        let mut t = Some(self);
        while let Some(x) = t {
            if x == other {
                return true;
            }
            t = x.parent();
        }
        false
    }

    /// A subtype, like `Name.subtype("Builtin")`.
    pub fn child(self, name: &str) -> TokenType {
        let path = self.path();
        if path.is_empty() {
            TokenType::new(name)
        } else {
            TokenType::new(&format!("{}.{}", path, name))
        }
    }
}

fn intern(i: &mut Interner, path: &str) -> TokenType {
    if let Some(id) = i.ids.get(path) {
        return TokenType(*id);
    }
    let parent = match path.rfind('.') {
        Some(k) => intern(i, &path[..k]),
        None => TokenType::ROOT,
    };
    let id = i.names.len() as u32;
    i.names.push(path.to_string());
    i.parents.push(Some(parent));
    i.ids.insert(path.to_string(), id);
    TokenType(id)
}

impl std::fmt::Debug for TokenType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.repr())
    }
}

macro_rules! token_fns {
    ($($name:ident => $path:expr,)*) => {
        $(
            #[allow(non_snake_case)]
            pub fn $name() -> TokenType {
                static T: OnceLock<TokenType> = OnceLock::new();
                *T.get_or_init(|| TokenType::new($path))
            }
        )*
    };
}

/// Shorthands for the standard token types, named as in `pygments.token`.
pub mod t {
    use super::*;
    token_fns! {
        Text => "Text",
        Whitespace => "Text.Whitespace",
        Error => "Error",
        Other => "Other",
        Keyword => "Keyword",
        KeywordConstant => "Keyword.Constant",
        KeywordDeclaration => "Keyword.Declaration",
        KeywordNamespace => "Keyword.Namespace",
        KeywordPseudo => "Keyword.Pseudo",
        KeywordReserved => "Keyword.Reserved",
        KeywordType => "Keyword.Type",
        Name => "Name",
        NameAttribute => "Name.Attribute",
        NameBuiltin => "Name.Builtin",
        NameBuiltinPseudo => "Name.Builtin.Pseudo",
        NameClass => "Name.Class",
        NameConstant => "Name.Constant",
        NameDecorator => "Name.Decorator",
        NameEntity => "Name.Entity",
        NameException => "Name.Exception",
        NameFunction => "Name.Function",
        NameLabel => "Name.Label",
        NameNamespace => "Name.Namespace",
        NameOther => "Name.Other",
        NameTag => "Name.Tag",
        NameVariable => "Name.Variable",
        NameVariableClass => "Name.Variable.Class",
        NameVariableGlobal => "Name.Variable.Global",
        NameVariableInstance => "Name.Variable.Instance",
        Literal => "Literal",
        String => "Literal.String",
        StringDouble => "Literal.String.Double",
        StringEscape => "Literal.String.Escape",
        StringSingle => "Literal.String.Single",
        StringOther => "Literal.String.Other",
        Number => "Literal.Number",
        NumberFloat => "Literal.Number.Float",
        NumberHex => "Literal.Number.Hex",
        NumberInteger => "Literal.Number.Integer",
        Operator => "Operator",
        OperatorWord => "Operator.Word",
        Punctuation => "Punctuation",
        Comment => "Comment",
        CommentMultiline => "Comment.Multiline",
        CommentPreproc => "Comment.Preproc",
        CommentSingle => "Comment.Single",
        CommentSpecial => "Comment.Special",
        Generic => "Generic",
        GenericError => "Generic.Error",
        GenericHeading => "Generic.Heading",
        GenericOutput => "Generic.Output",
        GenericPrompt => "Generic.Prompt",
        GenericStrong => "Generic.Strong",
        GenericTraceback => "Generic.Traceback",
    }
}
