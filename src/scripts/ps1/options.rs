//! Caller-supplied options controlling PowerShell deobfuscation: a port of
//! `refinery.lib.scripts.ps1.options`.
//!
//! - [`DeobfuscationOptions`] (`Ps1DeobfuscationOptions`): `preserve_bare_output`, `trust_eval`,
//!   `preserve_environment`, all `false` by default.
//! - [`bare_output_is_preserved`], [`eval_is_trusted`], [`environment_is_preserved`] take the
//!   options as the pipeline hands them on (`Option<&dyn Any>`, the `options` of a
//!   `TransformerState` or a `Run`): anything that is not a [`DeobfuscationOptions`] answers
//!   `false`, as `isinstance` does in the reference. The `*_of` variants take
//!   `Option<&DeobfuscationOptions>` directly.

use std::any::Any;
use std::rc::Rc;

/// `Ps1DeobfuscationOptions` (a frozen dataclass); see the reference for what each option means.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeobfuscationOptions {
    pub preserve_bare_output: bool,
    pub trust_eval: bool,
    pub preserve_environment: bool,
}

impl DeobfuscationOptions {
    /// The options as the pipeline carries them (`Run::options`).
    pub fn shared(self) -> Rc<dyn Any> {
        Rc::new(self)
    }
}

fn downcast(options: Option<&dyn Any>) -> Option<&DeobfuscationOptions> {
    options.and_then(|o| o.downcast_ref::<DeobfuscationOptions>())
}

/// `bare_output_is_preserved(options)`.
pub fn bare_output_is_preserved(options: Option<&dyn Any>) -> bool {
    downcast(options).is_some_and(|o| o.preserve_bare_output)
}

/// `eval_is_trusted(options)`.
pub fn eval_is_trusted(options: Option<&dyn Any>) -> bool {
    downcast(options).is_some_and(|o| o.trust_eval)
}

/// `environment_is_preserved(options)`.
pub fn environment_is_preserved(options: Option<&dyn Any>) -> bool {
    downcast(options).is_some_and(|o| o.preserve_environment)
}

/// [`bare_output_is_preserved`] for typed options.
pub fn bare_output_is_preserved_of(options: Option<&DeobfuscationOptions>) -> bool {
    options.is_some_and(|o| o.preserve_bare_output)
}

/// [`eval_is_trusted`] for typed options.
pub fn eval_is_trusted_of(options: Option<&DeobfuscationOptions>) -> bool {
    options.is_some_and(|o| o.trust_eval)
}

/// [`environment_is_preserved`] for typed options.
pub fn environment_is_preserved_of(options: Option<&DeobfuscationOptions>) -> bool {
    options.is_some_and(|o| o.preserve_environment)
}
