//! The PowerShell value domain: a port of `refinery.lib.scripts.ps1.analysis.values`.
//!
//! What a PowerShell expression evaluates to and what .NET type that value carries. All public
//! names are flat here (`values::read`, `values::Fact`, ...) whatever file they live in; Python
//! names are kept (`Ps1Fact` is [`Fact`], `Ps1Outcome` [`Outcome`], `Ps1Throws` [`Throws`]),
//! private helpers keep their name without the underscore (`_numeral` is [`numeral`]).
//!
//! # Elements (`fact.rs`)
//!
//! - [`Fact`]: `Unknown` (`UNKNOWN`), `Null` (`NULL`), `Typed(TypeName)` (`Ps1Typed`),
//!   `Constant(Rc<Constant>)` (`Ps1Constant`: `ty` + [`Payload`]), `Array(ArrayRef)` (`Ps1Array`,
//!   an array with identity: `Rc<RefCell<ArrayData>>`, equality is identity). Equality and hashing
//!   are the reference's (`Decimal` payloads by their tuple, a `Double` zero by its sign).
//!   Constructors: [`Fact::constant`], [`Fact::int`], [`Fact::string`], [`Fact::char`],
//!   [`Fact::boolean`], [`Fact::double`], [`Fact::decimal`], [`Fact::tuple`]; `repr()`.
//! - [`Payload`]: `Int(BigInt)`, `Float(f64)`, `Decimal(decimal::Decimal)`, `Str(String)`,
//!   `Bool(bool)`, `Tuple(Vec<Fact>)`.
//! - [`Outcome`] `{ throws, value }` with `may_throw()`, `certainly_throws()`, `is_nothing()`;
//!   [`NOTHING()`] is `Ps1Outcome(MAYBE, UNKNOWN)`. [`Throws`]: `NEVER`, `MAYBE`, `ALWAYS`;
//!   [`throw_join`]`(&[..])`, [`demoted_throw`], [`throws_from_cell`].
//! - [`ValueSettings`] `{ max_size, separator }` (`Ps1ValueSettings`), [`DEFAULT_SETTINGS`].
//! - The types the domain names, as `LazyLock<TypeName>` statics: [`STRING`], [`INT32`],
//!   [`OBJECT_ARRAY`], [`CHAR_ARRAY`], [`BYTE_ARRAY`], [`BYTE`], [`BOOLEAN`], [`CHAR`],
//!   [`DECIMAL`], [`DOUBLE`], [`INT16`], [`INT64`], [`SBYTE`], [`UINT16`], [`UINT32`],
//!   [`UINT64`], [`VOID`], [`ACTION_PREFERENCE`], [`CONFIRM_IMPACT`]; [`is_foldable_enum`],
//!   [`integer_range`] (`_INTEGER_RANGE.get`), [`integer_widths`], [`is_integer_type`].
//! - Readers: [`type_of`], [`has_type`], [`array_element`], [`elements_of`] (`_elements`),
//!   [`is_array`], [`is_value`], [`frozen`], [`integer_of`], [`integer_of_digits`],
//!   [`ordinal_of`], [`integer_at`], [`pattern_at`], [`text_of`] / [`text_ref`], [`char_fact`],
//!   [`collection_fact`], [`convert_signed`] / [`convert_pattern`] (`CONVERT_SIGNED.match`,
//!   `CONVERT_PATTERN[base].match`).
//!
//! # Steps
//!
//! - `read.rs`: [`read`]`(tree, node)`, [`read_operand`], [`survives_being_written`],
//!   [`fact_of`]`(&PyValue)`, [`collect_facts`], [`collect_integers`], [`collect_texts`],
//!   [`collect_byte_array`], [`unwrap_to_array_literal`].
//! - `convert.rs`: [`convert`]`(fact, target)` / [`convert_with`]`(.., settings)`,
//!   [`convert_by_the_grid`], [`convert_as`], [`truth_of`], [`coerced_text`],
//!   [`invariant_text`], [`type_test`], [`sort_key`] (a [`decimal::Number`]), [`cast_names`],
//!   the grid readers [`grid_type`], [`spans`], [`cell_value`].
//! - `apply.rs`: [`apply`]`(op, left, right)` / [`apply_with`]`(.., settings)`,
//!   [`apply_by_the_grid`], [`apply_unary`], [`switch_matches`], [`comparison`] /
//!   [`is_comparison_operator`] / [`comparison_operators`] (`COMPARISON_OPERATORS`).
//! - `evaluate.rs`: [`evaluate`]`(tree, node)` / [`evaluate_with`]`(tree, node,
//!   type_of_variable, calls)`, [`VariableTyping`] (`Ps1VariableTyping`: `&dyn Fn(&Ps1Tree,
//!   NodeId) -> Option<TypeName>`), the trait [`Calls`] (`Ps1Calls`), [`is_truthy`],
//!   [`certainly_throws`], [`statement_certainly_throws`], [`is_fault_free`],
//!   [`point_is_fault_free`], [`folded_binary`]`(&mut tree, ..)`, [`folded_increment`].
//! - `types.rs`: [`resolve_expression_type`], [`resolve_type_floor`], [`member_owner_floor`],
//!   [`non_null_type`], [`is_pipeline_variable`]; `candidates.rs`: [`candidate_types`]`(tree,
//!   expr, &WorldReach, ..)` (an `IndexSet<TypeName>`).
//! - `render.rs`: [`render`]`(&mut tree, fact) -> Option<NodeId>`, [`null_expression`],
//!   [`make_string_literal`].
//! - `kernel.rs` (the arithmetic without grid or tree): [`numeral`], [`coerced_numeral`],
//!   [`held`], [`expanded`], [`decimal_quotient`], [`from_string`], [`rendered`],
//!   [`double_text`], [`numeric_pair`], [`promotion`], [`promoted`], [`stamped`], [`Num`]
//!   (`_Number`), [`Throw`] (`_Throws`).
//! - `decimal.rs`: the subset of Python's `decimal.Decimal` the domain uses, exact to CPython.
//!
//! # Deviations from the reference
//!
//! - Every function that reads the tree takes `&Ps1Tree` and a `NodeId`; those that build
//!   nodes (`render`, `folded_binary`, `folded_increment`, `null_expression`,
//!   `make_string_literal`) take `&mut Ps1Tree`.
//! - Where the reference raises inside a value computation (an `IndexError` for a `Decimal` zero
//!   written with more than 29 places, temp/bugs/scripting-ps1.md), the answer is a refusal and
//!   the exception is noted: a caller with the tree polls [`take_raised`] and calls
//!   `tree.fail_with`.
//! - `evaluate` does not keep the reference's per-epoch answer table (a cache that never changes
//!   an answer), and no function here counts frames against the recursion budget.
//! - `Ps1Calls.outcome` is [`Calls::outcome`]` -> Option<Outcome>`: the reference tests its
//!   answer against the constant `NOTHING` by identity, and `None` is that constant.

mod apply;
mod candidates;
mod convert;
pub mod decimal;
mod evaluate;
mod fact;
mod kernel;
mod read;
mod render;
mod types;

pub use apply::*;
pub use candidates::*;
pub use convert::*;
pub use evaluate::*;
pub use fact::*;
pub use kernel::*;
pub use read::*;
pub use render::*;
pub use types::*;
