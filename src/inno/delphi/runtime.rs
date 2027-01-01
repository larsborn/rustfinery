//! Port of `refinery.lib.inno.delphi.runtime`: the state that Delphi's run-time library keeps for
//! a process, and what Delphi's compiled code does on the platform that it was built for.
//!
//! The abstract class `Runtime` with its subclasses `Win32` and `Win64` is one struct here,
//! made by [`Runtime::win32`] or [`Runtime::win64`]; the methods branch on the platform. The
//! control word is only changed through [`Runtime::set_control_word`]: on Win32 the unit of
//! compiled code, the unit of the library and the control word are one x87 in Python, so the
//! setter updates `fpu` and `library.unit` together.

use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{ToPrimitive, Zero};

use super::errors::{DResult, DelphiError};
use super::fraction::Fraction;
use super::numbers::{FormatSettings, Library, EXPONENT_LIMIT};
use super::x87::{self, Format, Real, FPU, WIN64_CONTROL_WORD};

/// The platforms that Delphi compiles Inno Setup for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Platform {
    Win32 = 32,
    Win64 = 64,
}

/// The arithmetic of Delphi's compiled code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operation {
    Add,
    Subtract,
    Multiply,
    Divide,
}

impl Operation {
    pub fn value(self) -> &'static str {
        match self {
            Operation::Add => "+",
            Operation::Subtract => "-",
            Operation::Multiply => "*",
            Operation::Divide => "/",
        }
    }
}

/// A Currency as its integer number of units of 1/10000.
pub fn units(value: &Fraction) -> BigInt {
    value.numerator() * (BigInt::from(10000).div_floor(value.denominator()))
}

/// Divides as Delphi's `div` and `mod` do: the quotient is truncated toward zero, and the
/// remainder has the sign of the dividend.
pub fn truncated_division(a: i128, b: i128) -> DResult<(i128, i128)> {
    if b == 0 {
        return Err(DelphiError::EDivByZero);
    }
    let mut quotient = (a.unsigned_abs() / b.unsigned_abs()) as i128;
    if (a < 0) != (b < 0) {
        quotient = -quotient;
    }
    Ok((quotient, a - quotient * b))
}

fn signed64(value: &BigInt) -> BigInt {
    let mask = (BigInt::from(1) << 64) - 1;
    let v = value & mask;
    if v >= (BigInt::from(1) << 63) {
        v - (BigInt::from(1) << 64)
    } else {
        v
    }
}

fn in_int64(value: &BigInt) -> bool {
    value.to_i64().is_some()
}

/// The right operand of `currency_arithmetic`: `Fraction | int | Real`.
#[derive(Clone, Debug, PartialEq)]
pub enum CurrencyOperand {
    Currency(Fraction),
    Integer(BigInt),
    Real(Real),
}

/// The regional settings, the control word that a script reads and writes, the unit that
/// compiled code computes floats with (`fpu`), and the routines that convert floats to text and
/// back (`library`).
#[derive(Clone, Debug, PartialEq)]
pub struct Runtime {
    pub settings: FormatSettings,
    pub platform: Platform,
    /// The unit that compiled code computes floats with: the x87 on Win32, SSE on Win64.
    pub fpu: FPU,
    pub library: Library,
    control: FPU,
}

impl Runtime {
    /// Delphi's 32-bit code: the x87 computes under the control word of the script, and the
    /// library computes on the same x87.
    pub fn win32(settings: FormatSettings, control_word: u32) -> Runtime {
        let fpu = FPU::new(control_word);
        Runtime {
            settings,
            platform: Platform::Win32,
            control: fpu.clone(),
            library: Library {
                unit: fpu.clone(),
                digits: 18,
                table_end: 15,
                exponent_limit: Some(EXPONENT_LIMIT),
                minimum_power_is_infinite: false,
            },
            fpu,
        }
    }

    /// Delphi's 64-bit code: SSE computes every float as a Double; the library computes as an
    /// x87 with the control word of 64-bit code, whatever the script sets.
    pub fn win64(settings: FormatSettings) -> Runtime {
        Runtime {
            settings,
            platform: Platform::Win64,
            control: FPU::new(WIN64_CONTROL_WORD),
            fpu: FPU::sse(),
            library: Library {
                unit: FPU::new(WIN64_CONTROL_WORD),
                digits: 17,
                table_end: 8,
                exponent_limit: None,
                minimum_power_is_infinite: true,
            },
        }
    }

    pub fn pointer_size(&self) -> usize {
        match self.platform {
            Platform::Win32 => 4,
            Platform::Win64 => 8,
        }
    }

    pub fn variant_size(&self) -> usize {
        match self.platform {
            Platform::Win32 => 16,
            Platform::Win64 => 24,
        }
    }

    pub fn extended_size(&self) -> usize {
        match self.platform {
            Platform::Win32 => 10,
            Platform::Win64 => 8,
        }
    }

    /// Whether Windows reads a number without exponent beyond the range of a Double from a
    /// string as an infinity instead of failing to convert it.
    pub fn parses_long_digits_as_infinity(&self) -> bool {
        self.platform == Platform::Win64
    }

    /// The control word that `Get8087CW` reads and `Set8087CW` writes.
    pub fn control_word(&self) -> u32 {
        match self.platform {
            Platform::Win32 => self.fpu.control(),
            Platform::Win64 => self.control.control(),
        }
    }

    pub fn set_control_word(&mut self, value: u32) {
        match self.platform {
            Platform::Win32 => {
                self.fpu.set_control(value);
                self.library.unit.set_control(value);
                self.control.set_control(value);
            }
            Platform::Win64 => self.control.set_control(value),
        }
    }

    /// Computes with two floats and stores the result into a variable of the given format.
    pub fn real_arithmetic(&self, op: Operation, a: &Real, b: &Real, fmt: Format) -> DResult<Real> {
        let fpu = &self.fpu;
        let result = match op {
            Operation::Add => fpu.add(a, b)?,
            Operation::Subtract => fpu.subtract(a, b)?,
            Operation::Multiply => fpu.multiply(a, b)?,
            Operation::Divide => fpu.divide(a, b)?,
        };
        fpu.store(&result, fmt)
    }

    /// Converts a float to a Currency: the value times 10000, rounded as a result, and then to an
    /// integer as the unit rounds.
    pub fn currency(&self, value: &Real) -> DResult<Fraction> {
        let fpu = &self.fpu;
        let scaled = fpu.multiply(value, &Real::Float(10000.0))?;
        Ok(Fraction::new(fpu.integer(&scaled, None)?, 10000))
    }

    /// Converts a Currency to a float: its units of 1/10000 divided by 10000.
    pub fn currency_to_real(&self, value: &Fraction) -> DResult<Real> {
        self.fpu.divide(&self.fpu.load(units(value)), &Real::Float(10000.0))
    }

    fn x87_currency_arithmetic(&self, op: Operation, a: &Fraction, b: &CurrencyOperand) -> DResult<Fraction> {
        let fpu = &self.fpu;
        let ten_thousand = Real::Float(10000.0);
        let left = fpu.load(units(a));
        let result = match b {
            CurrencyOperand::Currency(b) => {
                let right = fpu.load(units(b));
                match op {
                    Operation::Multiply => fpu.divide(&fpu.multiply(&left, &right)?, &ten_thousand)?,
                    Operation::Divide => fpu.multiply(&fpu.divide(&left, &right)?, &ten_thousand)?,
                    _ => self.real_arithmetic(op, &left, &right, Format::Extended)?,
                }
            }
            _ if matches!(op, Operation::Add | Operation::Subtract) => {
                let right = match b {
                    CurrencyOperand::Integer(i) => fpu.load(i * 10000),
                    CurrencyOperand::Real(r) => fpu.multiply(r, &ten_thousand)?,
                    CurrencyOperand::Currency(_) => unreachable!(),
                };
                self.real_arithmetic(op, &left, &right, Format::Extended)?
            }
            CurrencyOperand::Integer(i) => self.real_arithmetic(op, &left, &fpu.load(i.clone()), Format::Extended)?,
            CurrencyOperand::Real(r) => self.real_arithmetic(op, &left, r, Format::Extended)?,
        };
        Ok(Fraction::new(fpu.integer(&result, None)?, 10000))
    }

    /// Computes with a Currency and a Currency, an integer, or a float, and stores the result as
    /// a Currency.
    pub fn currency_arithmetic(&self, op: Operation, a: &Fraction, b: &CurrencyOperand) -> DResult<Fraction> {
        if self.platform == Platform::Win32 {
            return self.x87_currency_arithmetic(op, a, b);
        }
        let right = match b {
            CurrencyOperand::Currency(f) => units(f),
            CurrencyOperand::Integer(i) if matches!(op, Operation::Add | Operation::Subtract) => i * 10000,
            _ => return self.x87_currency_arithmetic(op, a, b),
        };
        let left = units(a);
        match op {
            Operation::Add => Ok(Fraction::new(signed64(&(left + right)), 10000)),
            Operation::Subtract => Ok(Fraction::new(signed64(&(left - right)), 10000)),
            Operation::Multiply => {
                let result = Fraction::new(left * right, 10000).round();
                if !in_int64(&result) {
                    return Err(DelphiError::EIntOverflow);
                }
                Ok(Fraction::new(result, 10000))
            }
            Operation::Divide => {
                if right.is_zero() {
                    return Err(DelphiError::EZeroDivide);
                }
                let result = Fraction::new(left * 10000, right).round();
                if !in_int64(&result) {
                    return Err(DelphiError::Undefined(
                        "64-bit Delphi divides two Currency values whose quotient is out of range in a way that is not modelled."
                            .into(),
                    ));
                }
                Ok(Fraction::new(result, 10000))
            }
        }
    }

    /// Converts an integer to a Currency.
    pub fn currency_of_integer(&self, value: &BigInt) -> DResult<Fraction> {
        match self.platform {
            Platform::Win32 => self.currency(&self.fpu.load(value.clone())),
            Platform::Win64 => Ok(Fraction::new(signed64(&(value * 10000)), 10000)),
        }
    }

    /// Converts the float of a Variant to a Currency; the caller checks the range.
    pub fn variant_currency(&self, value: &Real) -> DResult<Fraction> {
        match self.platform {
            Platform::Win32 => self.currency(value),
            Platform::Win64 => {
                let fpu = x87::nearest();
                let scaled = fpu.multiply(value, &Real::Float(10000.0))?;
                Ok(Fraction::new(fpu.integer(&scaled, None)?, 10000))
            }
        }
    }

    /// Divides a float by a Currency and stores the result into a variable of the given format.
    pub fn real_divided_by_currency(&self, a: &Real, b: &Fraction, fmt: Format) -> DResult<Real> {
        let fpu = &self.fpu;
        let ten_thousand = Real::Float(10000.0);
        let result = match self.platform {
            Platform::Win32 => fpu.divide(&fpu.multiply(a, &ten_thousand)?, &fpu.load(units(b)))?,
            Platform::Win64 => fpu.multiply(&fpu.divide(a, &fpu.load(units(b)))?, &ten_thousand)?,
        };
        fpu.store(&result, fmt)
    }

    /// Raises the error of a division by a Currency of zero, if the platform raises one.
    pub fn check_currency_divisor(&self, b: &Fraction) -> DResult<()> {
        if self.platform == Platform::Win64 && b.is_zero() {
            return Err(DelphiError::EZeroDivide);
        }
        Ok(())
    }

    /// The quotient and the remainder of Int64 operands, truncated toward zero. On Win32 the
    /// smallest Int64 divided by -1 gives 2**63 (unwrapped, as in Python); on Win64 it overflows.
    pub fn int64_division(&self, a: i128, b: i128) -> DResult<(i128, i128)> {
        if self.platform == Platform::Win64 && a == i64::MIN as i128 && b == -1 {
            return Err(DelphiError::EIntOverflow);
        }
        truncated_division(a, b)
    }
}
