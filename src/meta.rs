//! Meta variables of a chunk.
//!
//! This is a port of `refinery.lib.meta.LazyMetaOracle`. A variable lives at the frame depth
//! (scope) at which it was set: it is visible in deeper frames and vanishes when its frame
//! closes, at which point a value that it shadowed becomes visible again. The `history` of a
//! variable holds one slot per frame layer to make that possible across units.

use indexmap::IndexMap;
use num_bigint::BigInt;

use crate::error::{Error, Result};
use crate::value::{self, Value};

/// One layer of a variable's history: a value, nothing, or a link to a lower layer that holds
/// the same value.
#[derive(Clone, Debug)]
pub enum Slot {
    Link(usize),
    Val(Option<Value>),
}

pub type History = IndexMap<String, Vec<Slot>>;

/// The names of variables that are computed from the data of a chunk on demand.
pub const DERIVATIONS: &[&str] =
    &["mime", "ext", "magic", "size", "entropy", "ic", "crc32", "sha1", "sha256", "sha512", "md5"];

const COSTLY: &[&str] = &["entropy", "ic"];

pub const INDEX: &str = "index";
pub const TEMPVAL: &str = "_";

#[derive(Clone, Debug, Default)]
pub struct Meta {
    pub current: IndexMap<String, Value>,
    pub updated: IndexMap<String, bool>,
    pub history: History,
    pub rescope: IndexMap<String, usize>,
    pub tempval: IndexMap<String, Value>,
    pub scope: usize,
    pub index: Option<usize>,
}

/// Whether a name can be used for a meta variable: a Python identifier that is not a single
/// uppercase letter, which are reserved.
pub fn is_valid_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else { return false };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    if !chars.all(|c| c.is_alphanumeric() || c == '_') {
        return false;
    }
    if name.chars().count() == 1 && name != TEMPVAL && name.to_uppercase() == name {
        return false;
    }
    true
}

/// Whether a name is reserved for a variable that every chunk has.
pub fn is_derived_name(name: &str) -> bool {
    name == INDEX || DERIVATIONS.contains(&name)
}

fn resolve(stack: &[Slot], mut k: usize) -> Option<Value> {
    loop {
        match &stack[k] {
            Slot::Link(next) => k = *next,
            Slot::Val(v) => return v.clone(),
        }
    }
}

impl Meta {
    pub fn new(scope: usize) -> Meta {
        Meta { scope, ..Meta::default() }
    }

    /// Restores the variables of a chunk from their serialized history.
    pub fn from_seed(scope: usize, seed: History) -> Result<Meta> {
        let mut meta = Meta::new(scope);
        for (key, stack) in &seed {
            if stack.len() != scope {
                return Err(Error::Value(format!(
                    "History item had length {}, but scope was specified as {}.",
                    stack.len(),
                    scope
                )));
            }
            if stack.is_empty() {
                return Err(Error::Value("History item was all None.".into()));
            }
            if let Some(v) = resolve(stack, stack.len() - 1) {
                meta.current.insert(key.clone(), v);
                meta.updated.insert(key.clone(), false);
            }
        }
        meta.history = seed;
        Ok(meta)
    }

    pub fn set(&mut self, key: &str, value: Value) {
        if !is_valid_variable_name(key) || key == TEMPVAL {
            self.tempval.insert(key.to_string(), value);
            return;
        }
        let updated = match self.history.get(key) {
            Some(stack) if !stack.is_empty() => match resolve(stack, stack.len() - 1) {
                Some(old) => !value::equals(&old, &value),
                None => true,
            },
            _ => true,
        };
        self.current.insert(key.to_string(), value);
        self.updated.insert(key.to_string(), updated);
    }

    /// The stored value of a variable; derived variables are not computed here.
    pub fn stored(&self, key: &str) -> Option<&Value> {
        self.current.get(key).or_else(|| self.tempval.get(key))
    }

    /// The value of a variable for the given chunk data, including the variables that are
    /// derived from the data.
    pub fn get(&self, key: &str, data: &[u8]) -> Option<Value> {
        if key == INDEX {
            return Some(match self.index {
                Some(i) => Value::int(i),
                None => Value::None,
            });
        }
        if let Some(v) = self.stored(key) {
            return Some(v.clone());
        }
        derive(key, data)
    }

    pub fn contains(&self, key: &str) -> bool {
        key == INDEX || self.current.contains_key(key) || self.tempval.contains_key(key) || DERIVATIONS.contains(&key)
    }

    pub fn discard(&mut self, key: &str) -> Option<Value> {
        self.current.shift_remove(key).or_else(|| self.tempval.shift_remove(key))
    }

    /// The names that iterating over the meta dictionary yields.
    pub fn keys(&self) -> Vec<String> {
        std::iter::once(INDEX.to_string())
            .chain(self.tempval.keys().cloned())
            .chain(self.current.keys().cloned())
            .collect()
    }

    /// Copies the variables of another dictionary into this one, as `dict.update` with another
    /// oracle does.
    pub fn update_from(&mut self, other: &Meta) {
        for (k, v) in &other.current {
            self.current.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.updated {
            self.updated.insert(k.clone(), *v);
        }
        for (k, v) in &other.tempval {
            self.tempval.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.rescope {
            self.rescope.insert(k.clone(), *v);
        }
        self.history = other.history.clone();
    }

    /// Inherits the variables of the chunk that this chunk was produced from.
    pub fn inherit(&mut self, parent: &Meta, data: &[u8]) {
        if self.history.is_empty() {
            self.history = parent.history.clone();
        } else {
            for (key, value) in &parent.current {
                if !self.current.contains_key(key) {
                    self.current.insert(key.clone(), value.clone());
                    if let Some(stack) = parent.history.get(key) {
                        self.history.insert(key.clone(), stack.clone());
                    }
                }
            }
        }
        self.scope = parent.scope;
        for key in parent.keys() {
            if DERIVATIONS.contains(&key.as_str()) {
                if COSTLY.contains(&key.as_str()) && data.len() >= 0x1000 {
                    continue;
                }
                if let Some(v) = derive(&key, data) {
                    self.set(&key, v);
                }
            } else if let Some(value) = parent.current.get(&key) {
                self.updated.entry(key.clone()).or_insert(false);
                self.current.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
    }

    pub fn set_scope(&mut self, key: &str, scope: usize) -> Result<()> {
        let scope = scope.max(1);
        if !self.current.contains_key(key) {
            return Err(Error::Key(key.to_string()));
        }
        if scope > self.scope {
            return Err(Error::Value(format!(
                "Attempt to increase scope level of variable {} to {}, it is currently at {}.",
                key, scope, self.scope
            )));
        }
        if scope != self.scope {
            self.rescope.insert(key.to_string(), scope);
        }
        Ok(())
    }

    /// The history of every variable as a unit at the given frame depth receives it.
    pub fn serialize(&self, target_scope: usize) -> Result<History> {
        let mut out = History::new();
        if target_scope == 0 {
            return Ok(out);
        }
        let current_scope = self.scope;
        if current_scope == 0 {
            for (key, value) in &self.current {
                let mut stack = vec![Slot::Val(Some(value.clone()))];
                stack.extend(std::iter::repeat(Slot::Link(0)).take(target_scope - 1));
                out.insert(key.clone(), stack);
            }
            return Ok(out);
        }
        for (key, stack) in &self.history {
            let mut stack = stack.clone();
            if target_scope > current_scope {
                stack.extend(std::iter::repeat(Slot::Link(current_scope - 1)).take(target_scope - current_scope));
            }
            if !self.current.contains_key(key) {
                if let Some(last) = stack.last_mut() {
                    *last = Slot::Val(None);
                }
            }
            if target_scope < current_scope {
                stack.truncate(target_scope);
            }
            out.insert(key.clone(), stack);
        }
        for (key, value) in &self.current {
            let item_scope = self.rescope.get(key).copied().unwrap_or(current_scope);
            if item_scope == current_scope && !self.updated.get(key).copied().unwrap_or(true) {
                continue;
            }
            if item_scope > target_scope {
                continue;
            }
            let index = item_scope - 1;
            let mut link = index;
            match out.get(key) {
                None => {
                    out.insert(key.clone(), vec![Slot::Val(None); target_scope]);
                }
                Some(stack) => {
                    for k in 0..stack.len() {
                        if k > index {
                            break;
                        }
                        let mut at = k;
                        let resolved = loop {
                            match &stack[at] {
                                Slot::Link(next) => at = *next,
                                Slot::Val(v) => break v,
                            }
                        };
                        if resolved.as_ref().map_or(false, |v| value::equals(v, value)) {
                            link = at;
                            break;
                        }
                    }
                }
            }
            let stack = out.get_mut(key).unwrap();
            stack[index] = if link < index { Slot::Link(link) } else { Slot::Val(Some(value.clone())) };
            for slot in stack.iter_mut().take(target_scope).skip(index + 1) {
                *slot = Slot::Link(index);
            }
        }
        out.retain(|_, stack| stack.iter().any(|slot| matches!(slot, Slot::Val(Some(_)))));
        Ok(out)
    }
}

/// Computes a variable that is derived from the data of a chunk.
pub fn derive(key: &str, data: &[u8]) -> Option<Value> {
    match key {
        "size" => Some(Value::int(data.len())),
        "entropy" => Some(Value::Float(entropy(data))),
        "ic" => Some(Value::Float(index_of_coincidence(data))),
        "crc32" => Some(Value::Str(format!("{:08x}", crate::digest::crc32(data)))),
        "md5" => Some(Value::Str(hex(&crate::digest::md5(data)))),
        "sha1" => Some(Value::Str(hex(&crate::digest::sha1(data)))),
        "sha256" => Some(Value::Str(hex(&crate::digest::sha256(data)))),
        "sha512" => Some(Value::Str(hex(&crate::digest::sha512(data)))),
        // The reference computes these three from one `FileMagicInfo` that it caches per chunk.
        "mime" => Some(Value::Str(crate::id::FileMagicInfo::new(data).mime)),
        "ext" => Some(Value::Str(crate::id::FileMagicInfo::new(data).extension)),
        "magic" => Some(Value::Str(crate::id::FileMagicInfo::new(data).description)),
        _ => None,
    }
}

pub fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// The Shannon entropy of the data, normalized to the unit interval.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut sum = 0.0;
    for c in counts.iter().filter(|c| **c > 0) {
        let p = *c as f64 / total;
        sum += p * p.log2();
    }
    0.0 - sum / 8.0
}

pub fn index_of_coincidence(data: &[u8]) -> f64 {
    let n = data.len() as f64;
    if data.len() < 2 {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let d = 1.0 / n / (n - 1.0);
    counts.iter().map(|c| *c as f64 * (*c as f64 - 1.0) * d).sum()
}

/// A meta integer that does not fit the serialization format's 64 bits.
pub fn is_big(value: &BigInt) -> bool {
    value < &BigInt::from(i64::MIN) || value > &BigInt::from(u64::MAX)
}
