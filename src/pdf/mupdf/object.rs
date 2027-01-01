//! The objects of MuPDF (`pdf_obj`). Dictionaries keep the order of insertion until they have
//! more than 100 entries, when MuPDF sorts them; references ignore the generation number when
//! they are resolved.

#[derive(Clone, Debug, PartialEq)]
pub enum MObj {
    Null,
    Bool(bool),
    Int(i64),
    Real(f32),
    /// A name without its slash.
    Name(Vec<u8>),
    Str(Vec<u8>),
    Array(Vec<MObj>),
    Dict(MDict),
    Ref(i32, i32),
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct MDict {
    pub items: Vec<(Vec<u8>, MObj)>,
    pub sorted: bool,
}

impl MDict {
    pub fn new() -> MDict {
        MDict::default()
    }

    fn find(&self, key: &[u8]) -> Result<usize, usize> {
        if self.sorted && !self.items.is_empty() {
            self.items.binary_search_by(|(k, _)| k.as_slice().cmp(key))
        } else {
            match self.items.iter().position(|(k, _)| k == key) {
                Some(i) => Ok(i),
                None => Err(self.items.len()),
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&MObj> {
        self.get_bytes(key.as_bytes())
    }

    pub fn get_bytes(&self, key: &[u8]) -> Option<&MObj> {
        self.find(key).ok().map(|i| &self.items[i].1)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut MObj> {
        match self.find(key.as_bytes()) {
            Ok(i) => Some(&mut self.items[i].1),
            Err(_) => None,
        }
    }

    /// `pdf_dict_put`: replaces the value of an existing key in place or appends the key.
    pub fn put(&mut self, key: &[u8], value: MObj) {
        if self.items.len() > 100 && !self.sorted {
            self.sort();
        }
        match self.find(key) {
            Ok(i) => self.items[i].1 = value,
            Err(i) => {
                if self.sorted {
                    self.items.insert(i, (key.to_vec(), value));
                } else {
                    self.items.push((key.to_vec(), value));
                }
            }
        }
    }

    /// `pdf_dict_del`: the last entry takes the place of the removed one.
    pub fn del(&mut self, key: &str) {
        if let Ok(i) = self.find(key.as_bytes()) {
            self.items.swap_remove(i);
            self.sorted = false;
        }
    }

    pub fn sort(&mut self) {
        if !self.sorted {
            self.items.sort_by(|a, b| a.0.cmp(&b.0));
            self.sorted = true;
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }
}

impl MObj {
    pub fn name(text: &str) -> MObj {
        MObj::Name(text.as_bytes().to_vec())
    }

    pub fn is_name(&self, text: &str) -> bool {
        matches!(self, MObj::Name(n) if n == text.as_bytes())
    }

    pub fn as_dict(&self) -> Option<&MDict> {
        match self {
            MObj::Dict(d) => Some(d),
            _ => None,
        }
    }

    /// `pdf_to_int` of a direct object: integers, and reals truncated.
    pub fn to_int(&self) -> i64 {
        match self {
            MObj::Int(v) => *v as i32 as i64,
            MObj::Real(f) => *f as i32 as i64,
            _ => 0,
        }
    }

    pub fn to_int64(&self) -> i64 {
        match self {
            MObj::Int(v) => *v,
            MObj::Real(f) => *f as i64,
            _ => 0,
        }
    }
}
