use super::Hash;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};

/// HMAC based key derivation. Computes a keyed-hash message authentication code, commonly used for
/// message integrity and key derivation in cryptographic protocols.
// The unit of the reference implementation cannot be instantiated, because it does not define
// the abstract method `keystream`; see PYTHON_BUGS.md. This is what its `process` method would
// compute: the input is the key, the argument `salt` is the message, and `size` is ignored.
#[derive(Default)]
pub struct HmacUnit;

impl Unit for HmacUnit {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let hash = Hash::from_args(args)?;
        out.emit(hash.hmac(&data.data, args.bytes("salt")?));
        Ok(())
    }
}
