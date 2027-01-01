//! The block ciphers that the reference implementation takes from PyCryptodome.

use cipher::KeyInit;
use num_traits::ToPrimitive;

use crate::args::Args;
use crate::error::{Error, Result};

use super::core::{int_or, key_error, BlockAlgo, BlockSpec, KeySizes, Wrapped};

/// AES encryption and decryption.
#[derive(Default)]
pub struct Aes;

pub fn aes_cipher(key: &[u8]) -> Result<Box<dyn BlockAlgo>> {
    let bad = |_| key_error("AES", key.len());
    Ok(match key.len() {
        16 => Box::new(Wrapped(aes::Aes128::new_from_slice(key).map_err(bad)?)),
        24 => Box::new(Wrapped(aes::Aes192::new_from_slice(key).map_err(bad)?)),
        32 => Box::new(Wrapped(aes::Aes256::new_from_slice(key).map_err(bad)?)),
        n => return Err(key_error("AES", n)),
    })
}

impl BlockSpec for Aes {
    const NAME: &'static str = "aes";
    const PYCRYPTO: bool = true;
    const BLOCK: Option<usize> = Some(16);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[16, 24, 32]))
    }

    fn cipher(&self, key: &[u8], _args: &Args) -> Result<Box<dyn BlockAlgo>> {
        aes_cipher(key)
    }
}

/// DES encryption and decryption.
#[derive(Default)]
pub struct Des;

impl BlockSpec for Des {
    const NAME: &'static str = "des";
    const PYCRYPTO: bool = true;
    const BLOCK: Option<usize> = Some(8);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[8]))
    }

    fn cipher(&self, key: &[u8], _args: &Args) -> Result<Box<dyn BlockAlgo>> {
        let cipher = des::Des::new_from_slice(key).map_err(|_| key_error("DES", key.len()))?;
        Ok(Box::new(Wrapped(cipher)))
    }
}

/// 3-DES encryption and decryption.
#[derive(Default)]
pub struct Des3;

fn odd_parity(byte: u8) -> u8 {
    let high = byte & 0xFE;
    high | ((high.count_ones() as u8 + 1) & 1)
}

impl BlockSpec for Des3 {
    const NAME: &'static str = "des3";
    const PYCRYPTO: bool = true;
    const BLOCK: Option<usize> = Some(8);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::List(&[16, 24]))
    }

    fn cipher(&self, key: &[u8], _args: &Args) -> Result<Box<dyn BlockAlgo>> {
        if key.len() != 16 && key.len() != 24 {
            return Err(Error::Value("Not a valid TDES key".into()));
        }
        let adjusted: Vec<u8> = key.iter().map(|b| odd_parity(*b)).collect();
        let n = adjusted.len();
        if adjusted[..8] == adjusted[8..16] || adjusted[n - 16..n - 8] == adjusted[n - 8..] {
            return Err(Error::Value("Triple DES key degenerates to single DES".into()));
        }
        let bad = |_| Error::Value("Not a valid TDES key".into());
        Ok(if n == 16 {
            Box::new(Wrapped(des::TdesEde2::new_from_slice(&adjusted).map_err(bad)?))
        } else {
            Box::new(Wrapped(des::TdesEde3::new_from_slice(&adjusted).map_err(bad)?))
        })
    }
}

/// Blowfish encryption and decryption.
#[derive(Default)]
pub struct Blowfish;

impl BlockSpec for Blowfish {
    const NAME: &'static str = "blowfish";
    const PYCRYPTO: bool = true;
    const BLOCK: Option<usize> = Some(8);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::Range(4, 57))
    }

    fn cipher(&self, key: &[u8], _args: &Args) -> Result<Box<dyn BlockAlgo>> {
        if !(4..=56).contains(&key.len()) {
            return Err(key_error("Blowfish", key.len()));
        }
        let cipher =
            <blowfish::Blowfish as KeyInit>::new_from_slice(key).map_err(|_| key_error("Blowfish", key.len()))?;
        Ok(Box::new(Wrapped(cipher)))
    }
}

/// CAST encryption and decryption.
#[derive(Default)]
pub struct Cast;

impl BlockSpec for Cast {
    const NAME: &'static str = "cast";
    const PYCRYPTO: bool = true;
    const BLOCK: Option<usize> = Some(8);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::Range(5, 17))
    }

    fn cipher(&self, key: &[u8], _args: &Args) -> Result<Box<dyn BlockAlgo>> {
        if !(5..=16).contains(&key.len()) {
            return Err(key_error("CAST", key.len()));
        }
        let cipher = cast5::Cast5::new_from_slice(key).map_err(|_| key_error("CAST", key.len()))?;
        Ok(Box::new(Wrapped(cipher)))
    }
}

/// RC2 encryption and decryption.
#[derive(Default)]
pub struct Rc2;

impl BlockSpec for Rc2 {
    const NAME: &'static str = "rc2";
    const PYCRYPTO: bool = true;
    const BLOCK: Option<usize> = Some(8);

    fn key_sizes(&self) -> Option<KeySizes> {
        Some(KeySizes::Range(5, 129))
    }

    fn cipher(&self, key: &[u8], args: &Args) -> Result<Box<dyn BlockAlgo>> {
        let eks = if args.flag("derive_eks") {
            key.len() * 8
        } else {
            int_or(args, "eks", 1024)?
                .to_usize()
                .ok_or_else(|| Error::Value("'effective_keylen' must be at least 40 and no larger than 1024".into()))?
        };
        if !(5..=128).contains(&key.len()) {
            return Err(key_error("RC2", key.len()));
        }
        if !(40..=1024).contains(&eks) {
            return Err(Error::Value("'effective_keylen' must be at least 40 and no larger than 1024".into()));
        }
        Ok(Box::new(Wrapped(rc2::Rc2::new_with_eff_key_len(key, eks))))
    }
}
