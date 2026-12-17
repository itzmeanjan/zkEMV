use num_bigint::BigUint;
use sha1::{Digest, Sha1};

use crate::{
    Rng,
    layout::{BITS_PER_BYTE, RECOVERED_DATA_HEADER, RECOVERED_DATA_TRAILER, RSA_EXPONENT},
    padded_be_bytes, random_bytes,
};

const PRIME_COUNT: usize = 2;
const PRIME_TOP_BITS: u8 = 0b11;
const PRIME_TOP_BIT_COUNT: usize = 2;
const SMALL_PRIMES: [u8; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
const MILLER_RABIN_ROUND_COUNT: usize = 40;

pub(crate) struct RsaKey {
    modulus: BigUint,
    private_exponent: BigUint,
    byte_len: usize,
}

impl RsaKey {
    pub(crate) fn generate(bit_len: usize, rng: &mut Rng) -> Self {
        loop {
            let first_prime = random_prime(bit_len / PRIME_COUNT, rng);
            let second_prime = random_prime(bit_len / PRIME_COUNT, rng);
            let modulus = &first_prime * &second_prime;
            if first_prime != second_prime && modulus.bits() == u64::try_from(bit_len).unwrap() {
                let totient = (first_prime - 1_u8) * (second_prime - 1_u8);
                return Self {
                    modulus,
                    private_exponent: BigUint::from(RSA_EXPONENT).modinv(&totient).unwrap(),
                    byte_len: bit_len / BITS_PER_BYTE,
                };
            }
        }
    }

    pub(crate) fn byte_len(&self) -> usize {
        self.byte_len
    }

    pub(crate) fn modulus(&self) -> Vec<u8> {
        padded_be_bytes(&self.modulus, self.byte_len)
    }

    pub(crate) fn private_exponent(&self) -> Vec<u8> {
        padded_be_bytes(&self.private_exponent, self.byte_len)
    }

    pub(crate) fn sign(&self, recoverable_body: &[u8], hashed_tail: &[u8]) -> Vec<u8> {
        let digest = Sha1::new().chain_update(recoverable_body).chain_update(hashed_tail).finalize();
        let block = [&[RECOVERED_DATA_HEADER], recoverable_body, &digest, &[RECOVERED_DATA_TRAILER]].concat();
        let message = BigUint::from_bytes_be(&block);
        assert!(message < self.modulus);
        let signature = message.modpow(&self.private_exponent, &self.modulus);
        assert_eq!(signature.modpow(&BigUint::from(RSA_EXPONENT), &self.modulus), message);
        padded_be_bytes(&signature, self.byte_len)
    }
}

fn random_prime(bit_len: usize, rng: &mut Rng) -> BigUint {
    let top_bits = BigUint::from(PRIME_TOP_BITS) << (bit_len - PRIME_TOP_BIT_COUNT);
    loop {
        let candidate = BigUint::from_bytes_be(&random_bytes(rng, bit_len / BITS_PER_BYTE)) | &top_bits | BigUint::from(1_u8);
        if &candidate % RSA_EXPONENT == BigUint::from(RSA_EXPONENT - 1) && is_probable_prime(&candidate, rng) {
            return candidate;
        }
    }
}

fn is_probable_prime(candidate: &BigUint, rng: &mut Rng) -> bool {
    for small_prime in SMALL_PRIMES {
        if candidate % small_prime == BigUint::ZERO {
            return *candidate == BigUint::from(small_prime);
        }
    }
    let one = BigUint::from(1_u8);
    let two = BigUint::from(2_u8);
    let minus_one = candidate - &one;
    let witness_span = candidate - 3_u8;
    let witness_byte_len = candidate.to_bytes_be().len();
    let squaring_count = minus_one.trailing_zeros().unwrap();
    let odd_factor = &minus_one >> squaring_count;
    'witness: for _ in 0..MILLER_RABIN_ROUND_COUNT {
        let witness = BigUint::from_bytes_be(&random_bytes(rng, witness_byte_len)) % &witness_span + &two;
        let mut power = witness.modpow(&odd_factor, candidate);
        if power == one || power == minus_one {
            continue;
        }
        for _ in 1..squaring_count {
            power = power.modpow(&two, candidate);
            if power == minus_one {
                continue 'witness;
            }
        }
        return false;
    }
    true
}
