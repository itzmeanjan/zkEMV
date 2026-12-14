mod sha1_kat;
mod policy;
mod recover;
mod nullifier;
mod bin_table;
mod remainder;

pub(crate) fn decode_hex<let N: u32, let M: u32>(digits: str<N>) -> [u8; M] {
    assert_eq(N, 2 * M, "decode_hex: length mismatch");
    let digits = digits.as_bytes();

    let mut out = [0; M];
    for i in 0..M {
        out[i] = nibble(digits[2 * i]) * 16 + nibble(digits[2 * i + 1]);
    }

    out
}

fn nibble(digit: u8) -> u8 {
    if (digit >= 0x30) & (digit <= 0x39) {
        digit - 0x30
    } else {
        assert((digit >= 0x61) & (digit <= 0x66), "decode_hex: invalid digit");
        digit - 0x61 + 10
    }
}
