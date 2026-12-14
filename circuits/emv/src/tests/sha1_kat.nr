//! NIST FIPS 180 SHA-1 known answers.

use crate::decode_hex;

#[test]
fn sha1_empty() {
    check(
        "".as_bytes(),
        decode_hex("da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    );
}

#[test]
fn sha1_abc() {
    check(
        "abc".as_bytes(),
        decode_hex("a9993e364706816aba3e25717850c26c9cd0d89d"),
    );
}

#[test]
fn sha1_nist448() {
    check(
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_bytes(),
        decode_hex("84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
    );
}

#[test]
fn sha1_nist896() {
    check(
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            .as_bytes(),
        decode_hex("a49b2446a02c645bf419f995b67091253a04a259"),
    );
}

#[test]
fn sha1_len1() {
    check(
        patterned::<1>(),
        decode_hex("9842926af7ca0a8cca12604f945414f07b01e13d"),
    );
}

#[test]
fn sha1_len3() {
    check(
        patterned::<3>(),
        decode_hex("4201de9f98cb0a9b8cf52398be7802b55d45266a"),
    );
}

#[test]
fn sha1_len55() {
    check(
        patterned::<55>(),
        decode_hex("ddf57317ef34bfee3b6df83d359098930eb278bc"),
    );
}

#[test]
fn sha1_len56() {
    check(
        patterned::<56>(),
        decode_hex("a0d492bb0fc889d0eca3bc137066ab6f4f74f369"),
    );
}

#[test]
fn sha1_len57() {
    check(
        patterned::<57>(),
        decode_hex("11a02dcf95859677a62e75024067c22b165d890f"),
    );
}

#[test]
fn sha1_len62() {
    check(
        patterned::<62>(),
        decode_hex("363c4d8b28918eacfb4b945bafd31cb62997a5cd"),
    );
}

#[test]
fn sha1_len63() {
    check(
        patterned::<63>(),
        decode_hex("c55856749bef509bdfe6bfebfc7bf4e793e82132"),
    );
}

#[test]
fn sha1_len64() {
    check(
        patterned::<64>(),
        decode_hex("bede92be29c3874e1b54ddc77988d606fc857a8e"),
    );
}

#[test]
fn sha1_len65() {
    check(
        patterned::<65>(),
        decode_hex("b05a80522b053d6dc7e0a517d0e70212c7dad11f"),
    );
}

#[test]
fn sha1_len119() {
    check(
        patterned::<119>(),
        decode_hex("504e27376a6e0f0dba8295b85cb25dc4dfa17d23"),
    );
}

#[test]
fn sha1_len120() {
    check(
        patterned::<120>(),
        decode_hex("82134b02fb3f702491be9bed581eeab59334acb2"),
    );
}

#[test]
fn sha1_len126() {
    check(
        patterned::<126>(),
        decode_hex("35f63e21348461ef967e9f37207a56e62701218e"),
    );
}

#[test]
fn sha1_len127() {
    check(
        patterned::<127>(),
        decode_hex("34d5e582029e9b9b85b2febe31da3db7cdabaaea"),
    );
}

#[test]
fn sha1_len128() {
    check(
        patterned::<128>(),
        decode_hex("a09133e6730ffe899efb70204cb5646cd5dc24ee"),
    );
}

#[test]
fn sha1_len200() {
    check(
        patterned::<200>(),
        decode_hex("892b673ca3c696ab13ab8aab3cf3abfbc3aaeb3b"),
    );
}

#[test]
fn sha1_len227() {
    check(
        patterned::<227>(),
        decode_hex("8e7c12172150d025689248d9a4ecbca6fac2cb19"),
    );
}

#[test]
fn sha1_len255() {
    check(
        patterned::<255>(),
        decode_hex("da81fcfbf37e226a0113af12bb6e9271b828c012"),
    );
}

#[test]
fn sha1_len256() {
    check(
        patterned::<256>(),
        decode_hex("6aa0e62cd373dc2eb2bd8d9d9ed6e6ef196cc931"),
    );
}

fn check<let N: u32>(msg: [u8; N], expected: [u8; 20]) {
    assert_eq(crate::sha1::digest(msg), expected);
    assert_eq(crate::sha1::digest_var(BoundedVec::<u8, 256>::from_array(msg)), expected);
}

fn patterned<let N: u32>() -> [u8; N] {
    let mut out = [0; N];
    for i in 0..N {
        out[i] = pattern(i);
    }

    out
}

fn pattern(i: u32) -> u8 {
    ((3 + 7 * i) % 256) as u8
}

fn words(digest: [u8; 20]) -> [Field; 5] {
    let mut out = [0; 5];
    for k in 0..5 {
        for i in 0..4 {
            out[k] = out[k] * 256 + digest[4 * k + i] as Field;
        }
    }

    out
}

fn check_head_tail<let P: u32, let S: u32>(len: u32, expected: [u8; 20]) {
    let mut head = [0; P];
    for i in 0..P {
        head[i] = pattern(i);
    }

    let mut storage = [0xAB; S];
    for i in 0..S {
        if i < len {
            storage[i] = pattern(P + i);
        }
    }

    let tail = BoundedVec::from_parts(storage, len);
    assert_eq(crate::sha1::digest_words_var(head, tail), words(expected));
}

#[test]
fn sha1_head_tail_empty() {
    check_head_tail::<219, 256>(0, decode_hex("61f4cff2e07f766e69ce56c3535cf91a387cf5f2"));
}

#[test]
fn sha1_head_tail_mastercard() {
    check_head_tail::<219, 256>(131, decode_hex("08236c56cbc4c582e780f5dce77ce94d8d5a0564"));
}

#[test]
fn sha1_head_tail_full() {
    check_head_tail::<219, 256>(256, decode_hex("69e3484d6a9e31cc92284437fb31418b6bc58b1b"));
}

// Total 283 = 4 * 64 + 27: the padding and length fit in the fifth block.
#[test]
fn sha1_head_tail_block_edge() {
    check_head_tail::<219, 256>(64, decode_hex("72acf2c19d36ccf92ae8cafb073c1e6c01cdc03c"));
}

#[test]
fn sha1_head_tail_short_head() {
    check_head_tail::<100, 156>(127, decode_hex("8e7c12172150d025689248d9a4ecbca6fac2cb19"));
}

#[test(should_fail)]
fn sha1_head_tail_wrong_length() {
    check_head_tail::<219, 256>(130, decode_hex("08236c56cbc4c582e780f5dce77ce94d8d5a0564"));
}
