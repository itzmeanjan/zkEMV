use crate::card_chain::assert_cda_dynamic_data;

fn recovered_data(dynamic_data_byte_len: u8, icc_dynamic_number_byte_len: u8) -> [u8; 144] {
    let mut m = [0; 144];
    m[3] = dynamic_data_byte_len;
    m[4] = icc_dynamic_number_byte_len;
    m
}

#[test]
fn shortest_and_longest_icc_dynamic_number_ok() {
    assert_cda_dynamic_data(recovered_data(32, 2));
    assert_cda_dynamic_data(recovered_data(38, 8));
}

/// Book C-2 table 6.7.
#[test]
fn relay_resistance_data_after_the_hash_ok() {
    assert_cda_dynamic_data(recovered_data(52, 8));
}

#[test(should_fail_with = "ICC dynamic data is too short for CDA")]
fn dynamic_data_one_byte_short_fails() {
    assert_cda_dynamic_data(recovered_data(37, 8));
}

#[test(should_fail_with = "ICC dynamic data is too short for CDA")]
fn dda_dynamic_data_fails() {
    assert_cda_dynamic_data(recovered_data(9, 8));
}

#[test(should_fail_with = "ICC dynamic number is not 2 to 8 bytes")]
fn icc_dynamic_number_of_1_byte_fails() {
    assert_cda_dynamic_data(recovered_data(38, 1));
}

#[test(should_fail_with = "ICC dynamic number is not 2 to 8 bytes")]
fn icc_dynamic_number_of_9_bytes_fails() {
    assert_cda_dynamic_data(recovered_data(39, 9));
}
