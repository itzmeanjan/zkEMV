use num_bigint::BigUint;

use crate::{
    CaKey, Error, Result,
    bin_table::{PACKED_PAN_PREFIX_BYTE_LEN, PanPrefix},
    card::Certificates,
    layout::RSA_EXPONENT,
};

const RECOVERED_DATA_HEADER: u8 = 0x6A;
const HEADER_BYTE_LEN: usize = 1;
const FORMAT_BYTE_LEN: usize = 1;
const ALGORITHM_ID_BYTE_LEN: usize = 1;
const LENGTH_FIELD_BYTE_LEN: usize = 1;
const ISSUER_ID_BYTE_LEN: usize = 4;
const EXPIRY_BYTE_LEN: usize = 2;
const SERIAL_BYTE_LEN: usize = 3;
const HASH_BYTE_LEN: usize = 20;
const TRAILER_BYTE_LEN: usize = 1;
const HASH_AND_TRAILER_BYTE_LEN: usize = HASH_BYTE_LEN + TRAILER_BYTE_LEN;

const HEADER_OFFSET: usize = 0;
const FORMAT_OFFSET: usize = HEADER_OFFSET + HEADER_BYTE_LEN;
const FIELDS_OFFSET: usize = FORMAT_OFFSET + FORMAT_BYTE_LEN;
const ISSUER_ID_OFFSET: usize = FIELDS_OFFSET;
const ISSUER_EXPIRY_OFFSET: usize = ISSUER_ID_OFFSET + ISSUER_ID_BYTE_LEN;
const ISSUER_SERIAL_OFFSET: usize = ISSUER_EXPIRY_OFFSET + EXPIRY_BYTE_LEN;
const ISSUER_HASH_ALGORITHM_OFFSET: usize = ISSUER_SERIAL_OFFSET + SERIAL_BYTE_LEN;
const ISSUER_PUBKEY_ALGORITHM_OFFSET: usize = ISSUER_HASH_ALGORITHM_OFFSET + ALGORITHM_ID_BYTE_LEN;
const ISSUER_PUBKEY_BYTE_LEN_OFFSET: usize = ISSUER_PUBKEY_ALGORITHM_OFFSET + ALGORITHM_ID_BYTE_LEN;
const ISSUER_EXPONENT_BYTE_LEN_OFFSET: usize = ISSUER_PUBKEY_BYTE_LEN_OFFSET + LENGTH_FIELD_BYTE_LEN;
const ISSUER_PUBKEY_OFFSET: usize = ISSUER_EXPONENT_BYTE_LEN_OFFSET + LENGTH_FIELD_BYTE_LEN;
const ICC_PAN_OFFSET: usize = FIELDS_OFFSET;

impl Certificates {
    pub(crate) fn pan_prefix(&self, ca_key: &CaKey) -> Result<PanPrefix> {
        let issuer_modulus = RecoveredCertificate::recover(self.issuer_pubkey_cert(), ca_key.modulus(), CertificateFormat::Issuer)
            .ok_or(Error::InvalidCardData("issuer certificate doesn't recover under the CA key"))?
            .issuer_modulus(self.issuer_pubkey_remainder(), self.icc_pubkey_cert().len())
            .ok_or(Error::InvalidCardData("issuer key and ICC certificate differ in length"))?;

        RecoveredCertificate::recover(self.icc_pubkey_cert(), &issuer_modulus, CertificateFormat::Icc)
            .ok_or(Error::InvalidCardData("ICC certificate doesn't recover under the issuer key"))?
            .pan_prefix()
            .ok_or(Error::InvalidCardData("PAN has fewer than 12 digits"))
    }
}

#[derive(Clone, Copy)]
enum CertificateFormat {
    Issuer,
    Icc,
}

impl CertificateFormat {
    const fn code(self) -> u8 {
        match self {
            Self::Issuer => 0x02,
            Self::Icc => 0x04,
        }
    }
}

struct RecoveredCertificate(Vec<u8>);

impl RecoveredCertificate {
    fn recover(certificate: &[u8], signer_modulus: &[u8], format: CertificateFormat) -> Option<Self> {
        let modulus = BigUint::from_bytes_be(signer_modulus);
        if modulus.bits() == 0 {
            return None;
        }
        let recovered = BigUint::from_bytes_be(certificate).modpow(&BigUint::from(RSA_EXPONENT), &modulus).to_bytes_be();
        let mut padded = vec![0; signer_modulus.len().checked_sub(recovered.len())?];
        padded.extend(recovered);
        padded.starts_with(&[RECOVERED_DATA_HEADER, format.code()]).then_some(Self(padded))
    }

    fn issuer_modulus(&self, remainder: &[u8], expected_byte_len: usize) -> Option<Vec<u8>> {
        let &signed_byte_len = self.0.get(ISSUER_PUBKEY_BYTE_LEN_OFFSET)?;
        let leftmost_bytes = self.0.get(ISSUER_PUBKEY_OFFSET..self.0.len().checked_sub(HASH_AND_TRAILER_BYTE_LEN)?)?;
        let modulus: Vec<u8> = leftmost_bytes.iter().chain(remainder).take(expected_byte_len).copied().collect();
        (usize::from(signed_byte_len) == expected_byte_len && modulus.len() == expected_byte_len).then_some(modulus)
    }

    fn pan_prefix(&self) -> Option<PanPrefix> {
        let (_, pan_onwards) = self.0.split_at_checked(ICC_PAN_OFFSET)?;
        PanPrefix::from_packed_digits(*pan_onwards.first_chunk::<PACKED_PAN_PREFIX_BYTE_LEN>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::{HASH_AND_TRAILER_BYTE_LEN, ISSUER_PUBKEY_BYTE_LEN_OFFSET, ISSUER_PUBKEY_OFFSET, RecoveredCertificate};

    const LEFTMOST_BYTES: [u8; 3] = [1, 2, 3];
    const REMAINDER: [u8; 2] = [4, 5];

    fn issuer_certificate(signed_byte_len: u8) -> RecoveredCertificate {
        let mut bytes = vec![0; ISSUER_PUBKEY_OFFSET];
        if let Some(byte_len) = bytes.get_mut(ISSUER_PUBKEY_BYTE_LEN_OFFSET) {
            *byte_len = signed_byte_len;
        }
        bytes.extend(LEFTMOST_BYTES);
        bytes.extend([0xFF; HASH_AND_TRAILER_BYTE_LEN]);
        RecoveredCertificate(bytes)
    }

    #[test]
    fn issuer_modulus_joins_the_certificate_and_the_remainder() {
        assert_eq!(issuer_certificate(5).issuer_modulus(&REMAINDER, 5), Some(vec![1, 2, 3, 4, 5]));
        assert_eq!(issuer_certificate(2).issuer_modulus(&[], 2), Some(vec![1, 2]), "padding is dropped");
    }

    #[test]
    fn issuer_modulus_of_another_length_is_rejected() {
        assert_eq!(issuer_certificate(4).issuer_modulus(&REMAINDER, 5), None, "signed length is shorter");
        assert_eq!(issuer_certificate(6).issuer_modulus(&REMAINDER, 5), None, "signed length is longer");
        assert_eq!(issuer_certificate(6).issuer_modulus(&REMAINDER, 6), None, "too few bytes");
    }
}
