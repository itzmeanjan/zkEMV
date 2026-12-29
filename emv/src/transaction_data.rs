use crate::{DataObject, Error, Result, layout::BYTE_TOP_BIT};

const MULTI_BYTE_TAG: u8 = 0x1F;
const FIRST_AND_LAST_TAG_BYTE_COUNT: usize = 2;
const ONE_LENGTH_BYTE_FOLLOWS: u8 = BYTE_TOP_BIT | 1;

pub struct TransactionData(Vec<u8>);

impl TransactionData {
    pub fn new(cdol1_data: &[u8], generate_ac_response_template_value: &[u8]) -> Result<Self> {
        let mut transaction_data = cdol1_data.to_vec();
        let mut has_signature = false;
        let mut remaining = generate_ac_response_template_value;
        while !remaining.is_empty() {
            let (data_object, rest) =
                BerTlv::split_first(remaining).ok_or(Error::InvalidCardData("the GENERATE AC response is not a sequence of BER-TLV data objects"))?;
            if data_object.tag == DataObject::SignedDynamicApplicationData.tag() {
                has_signature = true;
            } else {
                transaction_data.extend(data_object.encoded);
            }
            remaining = rest;
        }
        if has_signature {
            Ok(Self(transaction_data))
        } else {
            Err(Error::MissingDataObject(DataObject::SignedDynamicApplicationData))
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

struct BerTlv<'encoding> {
    tag: &'encoding [u8],
    encoded: &'encoding [u8],
}

impl<'encoding> BerTlv<'encoding> {
    fn split_first(bytes: &'encoding [u8]) -> Option<(Self, &'encoding [u8])> {
        let (first_tag_byte, following) = bytes.split_first()?;
        let tag_byte_len = if first_tag_byte & MULTI_BYTE_TAG == MULTI_BYTE_TAG {
            following
                .iter()
                .position(|byte| byte & BYTE_TOP_BIT == 0)?
                .checked_add(FIRST_AND_LAST_TAG_BYTE_COUNT)?
        } else {
            1
        };
        let (tag, after_tag) = bytes.split_at_checked(tag_byte_len)?;
        let (value_byte_len, value_and_rest) = match after_tag.split_first()? {
            (&ONE_LENGTH_BYTE_FOLLOWS, after_flag) => after_flag.split_first()?,
            (short_length, value_and_rest) if *short_length < BYTE_TOP_BIT => (short_length, value_and_rest),
            _ => return None,
        };
        let rest = value_and_rest.get(usize::from(*value_byte_len)..)?;
        let encoded = bytes.get(..bytes.len().checked_sub(rest.len())?)?;
        Some((Self { tag, encoded }, rest))
    }
}

#[cfg(test)]
mod tests {
    use super::TransactionData;
    use crate::{DataObject, Error};

    const CDOL1_DATA: [u8; 3] = [0xC1, 0xC2, 0xC3];

    #[test]
    fn signature_is_removed_and_the_order_is_kept() {
        let long_signature = [&[0x9F, 0x4B, 0x81, 0x90][..], &[0xAA; 0x90]].concat();
        let short_signature = [0x9F, 0x4B, 0x02, 0xAA, 0xAA].to_vec();
        for signature in [long_signature, short_signature] {
            for (before, after) in [
                (&[0x9F, 0x27, 0x01, 0x80][..], &[0x9F, 0x36, 0x02, 0x00, 0x01][..]),
                (&[], &[0x9F, 0x36, 0x02, 0x00, 0x01]),
                (&[0xDF, 0x81, 0x01, 0x01, 0x9F], &[0x50, 0x00]),
            ] {
                let response = [before, &signature, after].concat();
                let expected = [&CDOL1_DATA[..], before, after].concat();
                assert!(TransactionData::new(&CDOL1_DATA, &response).is_ok_and(|transaction_data| transaction_data.as_bytes() == expected));
            }
        }
    }

    #[test]
    fn response_without_a_signature_is_an_error() {
        for response in [&[][..], &[0x9F, 0x27, 0x01, 0x80]] {
            assert!(matches!(
                TransactionData::new(&CDOL1_DATA, response),
                Err(Error::MissingDataObject(DataObject::SignedDynamicApplicationData))
            ));
        }
    }

    #[test]
    fn malformed_response_is_an_error() {
        for response in [
            &[0x9F][..],
            &[0x9F, 0x4B],
            &[0x9F, 0x4B, 0x02, 0xAA],
            &[0x9F, 0x4B, 0x81],
            &[0x9F, 0x4B, 0x82, 0x00, 0x01, 0xAA],
            &[0x9F, 0x4B, 0x80, 0xAA],
        ] {
            assert!(matches!(TransactionData::new(&CDOL1_DATA, response), Err(Error::InvalidCardData(_))));
        }
    }
}
