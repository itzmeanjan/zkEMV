use std::fmt;

use crate::{Error, Result, Scheme, layout::RSA_EXPONENT, scheme::CA_PUBKEY_BYTE_LEN};

const FDDA_VERSION: u8 = 0x01;
const CARD_AUTH_RELATED_DATA_MIN_BYTE_LEN: usize = 5;
const CARD_AUTH_RELATED_DATA_MAX_BYTE_LEN: usize = 16;
const APPLICATION_INTERCHANGE_PROFILE_BYTE_LEN: usize = 2;

#[derive(Clone, Copy, Debug)]
pub enum DataObject {
    ApplicationInterchangeProfile,
    CardAuthenticationRelatedData,
    IccPublicKeyCertificate,
    IccPublicKeyExponent,
    IccPublicKeyRemainder,
    IssuerPublicKeyCertificate,
    IssuerPublicKeyExponent,
    IssuerPublicKeyRemainder,
    SignedDynamicApplicationData,
    StaticDataAuthenticationTagList,
}

impl DataObject {
    #[must_use]
    pub const fn tag(self) -> &'static [u8] {
        match self {
            Self::ApplicationInterchangeProfile => &[0x82],
            Self::CardAuthenticationRelatedData => &[0x9F, 0x69],
            Self::IccPublicKeyCertificate => &[0x9F, 0x46],
            Self::IccPublicKeyExponent => &[0x9F, 0x47],
            Self::IccPublicKeyRemainder => &[0x9F, 0x48],
            Self::IssuerPublicKeyCertificate => &[0x90],
            Self::IssuerPublicKeyExponent => &[0x9F, 0x32],
            Self::IssuerPublicKeyRemainder => &[0x92],
            Self::SignedDynamicApplicationData => &[0x9F, 0x4B],
            Self::StaticDataAuthenticationTagList => &[0x9F, 0x4A],
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::ApplicationInterchangeProfile => "application interchange profile (82)",
            Self::CardAuthenticationRelatedData => "card authentication related data (9F69)",
            Self::IccPublicKeyCertificate => "ICC public key certificate (9F46)",
            Self::IccPublicKeyExponent => "ICC public key exponent (9F47)",
            Self::IccPublicKeyRemainder => "ICC public key remainder (9F48)",
            Self::IssuerPublicKeyCertificate => "issuer public key certificate (90)",
            Self::IssuerPublicKeyExponent => "issuer public key exponent (9F32)",
            Self::IssuerPublicKeyRemainder => "issuer public key remainder (92)",
            Self::SignedDynamicApplicationData => "signed dynamic application data (9F4B)",
            Self::StaticDataAuthenticationTagList => "static data authentication tag list (9F4A)",
        }
    }
}

impl fmt::Display for DataObject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

pub struct Card {
    certificates: Certificates,
    signed_dynamic_app_data: Vec<u8>,
    scheme_data: SchemeData,
}

impl Card {
    pub fn new(scheme: Scheme, signed_record_template_values: &[Vec<u8>], read_object: impl FnMut(DataObject) -> Option<Vec<u8>>) -> Result<Self> {
        let mut objects = ObjectReader { read_object };
        Ok(Self {
            certificates: Certificates::read(scheme, signed_record_template_values, &mut objects)?,
            signed_dynamic_app_data: objects.exactly(DataObject::SignedDynamicApplicationData, scheme.icc_pubkey_byte_len())?,
            scheme_data: match scheme {
                Scheme::VisaFdda => SchemeData::VisaFdda {
                    card_auth_related_data: CardAuthRelatedData::new(objects.required(DataObject::CardAuthenticationRelatedData)?)?,
                },
                Scheme::MastercardDda => SchemeData::MastercardDda,
            },
        })
    }

    pub(crate) fn scheme(&self) -> Scheme {
        match self.scheme_data {
            SchemeData::VisaFdda { .. } => Scheme::VisaFdda,
            SchemeData::MastercardDda => Scheme::MastercardDda,
        }
    }

    pub(crate) fn certificates(&self) -> &Certificates {
        &self.certificates
    }

    pub(crate) fn signed_dynamic_app_data(&self) -> &[u8] {
        &self.signed_dynamic_app_data
    }

    pub(crate) fn scheme_data(&self) -> &SchemeData {
        &self.scheme_data
    }
}

pub(crate) enum SchemeData {
    VisaFdda { card_auth_related_data: CardAuthRelatedData },
    MastercardDda,
}

pub(crate) struct CardAuthRelatedData(Vec<u8>);

impl CardAuthRelatedData {
    fn new(bytes: Vec<u8>) -> Result<Self> {
        if !(CARD_AUTH_RELATED_DATA_MIN_BYTE_LEN..=CARD_AUTH_RELATED_DATA_MAX_BYTE_LEN).contains(&bytes.len()) {
            return Err(Error::InvalidCardData("card authentication related data (9F69) must be 5 to 16 bytes"));
        }
        if bytes.first() != Some(&FDDA_VERSION) {
            return Err(Error::InvalidCardData("the fDDA version in 9F69 must be 1"));
        }
        Ok(Self(bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) struct Certificates {
    issuer_pubkey_cert: Vec<u8>,
    issuer_pubkey_remainder: Vec<u8>,
    icc_pubkey_cert: Vec<u8>,
    icc_pubkey_remainder: Vec<u8>,
    static_data_to_authenticate: Vec<u8>,
}

impl Certificates {
    fn read<F: FnMut(DataObject) -> Option<Vec<u8>>>(scheme: Scheme, signed_record_template_values: &[Vec<u8>], objects: &mut ObjectReader<F>) -> Result<Self> {
        objects.expect_supported_exponent(DataObject::IssuerPublicKeyExponent)?;
        objects.expect_supported_exponent(DataObject::IccPublicKeyExponent)?;

        let mut static_data_to_authenticate = signed_record_template_values.concat();
        if objects.signs_application_interchange_profile()? {
            static_data_to_authenticate.extend(objects.exactly(DataObject::ApplicationInterchangeProfile, APPLICATION_INTERCHANGE_PROFILE_BYTE_LEN)?);
        }

        Ok(Self {
            issuer_pubkey_cert: objects.exactly(DataObject::IssuerPublicKeyCertificate, CA_PUBKEY_BYTE_LEN)?,
            issuer_pubkey_remainder: objects.exactly(DataObject::IssuerPublicKeyRemainder, scheme.issuer_pubkey_remainder_byte_len())?,
            icc_pubkey_cert: objects.exactly(DataObject::IccPublicKeyCertificate, scheme.issuer_pubkey_byte_len())?,
            icc_pubkey_remainder: objects.exactly(DataObject::IccPublicKeyRemainder, scheme.icc_pubkey_remainder_byte_len())?,
            static_data_to_authenticate,
        })
    }

    pub(crate) fn issuer_pubkey_cert(&self) -> &[u8] {
        &self.issuer_pubkey_cert
    }

    pub(crate) fn issuer_pubkey_remainder(&self) -> &[u8] {
        &self.issuer_pubkey_remainder
    }

    pub(crate) fn icc_pubkey_cert(&self) -> &[u8] {
        &self.icc_pubkey_cert
    }

    pub(crate) fn icc_pubkey_remainder(&self) -> &[u8] {
        &self.icc_pubkey_remainder
    }

    pub(crate) fn static_data_to_authenticate(&self) -> &[u8] {
        &self.static_data_to_authenticate
    }
}

struct ObjectReader<F> {
    read_object: F,
}

impl<F: FnMut(DataObject) -> Option<Vec<u8>>> ObjectReader<F> {
    fn required(&mut self, object: DataObject) -> Result<Vec<u8>> {
        (self.read_object)(object).ok_or(Error::MissingDataObject(object))
    }

    fn exactly(&mut self, object: DataObject, expected_byte_len: usize) -> Result<Vec<u8>> {
        let value = if expected_byte_len == 0 {
            (self.read_object)(object).unwrap_or_default()
        } else {
            self.required(object)?
        };
        if value.len() != expected_byte_len {
            return Err(Error::WrongLength {
                field: object.name(),
                expected_byte_len,
                actual_byte_len: value.len(),
            });
        }
        Ok(value)
    }

    fn expect_supported_exponent(&mut self, object: DataObject) -> Result<()> {
        if self.exactly(object, size_of_val(&RSA_EXPONENT))? == [RSA_EXPONENT] {
            Ok(())
        } else {
            Err(Error::InvalidCardData("a public key exponent is not 3"))
        }
    }

    fn signs_application_interchange_profile(&mut self) -> Result<bool> {
        match (self.read_object)(DataObject::StaticDataAuthenticationTagList).as_deref() {
            None | Some([]) => Ok(false),
            Some(tag_list) if tag_list == DataObject::ApplicationInterchangeProfile.tag() => Ok(true),
            Some(_) => Err(Error::InvalidCardData("the static data authentication tag list names a tag other than 82")),
        }
    }
}
