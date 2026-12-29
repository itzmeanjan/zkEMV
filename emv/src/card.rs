use std::fmt;

use crate::{CircuitParameters, Error, OdaMethod, Result, TransactionData, layout::RSA_EXPONENT};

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

pub enum OdaExchange {
    Cda(TransactionData),
    Dda,
    Fdda,
}

impl OdaExchange {
    const fn oda_method(&self) -> OdaMethod {
        match self {
            Self::Cda(_) => OdaMethod::Cda,
            Self::Dda => OdaMethod::Dda,
            Self::Fdda => OdaMethod::Fdda,
        }
    }
}

pub struct Card {
    circuit_parameters: CircuitParameters,
    certificates: Certificates,
    signed_dynamic_app_data: Vec<u8>,
    oda_data: OdaData,
}

impl Card {
    pub fn new(oda_exchange: OdaExchange, signed_record_template_values: &[Vec<u8>], read_object: impl FnMut(DataObject) -> Option<Vec<u8>>) -> Result<Self> {
        let mut objects = ObjectReader { read_object };
        let issuer_pubkey_cert = objects.required(DataObject::IssuerPublicKeyCertificate)?;
        let icc_pubkey_cert = objects.required(DataObject::IccPublicKeyCertificate)?;
        let signed_dynamic_app_data = objects.required(DataObject::SignedDynamicApplicationData)?;
        let circuit_parameters =
            CircuitParameters::from_card_signatures(oda_exchange.oda_method(), &issuer_pubkey_cert, &icc_pubkey_cert, &signed_dynamic_app_data);

        objects.expect_supported_exponent(DataObject::IssuerPublicKeyExponent)?;
        objects.expect_supported_exponent(DataObject::IccPublicKeyExponent)?;
        Ok(Self {
            circuit_parameters,
            certificates: Certificates {
                issuer_pubkey_cert,
                issuer_pubkey_remainder: objects.exactly(DataObject::IssuerPublicKeyRemainder, circuit_parameters.issuer_pubkey_remainder_byte_len())?,
                icc_pubkey_cert,
                icc_pubkey_remainder: objects.exactly(DataObject::IccPublicKeyRemainder, circuit_parameters.icc_pubkey_remainder_byte_len())?,
                static_data_to_authenticate: objects.static_data_to_authenticate(signed_record_template_values)?,
            },
            signed_dynamic_app_data,
            oda_data: match oda_exchange {
                OdaExchange::Cda(transaction_data) => OdaData::Cda { transaction_data },
                OdaExchange::Dda => OdaData::Dda,
                OdaExchange::Fdda => OdaData::Fdda {
                    card_auth_related_data: CardAuthRelatedData::new(objects.required(DataObject::CardAuthenticationRelatedData)?)?,
                },
            },
        })
    }

    #[must_use]
    pub fn circuit_parameters(&self) -> CircuitParameters {
        self.circuit_parameters
    }

    pub(crate) fn certificates(&self) -> &Certificates {
        &self.certificates
    }

    pub(crate) fn signed_dynamic_app_data(&self) -> &[u8] {
        &self.signed_dynamic_app_data
    }

    pub(crate) fn oda_data(&self) -> &OdaData {
        &self.oda_data
    }
}

pub(crate) enum OdaData {
    Cda { transaction_data: TransactionData },
    Dda,
    Fdda { card_auth_related_data: CardAuthRelatedData },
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

    fn static_data_to_authenticate(&mut self, signed_record_template_values: &[Vec<u8>]) -> Result<Vec<u8>> {
        let mut static_data = signed_record_template_values.concat();
        if self.signs_application_interchange_profile()? {
            static_data.extend(self.exactly(DataObject::ApplicationInterchangeProfile, APPLICATION_INTERCHANGE_PROFILE_BYTE_LEN)?);
        }
        Ok(static_data)
    }

    fn signs_application_interchange_profile(&mut self) -> Result<bool> {
        match (self.read_object)(DataObject::StaticDataAuthenticationTagList).as_deref() {
            None | Some([]) => Ok(false),
            Some(tag_list) if tag_list == DataObject::ApplicationInterchangeProfile.tag() => Ok(true),
            Some(_) => Err(Error::InvalidCardData("the static data authentication tag list names a tag other than 82")),
        }
    }
}
