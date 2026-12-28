use std::{marker::PhantomData, num::NonZeroU8};

use crate::{
    BinRoot, Error, Nullifier, RequestedAttributes, Result,
    layout::{AMOUNT_AUTHORISED_BYTE_LEN, CURRENCY_CODE_BYTE_LEN, NONCE_BYTE_LEN},
    nullifier::{IccModulus, Scope},
};

const FIRST_YEAR: u16 = 2000;
const LAST_TWO_DIGIT_YEAR: u8 = 99;
const MONTHS: std::ops::RangeInclusive<u8> = 1..=12;
const YYMM_YEAR_MULTIPLIER: u16 = 100;

const NO_CONTEXT: u8 = 0;
const NO_REQUESTED_ATTRIBUTES: u8 = RequestedAttributes::NONE.bits();

pub const VISA_AMOUNT_AUTHORISED: [u8; AMOUNT_AUTHORISED_BYTE_LEN] = [0; AMOUNT_AUTHORISED_BYTE_LEN];
pub const VISA_CURRENCY_CODE: [u8; CURRENCY_CODE_BYTE_LEN] = [0; CURRENCY_CODE_BYTE_LEN];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct YearMonth {
    two_digit_year: u8,
    month: u8,
}

impl YearMonth {
    pub fn new(year: u16, month: u8) -> Result<Self> {
        let two_digit_year = year
            .checked_sub(FIRST_YEAR)
            .and_then(|years| u8::try_from(years).ok())
            .filter(|&two_digit_year| two_digit_year <= LAST_TWO_DIGIT_YEAR);
        match two_digit_year {
            Some(two_digit_year) if MONTHS.contains(&month) => Ok(Self { two_digit_year, month }),
            _ => Err(Error::InvalidYearMonth { year, month }),
        }
    }

    pub(crate) fn yymm(self) -> u16 {
        u16::from(self.two_digit_year)
            .saturating_mul(YYMM_YEAR_MULTIPLIER)
            .saturating_add(self.month.into())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Context {
    text: String,
    byte_len: NonZeroU8,
}

impl TryFrom<&str> for Context {
    type Error = Error;

    fn try_from(text: &str) -> Result<Self> {
        let byte_len = u8::try_from(text.len()).ok().and_then(NonZeroU8::new).ok_or(Error::InvalidContextLength)?;
        Ok(Self {
            text: text.to_owned(),
            byte_len,
        })
    }
}

impl AsRef<str> for Context {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

#[derive(Debug)]
struct Nonce([u8; NONCE_BYTE_LEN]);

impl Nonce {
    fn random() -> Result<Self> {
        let mut bytes = [0; NONCE_BYTE_LEN];
        getrandom::fill(&mut bytes).map_err(|source| Error::RandomNumberGenerator(Box::new(source)))?;
        Ok(Self(bytes))
    }
}

#[derive(Clone, Copy, Debug)]
struct AttributeRequest {
    bin_root: BinRoot,
    attributes: RequestedAttributes,
}

#[derive(Debug)]
pub enum Issued {}

#[derive(Debug)]
pub enum Received {}

#[derive(Debug)]
pub struct Challenge<State> {
    nonce: Nonce,
    current_month: YearMonth,
    origin: String,
    context: Option<Context>,
    attribute_request: Option<AttributeRequest>,
    state: PhantomData<State>,
}

impl Challenge<Issued> {
    pub fn issue(origin: &str, current_month: YearMonth) -> Result<Self> {
        Ok(Self {
            nonce: Nonce::random()?,
            current_month,
            origin: origin.to_owned(),
            context: None,
            attribute_request: None,
            state: PhantomData,
        })
    }

    #[must_use]
    pub fn with_context(mut self, context: Context) -> Self {
        self.context = Some(context);
        self
    }

    #[must_use]
    pub fn request_attributes(mut self, bin_root: BinRoot, attributes: RequestedAttributes) -> Self {
        self.attribute_request = Some(AttributeRequest { bin_root, attributes });
        self
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.nonce.0.to_vec();
        bytes.extend([self.current_month.two_digit_year, self.current_month.month]);
        match &self.context {
            Some(context) => {
                bytes.push(context.byte_len.get());
                bytes.extend(context.text.as_bytes());
            }
            None => bytes.push(NO_CONTEXT),
        }
        match self.attribute_request {
            Some(AttributeRequest { bin_root, attributes }) => {
                bytes.push(attributes.bits());
                bytes.extend(bin_root.to_be_bytes());
            }
            None => bytes.push(NO_REQUESTED_ATTRIBUTES),
        }
        bytes
    }

    pub(crate) fn into_requested_attributes(self) -> Option<RequestedAttributes> {
        self.requested_attributes()
    }
}

impl Challenge<Received> {
    pub fn from_bytes(bytes: &[u8], authenticated_origin: &str, current_month: YearMonth) -> Result<Self> {
        let mut reader = ChallengeReader { unread: bytes };

        let nonce = Nonce(reader.read_array()?);
        let [two_digit_year, month] = reader.read_array()?;
        let challenge_month = YearMonth::new(FIRST_YEAR.saturating_add(two_digit_year.into()), month)?;
        if challenge_month != current_month {
            return Err(Error::WrongMonth);
        }

        let context = match reader.read_array()? {
            [NO_CONTEXT] => None,
            [byte_len] => {
                let text = std::str::from_utf8(reader.read_slice(byte_len)?).map_err(|_| Error::MalformedChallenge("context is not UTF-8"))?;
                Some(Context::try_from(text)?)
            }
        };

        let attribute_request = match reader.read_array()? {
            [NO_REQUESTED_ATTRIBUTES] => None,
            [bits] => Some(AttributeRequest {
                attributes: RequestedAttributes::from_bits(bits).ok_or(Error::MalformedChallenge("unknown requested attributes"))?,
                bin_root: BinRoot::from_be_bytes(reader.read_array()?).ok_or(Error::MalformedChallenge("BIN root is not a field element"))?,
            }),
        };
        reader.finish()?;

        Ok(Self {
            nonce,
            current_month,
            origin: authenticated_origin.to_owned(),
            context,
            attribute_request,
            state: PhantomData,
        })
    }
}

impl<State> Challenge<State> {
    #[must_use]
    pub fn nonce(&self) -> [u8; NONCE_BYTE_LEN] {
        self.nonce.0
    }

    #[must_use]
    pub fn current_month(&self) -> YearMonth {
        self.current_month
    }

    #[must_use]
    pub fn context(&self) -> Option<&Context> {
        self.context.as_ref()
    }

    #[must_use]
    pub fn requested_attributes(&self) -> Option<RequestedAttributes> {
        self.attribute_request.map(|request| request.attributes)
    }

    #[must_use]
    pub fn bin_root(&self) -> Option<BinRoot> {
        self.attribute_request.map(|request| request.bin_root)
    }

    #[must_use]
    pub fn nullifier_of(&self, icc_modulus_be_bytes: &[u8]) -> Option<Nullifier> {
        IccModulus::from_be_bytes(icc_modulus_be_bytes).map(|icc_modulus| Nullifier::derive(icc_modulus, self.scope()))
    }

    pub(crate) fn scope(&self) -> Scope {
        Scope::new(&self.origin, self.context.as_ref())
    }
}

struct ChallengeReader<'a> {
    unread: &'a [u8],
}

impl<'a> ChallengeReader<'a> {
    fn read_array<const BYTE_LEN: usize>(&mut self) -> Result<[u8; BYTE_LEN]> {
        let (head, tail) = self.unread.split_first_chunk().ok_or(Error::MalformedChallenge("truncated"))?;
        self.unread = tail;
        Ok(*head)
    }

    fn read_slice(&mut self, byte_len: u8) -> Result<&'a [u8]> {
        let (head, tail) = self.unread.split_at_checked(byte_len.into()).ok_or(Error::MalformedChallenge("truncated"))?;
        self.unread = tail;
        Ok(head)
    }

    fn finish(self) -> Result<()> {
        if self.unread.is_empty() {
            Ok(())
        } else {
            Err(Error::MalformedChallenge("trailing bytes"))
        }
    }
}
