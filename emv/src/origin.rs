use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

use crate::{Error, Result};

const LABEL_SEPARATOR: char = '.';

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin(String);

impl TryFrom<&str> for Origin {
    type Error = Error;

    fn try_from(host_name: &str) -> Result<Self> {
        Uts46::new()
            .to_ascii(host_name.as_bytes(), AsciiDenyList::STD3, Hyphens::CheckFirstLast, DnsLength::Verify)
            .ok()
            .filter(|ascii_name| {
                let top_level_label = ascii_name.rsplit(LABEL_SEPARATOR).next();
                top_level_label.is_some_and(|label| !label.starts_with(|character: char| character.is_ascii_digit()))
            })
            .map(|ascii_name| Self(ascii_name.into_owned()))
            .ok_or(Error::InvalidOrigin)
    }
}

impl AsRef<str> for Origin {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
