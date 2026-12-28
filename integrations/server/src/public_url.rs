use std::{fmt, str::FromStr};

use emv::Origin;

use crate::{Error, requests::RequestId};

/// zkCard accepts plain HTTP only from this host: over `adb reverse`, it is the computer on
/// the other end of the USB cable.
const LOOPBACK_HOST: &str = "localhost";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Http,
    Https,
}

impl Protocol {
    fn name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// The server's base URL as the phone reaches it, `http(s)://host[:port]`. Challenges are
/// issued under its [`origin`](PublicUrl::origin), which zkCard derives the same way from
/// the request URL it fetched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicUrl {
    protocol: Protocol,
    origin: Origin,
    /// `None` for the protocol's default port.
    port: Option<u16>,
}

impl PublicUrl {
    /// The host name, without the protocol and the port.
    #[must_use]
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    pub(crate) fn request_url(&self, id: RequestId) -> String {
        format!("{self}/requests/{id}")
    }

    /// The link that opens the request in zkCard.
    pub(crate) fn link(&self, id: RequestId) -> String {
        format!("zkcard://request?u={}", percent_encode(&self.request_url(id)))
    }
}

impl FromStr for PublicUrl {
    type Err = Error;

    /// # Errors
    ///
    /// [`Error::PublicUrl`]: not `http(s)://host[:port]` with a DNS host name and an optional
    /// trailing `/`, or
    /// plain HTTP to a host other than `localhost`.
    fn from_str(s: &str) -> Result<Self, Error> {
        let (protocol, rest) = if let Some(rest) = s.strip_prefix("https://") {
            (Protocol::Https, rest)
        } else if let Some(rest) = s.strip_prefix("http://") {
            (Protocol::Http, rest)
        } else {
            return Err(Error::PublicUrl("not http:// or https://"));
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (
                host,
                Some(port.parse::<u16>().ok().filter(|&p| p != 0).ok_or(Error::PublicUrl("invalid port"))?),
            ),
            None => (authority, None),
        };
        let origin = Origin::try_from(host).map_err(|_| Error::PublicUrl("a DNS host name, with no path, query or user"))?;
        if protocol == Protocol::Http && origin.as_ref() != LOOPBACK_HOST {
            return Err(Error::PublicUrl("zkCard accepts plain HTTP only from localhost"));
        }
        Ok(Self {
            protocol,
            origin,
            port: port.filter(|&p| p != protocol.default_port()),
        })
    }
}

impl fmt::Display for PublicUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.protocol.name(), self.origin.as_ref())?;
        match self.port {
            Some(port) => write!(f, ":{port}"),
            None => Ok(()),
        }
    }
}

/// RFC 3986: every byte but the unreserved characters.
fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}
