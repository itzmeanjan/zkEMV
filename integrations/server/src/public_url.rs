use std::{fmt, str::FromStr};

use crate::{Error, requests::RequestId};

/// zkCard accepts plain HTTP only from these: over `adb reverse`, they are the computer on
/// the other end of the USB cable.
const LOOPBACK_HOSTS: [&str; 2] = ["localhost", "127.0.0.1"];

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
    host: String,
    /// `None` for the protocol's default port.
    port: Option<u16>,
}

impl PublicUrl {
    /// `host`, or `host:port` for a port other than the protocol's default.
    #[must_use]
    pub fn origin(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{port}", self.host),
            None => self.host.clone(),
        }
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
    /// [`Error::PublicUrl`]: not `http(s)://host[:port]` with an optional trailing `/`, or
    /// plain HTTP to a host other than `localhost` or `127.0.0.1`.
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
        if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
            return Err(Error::PublicUrl("a host name or IPv4 address, with no path, query or user"));
        }
        let host = host.to_ascii_lowercase();
        if protocol == Protocol::Http && !LOOPBACK_HOSTS.contains(&host.as_str()) {
            return Err(Error::PublicUrl("zkCard accepts plain HTTP only from localhost or 127.0.0.1"));
        }
        Ok(Self {
            protocol,
            host,
            port: port.filter(|&p| p != protocol.default_port()),
        })
    }
}

impl fmt::Display for PublicUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.protocol.name(), self.origin())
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
