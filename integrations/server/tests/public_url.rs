use zkcard_verifier::{Error, PublicUrl};

#[test]
fn origin_is_the_host_name_without_the_port() {
    for (url, origin, canonical) in [
        ("http://localhost:8080", "localhost", "http://localhost:8080"),
        ("http://localhost:80/", "localhost", "http://localhost"),
        ("https://Verifier.Example/", "verifier.example", "https://verifier.example"),
        ("https://verifier.example:443", "verifier.example", "https://verifier.example"),
        ("https://verifier.example:8443", "verifier.example", "https://verifier.example:8443"),
    ] {
        let parsed: PublicUrl = url.parse().unwrap();
        assert_eq!((parsed.origin().as_ref(), parsed.to_string()), (origin, canonical.to_owned()), "{url}");
    }
}

#[test]
fn other_urls_are_errors() {
    for url in [
        "localhost:8080",
        "ftp://verifier.example",
        "http://verifier.example",
        "http://192.168.1.2:8080",
        "http://127.0.0.1:8080",
        "https://192.168.1.2",
        "https://",
        "https://verifier.example/path",
        "https://verifier.example?query",
        "https://user@verifier.example",
        "https://verifier.example:0",
        "https://verifier.example:65536",
        "https://verifier.example:",
        "https://[::1]:8080",
    ] {
        let err = url.parse::<PublicUrl>().unwrap_err();
        assert!(matches!(err, Error::PublicUrl(_)), "{url}: {err}");
    }
}
