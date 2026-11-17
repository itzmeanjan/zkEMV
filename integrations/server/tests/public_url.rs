use zkcard_verifier::{Error, PublicUrl};

#[test]
fn origin_is_the_host_and_any_port_but_the_default() {
    for (url, origin, canonical) in [
        ("http://localhost:8080", "localhost:8080", "http://localhost:8080"),
        ("http://127.0.0.1:80/", "127.0.0.1", "http://127.0.0.1"),
        ("https://Verifier.Example/", "verifier.example", "https://verifier.example"),
        ("https://verifier.example:443", "verifier.example", "https://verifier.example"),
        ("https://verifier.example:8443", "verifier.example:8443", "https://verifier.example:8443"),
    ] {
        let parsed: PublicUrl = url.parse().unwrap();
        assert_eq!((parsed.origin(), parsed.to_string()), (origin.to_owned(), canonical.to_owned()), "{url}");
    }
}

#[test]
fn other_urls_are_errors() {
    for url in [
        "localhost:8080",
        "ftp://verifier.example",
        "http://verifier.example",
        "http://192.168.1.2:8080",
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
