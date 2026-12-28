use emv::{Error, Origin, Result};

#[test]
fn every_form_of_a_host_name_gives_one_origin() -> Result<()> {
    let forms_by_canonical_name = [
        ("example.com", ["example.com", "Example.com", "EXAMPLE.COM", "ｅｘａｍｐｌｅ。com"]),
        (
            "xn--bcher-kva.example",
            ["bücher.example", "BÜCHER.example", "bu\u{308}cher.example", "XN--BCHER-KVA.example"],
        ),
    ];
    for (canonical_name, forms) in forms_by_canonical_name {
        for form in forms {
            assert_eq!(Origin::try_from(form)?.as_ref(), canonical_name, "{form}");
        }
    }
    Ok(())
}

#[test]
fn hyphens_inside_a_label_are_accepted() -> Result<()> {
    assert_eq!(Origin::try_from("r3---sn.example")?.as_ref(), "r3---sn.example");
    Ok(())
}

#[test]
fn different_host_names_give_different_origins() -> Result<()> {
    for (one_name, other_name) in [
        ("example.com", "www.example.com"),
        ("bücher.example", "bucher.example"),
        ("straße.example", "strasse.example"),
    ] {
        assert_ne!(Origin::try_from(one_name)?, Origin::try_from(other_name)?);
    }
    Ok(())
}

#[test]
fn text_that_is_not_a_dns_host_name_is_rejected() {
    let too_long_label = format!("{}.example", "x".repeat(64));
    let too_long_name = ["x"; 128].join(".");
    let invalid_origins = [
        "",
        ".",
        "example..com",
        "example.com.",
        " example.com",
        "https://example.com",
        "example.com:443",
        "example.com/path",
        "user@example.com",
        "ex%61mple.com",
        "ex_ample.com",
        "-example.com",
        "xn--a.example",
        "127.0.0.1",
        "127.1",
        "0x7f.0x1",
        "2130706433",
        "１２７.0.0.1",
        "[::1]",
        &too_long_label,
        &too_long_name,
    ];
    for invalid_origin in invalid_origins {
        assert!(matches!(Origin::try_from(invalid_origin), Err(Error::InvalidOrigin)), "{invalid_origin:?}");
    }
}
