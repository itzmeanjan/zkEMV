use emv::{Error, Origin, Result};

const RFC_3492_SECTION_7_1_SAMPLES: [(&str, &str, &str); 17] = [
    (
        "A",
        "\u{644}\u{64a}\u{647}\u{645}\u{627}\u{628}\u{62a}\u{643}\u{644}\u{645}\u{648}\u{634}\u{639}\u{631}\u{628}\u{64a}\u{61f}",
        "egbpdaj6bu4bxfgehfvwxn",
    ),
    (
        "B",
        "\u{4ed6}\u{4eec}\u{4e3a}\u{4ec0}\u{4e48}\u{4e0d}\u{8bf4}\u{4e2d}\u{6587}",
        "ihqwcrb4cv8a8dqg056pqjye",
    ),
    (
        "C",
        "\u{4ed6}\u{5011}\u{7232}\u{4ec0}\u{9ebd}\u{4e0d}\u{8aaa}\u{4e2d}\u{6587}",
        "ihqwctvzc91f659drss3x8bo0yb",
    ),
    ("D", "Pro\u{10d}prost\u{11b}nemluv\u{ed}\u{10d}esky", "Proprostnemluvesky-uyb24dma41a"),
    (
        "E",
        "\u{5dc}\u{5de}\u{5d4}\u{5d4}\u{5dd}\u{5e4}\u{5e9}\u{5d5}\u{5d8}\u{5dc}\u{5d0}\u{5de}\u{5d3}\u{5d1}\u{5e8}\u{5d9}\u{5dd}\u{5e2}\u{5d1}\u{5e8}\u{5d9}\u{5ea}",
        "4dbcagdahymbxekheh6e0a7fei0b",
    ),
    (
        "F",
        "\u{92f}\u{939}\u{932}\u{94b}\u{917}\u{939}\u{93f}\u{928}\u{94d}\u{926}\u{940}\u{915}\u{94d}\u{92f}\u{94b}\u{902}\u{928}\u{939}\u{940}\u{902}\u{92c}\u{94b}\u{932}\u{938}\u{915}\u{924}\u{947}\u{939}\u{948}\u{902}",
        "i1baa7eci9glrd9b2ae1bj0hfcgg6iyaf8o0a1dig0cd",
    ),
    (
        "G",
        "\u{306a}\u{305c}\u{307f}\u{3093}\u{306a}\u{65e5}\u{672c}\u{8a9e}\u{3092}\u{8a71}\u{3057}\u{3066}\u{304f}\u{308c}\u{306a}\u{3044}\u{306e}\u{304b}",
        "n8jok5ay5dzabd5bym9f0cm5685rrjetr6pdxa",
    ),
    (
        "I",
        "\u{43f}\u{43e}\u{447}\u{435}\u{43c}\u{443}\u{436}\u{435}\u{43e}\u{43d}\u{438}\u{43d}\u{435}\u{433}\u{43e}\u{432}\u{43e}\u{440}\u{44f}\u{442}\u{43f}\u{43e}\u{440}\u{443}\u{441}\u{441}\u{43a}\u{438}",
        "b1abfaaepdrnnbgefbaDotcwatmq2g4l",
    ),
    (
        "J",
        "Porqu\u{e9}nopuedensimplementehablarenEspa\u{f1}ol",
        "PorqunopuedensimplementehablarenEspaol-fmd56a",
    ),
    (
        "K",
        "T\u{1ea1}isaoh\u{1ecd}kh\u{f4}ngth\u{1ec3}ch\u{1ec9}n\u{f3}iti\u{1ebf}ngVi\u{1ec7}t",
        "TisaohkhngthchnitingVit-kjcr8268qyxafd2f1b9g",
    ),
    ("L", "3\u{5e74}B\u{7d44}\u{91d1}\u{516b}\u{5148}\u{751f}", "3B-ww4c5e180e575a65lsy2b"),
    (
        "M",
        "\u{5b89}\u{5ba4}\u{5948}\u{7f8e}\u{6075}-with-SUPER-MONKEYS",
        "-with-SUPER-MONKEYS-pc58ag80a8qai00g7n9n",
    ),
    (
        "N",
        "Hello-Another-Way-\u{305d}\u{308c}\u{305e}\u{308c}\u{306e}\u{5834}\u{6240}",
        "Hello-Another-Way--fc4qua05auwb3674vfr0b",
    ),
    ("O", "\u{3072}\u{3068}\u{3064}\u{5c4b}\u{6839}\u{306e}\u{4e0b}2", "2-u9tlzr9756bt3uc0v"),
    ("P", "Maji\u{3067}Koi\u{3059}\u{308b}5\u{79d2}\u{524d}", "MajiKoi5-783gue6qz075azm5e"),
    ("Q", "\u{30d1}\u{30d5}\u{30a3}\u{30fc}de\u{30eb}\u{30f3}\u{30d0}", "de-jg4avhby1noc0d"),
    ("R", "\u{305d}\u{306e}\u{30b9}\u{30d4}\u{30fc}\u{30c9}\u{3067}", "d9juau41awczczp"),
];
const RFC_3492_SAMPLE_H_OVER_63_OCTETS: (&str, &str) = (
    "\u{c138}\u{acc4}\u{c758}\u{baa8}\u{b4e0}\u{c0ac}\u{b78c}\u{b4e4}\u{c774}\u{d55c}\u{ad6d}\u{c5b4}\u{b97c}\u{c774}\u{d574}\u{d55c}\u{b2e4}\u{ba74}\u{c5bc}\u{b9c8}\u{b098}\u{c88b}\u{c744}\u{ae4c}",
    "989aomsvi5e83db1d2a355cv1e0vak1dwrv93d5xbh15a0dt30a5jpsd879ccm6fea98c",
);
const RFC_3492_SAMPLE_S_NOT_A_HOST_NAME: (&str, &str) = ("-> $1.00 <-", "-> $1.00 <--");

#[test]
fn rfc_3492_samples_have_the_published_punycode() -> Result<()> {
    for (sample, unicode_label, punycode) in RFC_3492_SECTION_7_1_SAMPLES {
        let canonical_name = format!("xn--{}.example", punycode.to_ascii_lowercase());
        for form in [format!("{unicode_label}.example"), format!("xn--{punycode}.example"), canonical_name.clone()] {
            assert_eq!(Origin::try_from(form.as_str())?.as_ref(), canonical_name, "sample {sample}: {form}");
        }
    }
    Ok(())
}

#[test]
fn rfc_3492_samples_that_are_not_dns_labels_are_rejected() {
    for (label, punycode) in [RFC_3492_SAMPLE_H_OVER_63_OCTETS, RFC_3492_SAMPLE_S_NOT_A_HOST_NAME] {
        for form in [format!("{label}.example"), format!("xn--{punycode}.example")] {
            assert!(matches!(Origin::try_from(form.as_str()), Err(Error::InvalidOrigin)), "{form}");
        }
    }
}

#[test]
fn rfc_5890_u_label_and_a_label_are_equivalent_in_any_case() -> Result<()> {
    let a_label = Origin::try_from("xn--bcher-kva.example")?;
    for equivalent in ["b\u{fc}cher.example", "B\u{dc}CHER.example", "Xn--Bcher-KVA.example"] {
        assert_eq!(Origin::try_from(equivalent)?, a_label, "{equivalent}");
    }
    Ok(())
}

#[test]
fn rfc_5890_u_label_is_in_normalization_form_c() -> Result<()> {
    assert_eq!(Origin::try_from("bu\u{308}cher.example")?, Origin::try_from("b\u{fc}cher.example")?);
    Ok(())
}

#[test]
fn rfc_5890_fake_a_labels_are_rejected() {
    for (reason, fake_a_label) in [
        ("not the output of Punycode", "xn--a"),
        ("no Punycode after the prefix", "xn--"),
        ("encodes an ASCII label", "xn--example-"),
        ("encodes a label that is not in form C", "xn--bucher-xyd"),
        ("encodes an uppercase letter", "xn--bcher-2pa"),
    ] {
        let host_name = format!("{fake_a_label}.example");
        assert!(
            matches!(Origin::try_from(host_name.as_str()), Err(Error::InvalidOrigin)),
            "{reason}: {host_name}"
        );
    }
}
