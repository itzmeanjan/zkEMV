use emv::{BinTable, Error, Result};
use serde_json::{Value, json};

const TREE_SLOT_COUNT: u64 = 1 << 24;
const PAN_PREFIX_COUNT: u64 = 1_000_000_000_000;
const MAX_BRAND_COUNT: usize = 255;

fn range_json(slot: u64, low: u64, high: u64, brand: &str) -> Value {
    json!({"slot": slot, "low": low, "high": high, "country": 208, "type": "debit", "brand": brand, "commercial": false})
}

fn table_json(ranges: &[Value]) -> Value {
    json!({
        "source": {"repository": "https://example.org/bins"},
        "tree": {"depth": 24, "prefix_digits": 12},
        "brands": ["VISA", "VISA/DANKORT"],
        "ranges": ranges,
    })
}

fn valid_table_json() -> Value {
    table_json(&[range_json(0, 100, 199, "VISA"), range_json(1, 200, 299, "VISA")])
}

fn altered(object_pointer: &str, field: &str, value: Value) -> Value {
    let mut table = valid_table_json();
    table.pointer_mut(object_pointer).unwrap()[field] = value;
    table
}

fn load(table: &Value) -> Result<BinTable> {
    BinTable::from_json(table.to_string().as_bytes())
}

fn rejection_reason(loaded: Result<BinTable>) -> &'static str {
    match loaded {
        Err(Error::InvalidBinTable(reason)) => reason,
        other => panic!("accepted or failed otherwise: {other:?}"),
    }
}

#[test]
fn malformed_tables_are_rejected() {
    assert!(load(&valid_table_json()).is_ok());
    assert_eq!(rejection_reason(BinTable::from_json(b"not json")), "not JSON");

    let too_many_brands: Vec<String> = (0..=MAX_BRAND_COUNT).map(|number| format!("brand {number}")).collect();
    let cases = [
        ("no tree", json!({"brands": [], "ranges": []})),
        ("tree depth or prefix digits are not this crate's", altered("/tree", "depth", json!(20))),
        ("tree depth or prefix digits are not this crate's", altered("/tree", "prefix_digits", json!(8))),
        ("tree leaf or node is not this crate's", altered("/tree", "leaf", json!("low"))),
        ("tree leaf or node is not this crate's", altered("/tree", "node", json!("SHA-256"))),
        ("no brands array", altered("", "brands", Value::Null)),
        ("brand is not a string", altered("", "brands", json!([1]))),
        ("brand is empty", altered("", "brands", json!(["VISA", ""]))),
        ("a brand is listed twice", altered("", "brands", json!(["VISA", "VISA"]))),
        ("more than 255 brands", altered("", "brands", json!(too_many_brands))),
        ("no ranges array", altered("", "ranges", Value::Null)),
        ("range field missing or not an integer", altered("/ranges/0", "low", json!("100"))),
        ("slot out of the tree", altered("/ranges/0", "slot", json!(TREE_SLOT_COUNT))),
        ("country must be an ISO 3166-1 numeric code", altered("/ranges/0", "country", json!(0))),
        ("type must be credit, debit or prepaid", altered("/ranges/0", "type", json!("charge"))),
        ("brand missing or not in the brand list", altered("/ranges/0", "brand", json!("AMEX"))),
        ("commercial must be a boolean", altered("/ranges/0", "commercial", json!(0))),
        (
            "range bounds must be 12-digit prefixes, low at most high",
            table_json(&[range_json(0, 200, 100, "VISA")]),
        ),
        (
            "range bounds must be 12-digit prefixes, low at most high",
            table_json(&[range_json(0, 100, PAN_PREFIX_COUNT, "VISA")]),
        ),
        (
            "two ranges share a slot",
            table_json(&[range_json(0, 100, 199, "VISA"), range_json(0, 200, 299, "VISA")]),
        ),
        (
            "ranges overlap",
            table_json(&[range_json(0, 100, 200, "VISA"), range_json(1, 200, 299, "VISA")]),
        ),
        (
            "ranges overlap",
            table_json(&[range_json(0, 100, 100, "VISA"), range_json(1, 100, 100, "VISA")]),
        ),
    ];
    for (expected_reason, table) in &cases {
        assert_eq!(rejection_reason(load(table)), *expected_reason, "{table}");
    }
}

#[test]
fn root_is_optional_but_must_match() {
    let mut table = table_json(&[range_json(0, 100, 199, "VISA")]);
    let root = load(&table).unwrap().root();
    table["tree"]["root"] = json!(const_hex::encode(root.to_be_bytes()));
    assert_eq!(load(&table).unwrap().root(), root);

    table["ranges"][0]["high"] = json!(200);
    assert_eq!(rejection_reason(load(&table)), "root differs from the ranges' tree");
    for malformed_root in [json!("00"), json!("ff".repeat(32)), json!("not hex"), json!(0), Value::Null] {
        table["tree"]["root"] = malformed_root;
        assert_eq!(rejection_reason(load(&table)), "root is not a 32-byte hex field element");
    }
}

#[test]
fn published_table_loads_and_matches_its_root() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../resources/data/bin-table.json");
    let json = std::fs::read(path).unwrap();
    let table = BinTable::from_json(&json).unwrap();
    let document: Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(document["tree"]["root"], const_hex::encode(table.root().to_be_bytes()));
}
