use serde_json::Value;
pub fn catalog() -> Value {
    serde_json::from_str(include_str!("../../../../integrations/catalog.json")).expect("checked-in catalog JSON")
}
pub fn provider(id: &str) -> Option<Value> {
    catalog()["items"].as_array()?.iter().find(|v| v["id"] == id).cloned()
}
#[test]
fn curated_catalog_is_unique_and_honest() {
    let c = catalog();
    let items = c["items"].as_array().unwrap();
    assert_eq!(items.len(), 100);
    let mut ids = std::collections::BTreeSet::new();
    for item in items {
        assert!(ids.insert(item["id"].as_str().unwrap()));
        assert!(item["docs"].as_str().unwrap().starts_with("https://"));
        assert!(matches!(item["mode"].as_str().unwrap(), "native" | "webhook" | "sdk" | "content"));
    }
}
