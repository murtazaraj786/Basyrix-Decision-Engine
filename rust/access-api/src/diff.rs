//! Semantic comparison of two blueprints: added, removed and changed entities with field-level
//! before/after, matched by ID so edits are not mistaken for remove-and-add.
use crate::model::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn flat(bp: &Blueprint) -> BTreeMap<String, (String, String, Value)> {
    let mut m = BTreeMap::new();
    let mut put = |cat: &str, id: &str, title: &str, v: Value| {
        m.insert(format!("{cat}:{id}"), (cat.to_owned(), title.to_owned(), v));
    };
    put("Blueprint", "settings", "Blueprint settings", json!({"metadata":bp.metadata,"settings":bp.settings}));
    for g in &bp.groups {
        put("Groups", &g.id, &g.name, serde_json::to_value(g).unwrap_or_default());
    }
    for p in &bp.personas {
        let mut v = serde_json::to_value(p).unwrap_or_default();
        if let Some(o) = v.as_object_mut() {
            o.remove("gdap");
            o.remove("lighthouse");
            o.remove("cipp");
        }
        put("Personas", &p.id, &p.name, v);
        for mp in crate::scope::mappings_of(p) {
            put(&mp.provider, &mp.key(), &format!("{} / {}", p.name, mp.role), serde_json::to_value(&mp).unwrap_or_default());
        }
    }
    for c in &bp.customer_profiles {
        put("Customers", &c.id, &c.name, serde_json::to_value(c).unwrap_or_default());
    }
    m
}
fn leaves(prefix: &str, v: &Value, out: &mut BTreeMap<String, String>) {
    match v {
        Value::Object(o) => {
            o.iter().for_each(|(k, x)| leaves(&if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") }, x, out))
        }
        other => {
            out.insert(prefix.to_owned(), other.to_string());
        }
    }
}
pub fn diff(before: &Blueprint, after: &Blueprint) -> Vec<Value> {
    let (a, b) = (flat(before), flat(after));
    let mut out = vec![];
    for (k, (cat, title, v)) in &b {
        match a.get(k) {
            None => out.push(json!({"id":k,"category":cat,"title":title,"kind":"Added","fields":[]})),
            Some((_, _, old)) if old != v => {
                let (mut x, mut y) = (BTreeMap::new(), BTreeMap::new());
                leaves("", old, &mut x);
                leaves("", v, &mut y);
                let names: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
                let fields: Vec<Value> = names
                    .into_iter()
                    .filter(|n| x.get(*n) != y.get(*n))
                    .map(|n| json!({"name":n,"before":x.get(n),"after":y.get(n)}))
                    .collect();
                out.push(json!({"id":k,"category":cat,"title":title,"kind":"Changed","fields":fields}));
            }
            _ => {}
        }
    }
    for (k, (cat, title, _)) in &a {
        if !b.contains_key(k) {
            out.push(json!({"id":k,"category":cat,"title":title,"kind":"Removed","fields":[]}));
        }
    }
    out
}
