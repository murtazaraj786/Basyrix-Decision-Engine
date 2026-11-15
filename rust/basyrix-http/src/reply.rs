//! The response a handler decides on, independent of the runtime that sends it.

use crate::json::{Object, Raw};

pub const JSON: &str = "application/json";
/// What Hono's `c.text()` sends.
pub const TEXT: &str = "text/plain; charset=UTF-8";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

impl Reply {
    /// `c.json(value, status)` for a JSON text that is already serialised.
    pub fn json(status: u16, body: impl Into<String>) -> Self {
        Reply { status, content_type: JSON, body: body.into() }
    }

    /// `c.json({ detail }, status)`: the error shape every Basyrix API uses.
    pub fn detail(status: u16, detail: &str) -> Self {
        let mut body = Object::new();
        body.set("detail", Raw::string(detail));
        Reply::json(status, body.to_json())
    }

    pub fn text(status: u16, body: &str) -> Self {
        Reply { status, content_type: TEXT, body: body.to_owned() }
    }

    /// Hono's default `notFound` handler.
    pub fn not_found() -> Self {
        Reply::text(404, "404 Not Found")
    }

    /// Hono's default `onError` handler.
    pub fn internal_error() -> Self {
        Reply::text(500, "Internal Server Error")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_is_a_single_key_object() {
        let reply = Reply::detail(404, "no saved workflow 'a\"b'");
        assert_eq!(reply.status, 404);
        assert_eq!(reply.content_type, "application/json");
        assert_eq!(reply.body, r#"{"detail":"no saved workflow 'a\"b'"}"#);
    }

    #[test]
    fn hono_defaults() {
        assert_eq!(Reply::not_found(), Reply { status: 404, content_type: "text/plain; charset=UTF-8", body: "404 Not Found".into() });
        assert_eq!(Reply::internal_error().body, "Internal Server Error");
        assert_eq!(Reply::internal_error().status, 500);
    }
}
