//! The seams implemented on workerd: JavaScript built-ins and the D1 binding.
//!
//! Compiled only for `wasm32`. Everything here is a thin call into the runtime; the logic that
//! uses it lives in host-testable code.

use js_sys::{Date, Reflect, JSON};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use worker::d1::{D1Database, D1PreparedStatement};

use crate::db::{Bind, Db};
use crate::json::{Object, Raw};
use crate::reply::Reply;
use crate::runtime::{Field, JsonFields, Runtime};
use crate::Fault;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = crypto, js_name = randomUUID)]
    fn random_uuid() -> String;
}

/// Turns a thrown JavaScript value into a loggable fault.
pub fn fault(context: &str, error: JsValue) -> Fault {
    let message = error
        .dyn_ref::<js_sys::Error>()
        .map(|e| String::from(e.to_string()))
        .or_else(|| error.as_string())
        .unwrap_or_else(|| format!("{error:?}"));
    Fault::new(format!("{context}: {message}"))
}

pub struct WorkerRuntime;

impl Runtime for WorkerRuntime {
    fn now_ms(&self) -> f64 {
        Date::now()
    }

    fn now_iso(&self) -> String {
        Date::new_0().to_iso_string().into()
    }

    fn parse_date(&self, text: &str) -> f64 {
        Date::parse(text)
    }

    fn random_uuid(&self) -> String {
        random_uuid()
    }

    fn decode_uri(&self, text: &str) -> Option<String> {
        js_sys::decode_uri(text).ok().map(String::from)
    }

    fn decode_uri_component(&self, text: &str) -> Option<String> {
        js_sys::decode_uri_component(text).ok().map(String::from)
    }

    fn url_pathname(&self, pathname: &str) -> String {
        match web_sys::Url::new("http://localhost") {
            Ok(url) => {
                url.set_pathname(pathname);
                url.pathname()
            }
            Err(_) => pathname.to_owned(),
        }
    }

    fn json_normalize(&self, text: &str) -> Option<Raw> {
        let value = JSON::parse(text).ok()?;
        JSON::stringify(&value).ok()?.as_string().map(Raw::trusted)
    }

    fn json_fields(&self, text: &str, keys: &[&str]) -> JsonFields {
        let Ok(body) = JSON::parse(text) else {
            return JsonFields::Invalid;
        };
        if body.is_null() {
            return JsonFields::Null;
        }
        // A string, number or boolean body: `body.key` reads its wrapper's prototype, which
        // defines none of the keys a handler asks for. Reflect.get would throw on a primitive.
        if !body.is_object() {
            return JsonFields::Fields(keys.iter().map(|_| Field::Absent).collect());
        }
        JsonFields::Fields(
            keys.iter()
                .map(|key| match Reflect::get(&body, &JsValue::from_str(key)) {
                    Ok(value) if value.is_undefined() => Field::Absent,
                    Ok(value) => match JSON::stringify(&value).ok().and_then(|text| text.as_string()) {
                        Some(text) => Field::Value(Raw::trusted(text)),
                        None => Field::Unserialisable,
                    },
                    Err(_) => Field::Absent,
                })
                .collect(),
        )
    }
}

/// A D1 binding behind the [`Db`] seam.
pub struct D1(pub D1Database);

impl D1 {
    fn statement(&self, sql: &str, binds: &[Bind]) -> Result<D1PreparedStatement, Fault> {
        let statement = self.0.prepare(sql);
        if binds.is_empty() {
            return Ok(statement);
        }
        let mut values = Vec::with_capacity(binds.len());
        for bind in binds {
            values.push(match bind {
                Bind::Text(text) => JsValue::from_str(text),
                Bind::Json(raw) => JSON::parse(raw.as_str()).map_err(|e| fault("bind value", e))?,
            });
        }
        statement.bind(&values).map_err(|e| Fault::new(format!("D1 bind: {e}")))
    }
}

impl Db for D1 {
    async fn first(&self, sql: &str, binds: &[Bind]) -> Result<Option<Object>, Fault> {
        let promise = self.statement(sql, binds)?.inner().first(None).map_err(|e| fault("D1 first", e))?;
        let row = JsFuture::from(promise).await.map_err(|e| fault("D1 first", e))?;
        if row.is_null() || row.is_undefined() {
            return Ok(None);
        }
        let text = JSON::stringify(&row).map_err(|e| fault("D1 row", e))?;
        Object::parse(&String::from(text)).map(Some)
    }

    async fn all(&self, sql: &str, binds: &[Bind]) -> Result<Vec<Object>, Fault> {
        let promise = self.statement(sql, binds)?.inner().all().map_err(|e| fault("D1 all", e))?;
        let result = JsFuture::from(promise).await.map_err(|e| fault("D1 all", e))?;
        let rows = Reflect::get(&result, &JsValue::from_str("results")).map_err(|e| fault("D1 results", e))?;
        if rows.is_null() || rows.is_undefined() {
            return Ok(Vec::new());
        }
        let text = JSON::stringify(&rows).map_err(|e| fault("D1 rows", e))?;
        Object::parse_array(&String::from(text))
    }

    async fn run(&self, sql: &str, binds: &[Bind]) -> Result<(), Fault> {
        let promise = self.statement(sql, binds)?.inner().run().map_err(|e| fault("D1 run", e))?;
        JsFuture::from(promise).await.map_err(|e| fault("D1 run", e))?;
        Ok(())
    }

    async fn execute(&self, sql: &str, binds: &[Bind]) -> Result<i64, Fault> {
        let promise = self.statement(sql, binds)?.inner().run().map_err(|e| fault("D1 run", e))?;
        let result = JsFuture::from(promise).await.map_err(|e| fault("D1 run", e))?;
        let meta = Reflect::get(&result, &JsValue::from_str("meta")).unwrap_or(JsValue::UNDEFINED);
        if meta.is_null() || meta.is_undefined() {
            return Ok(0);
        }
        let changes = Reflect::get(&meta, &JsValue::from_str("changes")).unwrap_or(JsValue::UNDEFINED);
        Ok(changes.as_f64().map_or(0, |n| n as i64))
    }

    async fn batch(&self, sql: &str, rows: &[Vec<Bind>]) -> Result<(), Fault> {
        let statements = rows.iter().map(|binds| self.statement(sql, binds)).collect::<Result<Vec<_>, _>>()?;
        self.0.batch(statements).await.map_err(|e| Fault::new(format!("D1 batch: {e}")))?;
        Ok(())
    }
}

/// A binding or variable from `env` as a string; `None` when it is not set.
pub fn env_string(env: &worker::Env, name: &str) -> Option<String> {
    Reflect::get(env.as_ref(), &JsValue::from_str(name)).ok().and_then(|value| value.as_string())
}

/// The request URL exactly as the runtime reports it (`request.url`), not re-serialised.
pub fn raw_url(request: &worker::Request) -> String {
    request.inner().url()
}

/// The request method exactly as sent.
pub fn raw_method(request: &worker::Request) -> String {
    request.inner().method()
}

/// Sends a [`Reply`]. A HEAD request gets the same status and headers with no body, which is
/// what Hono does: it routes HEAD as GET and wraps the result in `new Response(null, ...)`.
pub fn respond(reply: Reply, head: bool) -> worker::Result<worker::Response> {
    let builder = worker::Response::builder().with_status(reply.status).with_header("content-type", reply.content_type)?;
    Ok(if head { builder.empty() } else { builder.fixed(reply.body.into_bytes()) })
}
