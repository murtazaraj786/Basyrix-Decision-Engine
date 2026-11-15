//! The seam to D1.
//!
//! Rows come back as ordered objects in the column order D1 reports, because the TypeScript
//! handlers spread `SELECT *` rows straight into responses and callers see that order.

use crate::json::{Object, Raw};
use crate::Fault;

/// A value bound to a `?` placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bind {
    Text(String),
    /// Bound as the JavaScript value this JSON parses to. The TypeScript handlers bind request
    /// values without checking their type, and D1 has its own rules for each (a number is stored
    /// as a float, `true` as 1, a byte array as a blob, a plain object is refused). Handing D1
    /// the same JavaScript value is the only way to get the same result for all of them.
    Json(Raw),
}

impl Bind {
    pub fn text(value: impl Into<String>) -> Self {
        Bind::Text(value.into())
    }

    pub fn int(value: i64) -> Self {
        Bind::Json(Raw::trusted(value.to_string()))
    }
}

#[allow(async_fn_in_trait)] // Workers are single-threaded: these futures are never sent anywhere.
pub trait Db {
    /// `prepare(sql).bind(...).first()`.
    async fn first(&self, sql: &str, binds: &[Bind]) -> Result<Option<Object>, Fault>;
    /// `prepare(sql).bind(...).all()`, the `results` array.
    async fn all(&self, sql: &str, binds: &[Bind]) -> Result<Vec<Object>, Fault>;
    /// `prepare(sql).bind(...).run()`.
    async fn run(&self, sql: &str, binds: &[Bind]) -> Result<(), Fault>;
    /// `prepare(sql).bind(...).run()`, returning `Number(result.meta?.changes ?? 0)`.
    async fn execute(&self, sql: &str, binds: &[Bind]) -> Result<i64, Fault> {
        let _ = (sql, binds);
        Err(Fault::new("this database double does not report changes"))
    }
    /// `db.batch(rows.map((binds) => statement.bind(...binds)))`: one statement, many rows, in
    /// one transaction.
    async fn batch(&self, sql: &str, rows: &[Vec<Bind>]) -> Result<(), Fault> {
        for binds in rows {
            self.run(sql, binds).await?;
        }
        Ok(())
    }
}
