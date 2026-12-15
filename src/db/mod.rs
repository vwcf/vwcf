//! D1 in place of upstream's Diesel connection pool.
//!
//! The schema is upstream's own (see `migrations/`). Models keep upstream's names and method
//! signatures; their bodies are SQL. Several statements that must succeed together go
//! through [`DbConn::batch`], which D1 runs as one transaction.

use axum::{extract::FromRequestParts, http::request::Parts};
use chrono::NaiveDateTime;
use serde::de::DeserializeOwned;
use wasm_bindgen::JsValue;
use worker::{D1Database, D1PreparedStatement};

use crate::error::Error;

pub mod models;

pub struct DbConn {
    db: D1Database,
}

impl DbConn {
    pub fn get() -> Result<Self, Error> {
        Ok(Self {
            db: crate::env().d1("DB")?,
        })
    }

    pub fn query(&self, sql: impl Into<String>) -> Query<'_> {
        Query {
            conn: self,
            sql: sql.into(),
            params: Vec::new(),
        }
    }

    /// Runs the queries in order as one transaction and returns each statement's result.
    pub async fn batch_results(&self, queries: Vec<Query<'_>>) -> Result<Vec<worker::D1Result>, Error> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        let statements = queries.iter().map(Query::statement).collect::<Result<Vec<_>, _>>()?;
        let results = self.db.batch(statements).await?;
        for result in &results {
            if let Some(e) = result.error() {
                return Err(Error::new("Database error", e));
            }
        }
        Ok(results)
    }

    /// Runs the queries in order as one transaction.
    pub async fn batch(&self, queries: Vec<Query<'_>>) -> Result<(), Error> {
        drop(self.batch_results(queries).await?);
        Ok(())
    }
}

impl<S: Send + Sync> FromRequestParts<S> for DbConn {
    type Rejection = Error;

    async fn from_request_parts(_parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Self::get()
    }
}

pub async fn get_sql_server_version(conn: &DbConn) -> String {
    // Cloudflare D1 blocks SQLite's `sqlite_version()` function, so verify connectivity with a
    // lightweight query instead of showing an error or "Unknown".
    #[derive(Deserialize)]
    struct PingRow {
        ok: i32,
    }
    match conn.query("SELECT 1 AS ok").first::<PingRow>().await {
        Ok(Some(row)) if row.ok == 1 => String::new(),
        _ => String::from("Unreachable"),
    }
}

pub struct Query<'a> {
    conn: &'a DbConn,
    sql: String,
    params: Vec<JsValue>,
}

impl Query<'_> {
    #[must_use]
    pub fn bind(mut self, value: impl ToSql) -> Self {
        self.params.push(value.to_sql());
        self
    }

    fn statement(&self) -> Result<D1PreparedStatement, Error> {
        Ok(self.conn.db.prepare(&self.sql).bind(&self.params)?)
    }

    /// All rows, as structs with fields named like the columns.
    pub async fn all<T: DeserializeOwned>(self) -> Result<Vec<T>, Error> {
        Ok(self.statement()?.all().await?.results()?)
    }

    /// The first row, if any.
    pub async fn first<T: DeserializeOwned>(self) -> Result<Option<T>, Error> {
        Ok(self.statement()?.first(None).await?)
    }

    /// Runs the statement and returns the number of changed rows.
    pub async fn execute(self) -> Result<usize, Error> {
        let result = self.statement()?.run().await?;
        Ok(result.meta()?.and_then(|meta| meta.changes).unwrap_or_default())
    }
}

/// A value that can be bound to a query parameter.
pub trait ToSql {
    fn to_sql(&self) -> JsValue;
}

impl<T: ToSql + ?Sized> ToSql for &T {
    fn to_sql(&self) -> JsValue {
        (**self).to_sql()
    }
}

impl<T: ToSql> ToSql for Option<T> {
    fn to_sql(&self) -> JsValue {
        self.as_ref().map_or(JsValue::NULL, ToSql::to_sql)
    }
}

impl ToSql for str {
    fn to_sql(&self) -> JsValue {
        JsValue::from_str(self)
    }
}

impl ToSql for String {
    fn to_sql(&self) -> JsValue {
        JsValue::from_str(self)
    }
}

impl ToSql for i32 {
    fn to_sql(&self) -> JsValue {
        JsValue::from_f64(f64::from(*self))
    }
}

impl ToSql for i64 {
    fn to_sql(&self) -> JsValue {
        #[expect(
            clippy::cast_precision_loss,
            reason = "SQLite integer sizes here are well within f64's 2^53 exact range"
        )]
        JsValue::from_f64(*self as f64)
    }
}

impl ToSql for bool {
    fn to_sql(&self) -> JsValue {
        JsValue::from_f64(if *self {
            1.0
        } else {
            0.0
        })
    }
}

impl ToSql for [u8] {
    fn to_sql(&self) -> JsValue {
        js_sys::Uint8Array::from(self).into()
    }
}

impl ToSql for Vec<u8> {
    fn to_sql(&self) -> JsValue {
        self.as_slice().to_sql()
    }
}

/// Dates are stored as text, in the same format Diesel uses for SQLite.
impl ToSql for NaiveDateTime {
    fn to_sql(&self) -> JsValue {
        JsValue::from_str(&self.format(sqlite::DATETIME_FORMAT).to_string())
    }
}

/// Binds ID newtypes as their string value.
macro_rules! id_to_sql {
    ($($id:ty),+ $(,)?) => {$(
        impl $crate::db::ToSql for $id {
            fn to_sql(&self) -> wasm_bindgen::JsValue {
                wasm_bindgen::JsValue::from_str(&self.to_string())
            }
        }
    )+};
}
pub(crate) use id_to_sql;

/// Safe chunk size for `IN (...)` lists, staying below D1's 100-parameter limit per statement.
pub const MAX_IN_PARAMS: usize = 80;

/// Extracts all rows from a batched `D1Result`.
pub fn rows<T: DeserializeOwned>(result: &worker::D1Result) -> Result<Vec<T>, Error> {
    Ok(result.results()?)
}

/// Extracts the first row from a batched `D1Result`, if any.
pub fn first_row<T: DeserializeOwned>(result: &worker::D1Result) -> Result<Option<T>, Error> {
    Ok(result.results()?.into_iter().next())
}

/// Builds `?, ?, ?` for an `IN (...)` list.
pub fn placeholders(count: usize) -> String {
    vec!["?"; count].join(", ")
}

/// Serde helpers for SQLite values as D1 returns them.
pub mod sqlite {
    use chrono::NaiveDateTime;
    use serde::{Deserialize, Deserializer, de::Error};

    pub const DATETIME_FORMAT: &str = "%Y-%m-%d %H:%M:%S%.f";

    fn parse_datetime<E: Error>(value: &str) -> Result<NaiveDateTime, E> {
        NaiveDateTime::parse_from_str(value, DATETIME_FORMAT)
            .or_else(|_| NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f"))
            .map_err(E::custom)
    }

    pub fn datetime<'de, D: Deserializer<'de>>(deserializer: D) -> Result<NaiveDateTime, D::Error> {
        parse_datetime(&String::deserialize(deserializer)?)
    }

    pub fn opt_datetime<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<NaiveDateTime>, D::Error> {
        Option::<String>::deserialize(deserializer)?.map(|value| parse_datetime(&value)).transpose()
    }

    /// Booleans are stored as 0 and 1.
    pub fn bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
        Ok(i64::deserialize(deserializer)? != 0)
    }

    /// Optional booleans are stored as NULL, 0, or 1.
    pub fn opt_bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<bool>, D::Error> {
        Ok(Option::<i64>::deserialize(deserializer)?.map(|v| v != 0))
    }
}
