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

    /// Runs the queries in order as one transaction.
    pub async fn batch(&self, queries: Vec<Query<'_>>) -> Result<(), Error> {
        let statements = queries.iter().map(Query::statement).collect::<Result<Vec<_>, _>>()?;
        for result in self.db.batch(statements).await? {
            if let Some(e) = result.error() {
                return Err(Error::new("Database error", e));
            }
        }
        Ok(())
    }
}

impl<S: Send + Sync> FromRequestParts<S> for DbConn {
    type Rejection = Error;

    async fn from_request_parts(_parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Self::get()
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

    /// All rows, as tuples in column order.
    pub async fn tuples<T: DeserializeOwned>(self) -> Result<Vec<T>, Error> {
        let rows = self.statement()?.raw_js_value().await?;
        rows.into_iter()
            .map(|row| serde_wasm_bindgen::from_value(row).map_err(|e| Error::new("Database error", e.to_string())))
            .collect()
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
}
