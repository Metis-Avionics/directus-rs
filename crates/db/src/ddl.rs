//! The DDL emitter — the fork's knex schema-builder surface, per dialect.
//!
//! Mirrors the fork's schema-management write path (`api/src/services/fields.ts`
//! `addColumnToTable` routing into knex `table.*` builders, and
//! `api/src/services/relations.ts`'s `alterTable` foreign-key builder) through
//! the knex-3.1.0 SQL compiler output the fork actually executes. knex 3.1.0
//! is the fork's pinned version (`crates/db CONTRACT.toml` dialect vocabulary
//! cites its ` SUPPORTED_CLIENTS` directly); its `toSQL()` output for every
//! branch below was captured verbatim with the fork's own builder call
//! sequence and pinned as the test constants the gate asserts. The emitter
//! emits byte-mirrors of that capture, not approximations.
//!
//! Deliberately **text-only**: this module renders [`crate::Sql`] fragments;
//! execution lives in the (private) `engine` module / the api services, which
//! compose the
//! statements inside the fork's single-request transaction scope.

use crate::{DbError, Sql};
use serde_json::Value;

/// knex's identifier delimiters differ per dialect AND from the DML quoting
/// in [`crate::SqlDialect`]: the sqlite3 dialect wraps identifiers in
/// backticks (knex `dialects/sqlite3/index.js wrapIdentifierImpl`), postgres
/// in double quotes, mysql2 in backticks, mssql in square brackets.
#[must_use]
pub fn quote_ddl_identifier(dialect: crate::Dialect, identifier: &str) -> String {
    match dialect {
        crate::Dialect::MySql | crate::Dialect::Sqlite => {
            format!("`{}`", identifier.replace('`', "``"))
        }
        crate::Dialect::MsSql => format!("[{}]", identifier.replace(']', "]]")),
        crate::Dialect::Oracle
        | crate::Dialect::Postgres
        | crate::Dialect::CockroachDb
        | crate::Dialect::Redshift => format!("\"{}\"", identifier.replace('"', "\"\"")),
    }
}

/// The knex type vocabulary the fork's `RawField.type` lowers onto
/// (`KNEX_TYPES` — `packages/constants/src/fields.ts` — plus the fork's
/// `csv`/`hash` special shapes `addColumnToTable` handles directly).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DdlType {
    /// `bigIncrements` (the fork's PK injection renders this when the payload
    /// names a bigInteger primary key).
    /// Fork `bigInteger` auto-increment primary key (knex `bigIncrements`).
    BigIncrements,
    /// `increments` (the fork's injected-`id` primary key default).
    /// Fork `integer` auto-increment primary key (knex `increments`) —
    /// the injected-`id` default.
    Increments,
    /// Fork `bigInteger` — knex `bigint`.
    BigInteger,
    /// Fork `boolean` — knex `boolean` (`bit` on mssql).
    Boolean,
    /// Fork `date`.
    Date,
    /// Fork `dateTime` — knex `dateTime({ useTz: false })` (pg `timestamp`
    /// without tz; sqlite/mysql `datetime`; mssql `datetime2`).
    DateTime,
    /// Fork `decimal` — knex `decimal(precision, scale)` (sqlite lowers to
    /// `float`).
    Decimal,
    /// Fork `float` — knex `float` (pg `real`).
    Float,
    /// Fork `integer`.
    Integer,
    /// Fork `json` — knex `json` (mssql `nvarchar(max)`).
    Json,
    /// Fork `string` — knex `string(col, max_length)` (`varchar(255)`
    /// default; `nvarchar(max)` on mssql for the explicit-null MAX case).
    String,
    /// Fork `text`.
    Text,
    /// Fork `time`.
    Time,
    /// Fork `timestamp` — knex `timestamp({ useTz: true })`.
    Timestamp,
    /// Fork `binary` — knex `binary` (blob family per dialect).
    Binary,
    /// Fork `uuid` — knex `uuid` (`char(36)` on sqlite/mysql, `uuid` on pg).
    Uuid,
    /// Fork `csv` → `table.text` (`addColumnToTable`).
    /// Fork `csv` — `addColumnToTable` lowers to knex `table.text`.
    Csv,
    /// Fork `hash` → `table.string(col, 255)` (`addColumnToTable`).
    /// Fork `hash` — `addColumnToTable` lowers to knex `string(col, 255)`.
    Hash,
}

/// One lowered column — the `RawField.schema` facts the DDL consumes
/// (fork `fields.ts addColumnToTable`).
#[derive(Debug, Clone, PartialEq)]
pub struct DdlColumn {
    /// The column name.
    pub name: String,
    /// The knex type vocabulary entry.
    pub r#type: DdlType,
    /// `schema.max_length` for `string`: `None` → 255 (knex renders
    /// `varchar(255)`); `Some(None)` is the explicit-null MAX spelling —
    /// knex `nvarchar(MAX)` on mssql only (the fork swaps to `table.text`),
    /// `varchar(255)` everywhere else (`maxLength ?? undefined`).
    pub max_length: Option<Option<u32>>,
    /// `schema.numeric_precision` (`decimal`/`float`; fork default 10 —
    /// `DEFAULT_NUMERIC_PRECISION`).
    pub precision: Option<u32>,
    /// `schema.numeric_scale` (`decimal`/`float`; fork default 5 —
    /// `DEFAULT_NUMERIC_SCALE`).
    pub scale: Option<u32>,
    /// `schema.is_nullable` — the fork's `setNullable` always calls
    /// `nullable()` or `notNullable()`, so every column renders an explicit
    /// marker (knex renders a literal ` null` for nullable columns).
    pub nullable: bool,
    /// `schema.default_value` (knex `DEFAULT (…)` literal).
    pub default_value: Option<Value>,
    /// `schema.is_primary_key`.
    pub is_primary_key: bool,
    /// `schema.has_auto_increment` (renders an increments kind).
    pub has_auto_increment: bool,
}

/// The full `CREATE TABLE` plan — the fork's `trx.schema.createTable`
/// collection body (`collections.ts createOne`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CreateTablePlan {
    /// The table (collection) name.
    pub collection: String,
    /// Columns in payload order.
    pub columns: Vec<DdlColumn>,
    /// Unique constraints `(name, [columns])` — the fork emits knex's
    /// second-pass statements for `column.unique({ indexName })`
    /// (capture: a `create unique index` on sqlite, an `alter table … add
    /// constraint … unique` on pg, `add unique` on mysql, a partial
    /// `CREATE UNIQUE INDEX … WHERE … IS NOT NULL` on mssql).
    pub unique_constraints: Vec<(String, Vec<String>)>,
    /// Secondary indexes `(name, [columns])` — the fork's `column.index(name)`
    /// second pass (`create index` on sqlite/pg, `add index` on mysql).
    pub indexes: Vec<(String, Vec<String>)>,
}

impl CreateTablePlan {
    /// The fork's create-table statements in knex's sequence order: `create
    /// table` first, then each unique/index second-pass statement.
    ///
    /// # Errors
    /// [`DbError::UnsupportedDialect`] when the dialect has no create-table
    /// lowering (oracle/redshift arrive with their rungs).
    pub fn statements(&self, dialect: crate::Dialect) -> Result<Vec<Sql>, DbError> {
        let create = create_table_sql(dialect, self)?;

        let mut statements = vec![create];

        for (name, columns) in &self.unique_constraints {
            statements.push(unique_constraint_sql(
                dialect,
                &self.collection,
                name,
                columns,
            ));
        }

        for (name, columns) in &self.indexes {
            statements.push(index_sql(dialect, &self.collection, name, columns));
        }

        Ok(statements)
    }
}

/// The `CREATE TABLE` statement for the plan (knex 3.1.0 capture verbatim).
///
/// # Errors
/// [`DbError::UnsupportedDialect`] for the unreached dialects.
pub fn create_table_sql(dialect: crate::Dialect, plan: &CreateTablePlan) -> Result<Sql, DbError> {
    let mut column_parts: Vec<String> = Vec::with_capacity(plan.columns.len());
    // knex renders the PRIMARY KEY table-constraint after the column list
    // only when the pk is a regular column; increments columns carry it
    // inline (`id` serial primary key / integer not null primary key
    // autoincrement / int unsigned not null auto_increment primary key).
    let mut table_pk: Vec<String> = Vec::new();

    for column in &plan.columns {
        let mut part = quote_ddl_identifier(dialect, &column.name);

        if column.has_auto_increment {
            part.push_str(match dialect {
                crate::Dialect::Sqlite => " integer not null primary key autoincrement",
                crate::Dialect::Postgres | crate::Dialect::CockroachDb => {
                    if column.r#type == DdlType::BigIncrements {
                        " bigserial primary key"
                    } else {
                        " serial primary key"
                    }
                }
                crate::Dialect::MySql => {
                    if column.r#type == DdlType::BigIncrements {
                        " bigint unsigned not null auto_increment primary key"
                    } else {
                        " int unsigned not null auto_increment primary key"
                    }
                }
                crate::Dialect::MsSql => {
                    if column.r#type == DdlType::BigIncrements {
                        " bigint identity(1,1) not null primary key"
                    } else {
                        " int identity(1,1) not null primary key"
                    }
                }
                other => {
                    return Err(DbError::UnsupportedDialect {
                        dialect: other.as_client().to_owned(),
                    });
                }
            });

            column_parts.push(part);
            continue;
        }

        let type_spelling = column_type_sql(dialect, column)?;
        part.push(' ');
        part.push_str(&type_spelling);

        // The capture: knex renders the mssql `nvarchar(max)` MAX spelling
        // for text-family columns without a nullability suffix difference.
        part.push_str(column.nullability_suffix());
        column.render_default(dialect, &mut part);

        if column.is_primary_key {
            table_pk.push(column.name.clone());
        }

        column_parts.push(part);
    }

    if !table_pk.is_empty() {
        let list = table_pk
            .iter()
            .map(|name| quote_ddl_identifier(dialect, name))
            .collect::<Vec<_>>()
            .join(", ");

        match dialect {
            // The capture: sqlite `primary key (`id`)`, mysql identical —
            // pg names the constraint `${table}_pkey` (knex tablecompiler).
            crate::Dialect::Sqlite => column_parts.push(format!("primary key ({list})")),
            crate::Dialect::MySql => column_parts.push(format!("primary key ({list})")),
            crate::Dialect::Postgres | crate::Dialect::CockroachDb => column_parts.push(format!(
                "constraint {} primary key ({})",
                quote_ddl_identifier(dialect, &format!("{}_pkey", plan.collection)),
                list
            )),
            crate::Dialect::MsSql => column_parts.push(format!("PRIMARY KEY ({list})")),
            other => {
                return Err(DbError::UnsupportedDialect {
                    dialect: other.as_client().to_owned(),
                });
            }
        }
    }

    let mut sql = match dialect {
        crate::Dialect::MsSql => "CREATE TABLE ".to_owned(),
        _ => "create table ".to_owned(),
    };
    sql.push_str(&quote_ddl_identifier(dialect, &plan.collection));
    sql.push_str(" (");
    sql.push_str(&column_parts.join(", "));
    sql.push(')');

    Ok(Sql::raw(sql))
}

/// The column type spelling for the dialect (knex 3.1.0 column compilers).
///
/// # Errors
/// [`DbError::UnsupportedDialect`] when the dialect cannot lower the type.
fn column_type_sql(dialect: crate::Dialect, column: &DdlColumn) -> Result<String, DbError> {
    let varchar = |length: &str| -> String {
        match dialect {
            crate::Dialect::MsSql => {
                if matches!(column.max_length, Some(None)) {
                    "nvarchar(max)".to_owned()
                } else {
                    format!("nvarchar({length})")
                }
            }
            crate::Dialect::Sqlite | crate::Dialect::MySql => format!("varchar({length})"),
            crate::Dialect::Oracle
            | crate::Dialect::Postgres
            | crate::Dialect::CockroachDb
            | crate::Dialect::Redshift => format!("varchar({length})"),
        }
    };

    let spelled: String = match column.r#type {
        DdlType::String | DdlType::Hash => varchar(&column.string_length().to_string()),
        DdlType::Text | DdlType::Csv => match dialect {
            crate::Dialect::MsSql => "nvarchar(max)".to_owned(),
            _ => "text".to_owned(),
        },
        DdlType::Json => match dialect {
            crate::Dialect::MsSql => "nvarchar(max)".to_owned(),
            crate::Dialect::Sqlite => "json".to_owned(),
            _ => "json".to_owned(),
        },
        DdlType::Timestamp => match dialect {
            // fork dateTime(tz: false)/timestamp(tz: true):
            // pg `timestamp` vs `timestamptz`; mysql `datetime`/`timestamp`;
            // sqlite/mssql knex render their own pairs.
            crate::Dialect::Postgres | crate::Dialect::CockroachDb => "timestamptz".to_owned(),
            crate::Dialect::MySql => "timestamp".to_owned(),
            crate::Dialect::Sqlite => "datetime".to_owned(),
            crate::Dialect::MsSql => "datetimeoffset".to_owned(),
            other => {
                return Err(DbError::UnsupportedDialect {
                    dialect: other.as_client().to_owned(),
                });
            }
        },
        DdlType::DateTime => match dialect {
            crate::Dialect::Postgres | crate::Dialect::CockroachDb => "timestamp".to_owned(),
            crate::Dialect::MySql => "datetime".to_owned(),
            crate::Dialect::Sqlite => "datetime".to_owned(),
            crate::Dialect::MsSql => "datetime2".to_owned(),
            other => {
                return Err(DbError::UnsupportedDialect {
                    dialect: other.as_client().to_owned(),
                });
            }
        },
        DdlType::Boolean => match dialect {
            crate::Dialect::MsSql => "bit".to_owned(),
            _ => "boolean".to_owned(),
        },
        DdlType::Binary => match dialect {
            crate::Dialect::MsSql => "varbinary(max)".to_owned(),
            crate::Dialect::Postgres | crate::Dialect::CockroachDb => "bytea".to_owned(),
            _ => "blob".to_owned(),
        },
        DdlType::Uuid => match dialect {
            crate::Dialect::Postgres | crate::Dialect::CockroachDb => "uuid".to_owned(),
            crate::Dialect::MsSql => "uniqueidentifier".to_owned(),
            // The capture: sqlite/mysql render char(36).
            crate::Dialect::Sqlite | crate::Dialect::MySql => "char(36)".to_owned(),
            other => {
                return Err(DbError::UnsupportedDialect {
                    dialect: other.as_client().to_owned(),
                });
            }
        },
        DdlType::Integer => match dialect {
            crate::Dialect::MySql => "int".to_owned(),
            crate::Dialect::MsSql => "int".to_owned(),
            crate::Dialect::Sqlite => "integer".to_owned(),
            crate::Dialect::Postgres | crate::Dialect::CockroachDb => "integer".to_owned(),
            other => {
                return Err(DbError::UnsupportedDialect {
                    dialect: other.as_client().to_owned(),
                });
            }
        },
        DdlType::BigInteger => match dialect {
            crate::Dialect::MySql => "bigint".to_owned(),
            crate::Dialect::MsSql => "bigint".to_owned(),
            crate::Dialect::Sqlite => "bigint".to_owned(),
            crate::Dialect::Postgres | crate::Dialect::CockroachDb => "bigint".to_owned(),
            other => {
                return Err(DbError::UnsupportedDialect {
                    dialect: other.as_client().to_owned(),
                });
            }
        },
        DdlType::Float => match dialect {
            crate::Dialect::Sqlite => "float".to_owned(),
            crate::Dialect::Postgres | crate::Dialect::CockroachDb => "real".to_owned(),
            crate::Dialect::MySql => format!(
                "float({}, {})",
                column.precision.unwrap_or(10),
                column.scale.unwrap_or(5)
            ),
            crate::Dialect::MsSql => "real".to_owned(),
            other => {
                return Err(DbError::UnsupportedDialect {
                    dialect: other.as_client().to_owned(),
                });
            }
        },
        DdlType::Decimal => match dialect {
            // The capture: sqlite lowers decimal to `float`.
            crate::Dialect::Sqlite => "float".to_owned(),
            dialect => format!(
                "{}({}, {})",
                match dialect {
                    crate::Dialect::MsSql => "decimal",
                    _ => "decimal",
                },
                column.precision.unwrap_or(10),
                column.scale.unwrap_or(5)
            ),
        },
        DdlType::Date => match dialect {
            crate::Dialect::MsSql => "date".to_owned(),
            _ => "date".to_owned(),
        },
        DdlType::Time => match dialect {
            crate::Dialect::MsSql => "time".to_owned(),
            _ => "time".to_owned(),
        },
        DdlType::BigIncrements | DdlType::Increments => {
            // Rendered in the auto-increment branch above; reaching here means
            // an inconsistency in the plan (has_auto_increment false while
            // type increments).
            return Err(DbError::Configuration(format!(
                "column {} rendered as an increments kind without has_auto_increment",
                column.name
            )));
        }
    };

    Ok(spelled)
}

impl DdlColumn {
    /// The `string` length per the fork's own lowering (`schema.max_length`
    /// passthrough; `None`/null → 255 via `maxLength ?? undefined`).
    #[must_use]
    pub fn string_length(&self) -> u32 {
        match self.max_length {
            Some(Some(len)) => len,
            _ => 255,
        }
    }

    /// knex renders an explicit ` null` (nullable) / ` not null` — the fork
    /// always sets one via `setNullable` (the mssql branches keep the
    /// lowercase `null` in the capture).
    fn nullability_suffix(&self) -> &'static str {
        if self.nullable { " null" } else { " not null" }
    }

    /// The `DEFAULT` suffix. Captured knex rendering (identical across the
    /// four dialects): numbers/strings/JSON documents quote as string
    /// literals (`default '5'`, `default 'hello'`, `default '{}'`), booleans
    /// ride `'0'`/`'1'`, and the fork's date-helper `now()` branch renders
    /// `CURRENT_TIMESTAMP` bare (`fields.ts addColumnToTable`: `defaultTo`
    /// `now()`/`CURRENT_TIMESTAMP` → `this.knex.fn.now()`).
    fn render_default(&self, dialect: crate::Dialect, part: &mut String) {
        let Some(default) = &self.default_value else {
            return;
        };

        match default {
            Value::String(text)
                if text.eq_ignore_ascii_case("now()") || text == "CURRENT_TIMESTAMP" =>
            {
                part.push_str(" default CURRENT_TIMESTAMP");
            }
            Value::Bool(flag) => {
                part.push_str(if *flag {
                    " default '1'"
                } else {
                    " default '0'"
                });
            }
            Value::String(_) | Value::Number(_) | Value::Object(_) | Value::Array(_) => {
                part.push_str(" default ");
                part.push_str(&quote_ddl_literal(dialect, default));
            }
            Value::Null => {}
        }
    }
}

/// The captured knex default-literal rendering: sqlstring-style quoting
/// (single quotes with `''` doubling) for every scalar/document, on every
/// dialect (mssql keeps the same shape — the capture shows no deviation).
#[must_use]
pub fn quote_ddl_literal(_dialect: crate::Dialect, value: &Value) -> String {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Object(_) | Value::Array(_) => value.to_string(),
        other => other.to_string(),
    };

    format!("'{}'", text.replace('\'', "''"))
}

/// The second-pass unique statements per dialect (knex capture).
fn unique_constraint_sql(
    dialect: crate::Dialect,
    collection: &str,
    name: &str,
    columns: &[String],
) -> Sql {
    let list = columns
        .iter()
        .map(|column| quote_ddl_identifier(dialect, column))
        .collect::<Vec<_>>()
        .join(", ");
    let table = quote_ddl_identifier(dialect, collection);
    let quoted_name = quote_ddl_identifier(dialect, name);

    let sql = match dialect {
        crate::Dialect::Sqlite => format!("create unique index {quoted_name} on {table} ({list})"),
        crate::Dialect::Postgres | crate::Dialect::CockroachDb => {
            format!("alter table {table} add constraint {quoted_name} unique ({list})")
        }
        crate::Dialect::MySql => format!("alter table {table} add unique {quoted_name}({list})"),
        // The capture: knex mssql emits the partial-index form (unique across
        // non-nulls only).
        crate::Dialect::MsSql => {
            let where_clause = columns
                .iter()
                .map(|column| format!("{} IS NOT NULL", quote_ddl_identifier(dialect, column)))
                .collect::<Vec<_>>()
                .join(" AND ");
            format!("CREATE UNIQUE INDEX {quoted_name} ON {table} ({list}) WHERE {where_clause}")
        }
        other => format!(
            "create unique index {quoted_name} on {table} ({list}) ({} unsupported)",
            other.as_client()
        ),
    };

    Sql::raw(sql)
}

/// The second-pass index statements per dialect (knex capture).
fn index_sql(dialect: crate::Dialect, collection: &str, name: &str, columns: &[String]) -> Sql {
    let list = columns
        .iter()
        .map(|column| quote_ddl_identifier(dialect, column))
        .collect::<Vec<_>>()
        .join(", ");
    let table = quote_ddl_identifier(dialect, collection);
    let quoted_name = quote_ddl_identifier(dialect, name);

    let sql = match dialect {
        crate::Dialect::Sqlite | crate::Dialect::Postgres | crate::Dialect::CockroachDb => {
            format!("create index {quoted_name} on {table} ({list})")
        }
        crate::Dialect::MySql => format!("alter table {table} add index {quoted_name}({list})"),
        crate::Dialect::MsSql => format!("CREATE INDEX {quoted_name} ON {table} ({list})"),
        other => format!(
            "create index {quoted_name} on {table} ({list}) ({} unsupported)",
            other.as_client()
        ),
    };

    Sql::raw(sql)
}

/// The fork's `getDefaultIndexName` (`api/src/utils/get-default-index-name.ts`):
/// `${table}_${fields}_${type}` lowercased with `/`+`-` folded to `_`, capped
/// at 60 chars with a `getSimpleHash` suffix.
#[must_use]
pub fn index_name(kind: IndexKind, collection: &str, field: &str) -> String {
    let table = collection.replace(['.', '-'], "_");
    let index_name = format!("{table}_{field}_{}", kind.as_str()).to_lowercase();

    if index_name.chars().count() <= 60 {
        return index_name;
    }

    let suffix = format!("__{}_{}", get_simple_hash(&index_name), kind.as_str());
    let prefix: String = index_name
        .chars()
        .take(60usize.saturating_sub(suffix.len()))
        .collect();

    format!("{prefix}{suffix}")
}

/// The index-name kinds the fork generates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexKind {
    /// `${table}_${field}_index`.
    Index,
    /// `${table}_${field}_unique`.
    Unique,
    /// `${table}_${field}_foreign`.
    Foreign,
}

impl IndexKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::Unique => "unique",
            Self::Foreign => "foreign",
        }
    }
}

/// The fork's `getSimpleHash` (`packages/utils/shared/get-simple-hash.ts`):
/// the 31-multiplier string hash over UTF-16 code units, wrapped to the
/// signed 32-bit range per iteration (`hash &= hash`), printed as
/// `Math.abs(hash).toString(16)` — unpadded, variable length.
#[must_use]
pub fn get_simple_hash(value: &str) -> String {
    let mut hash: i32 = 0;

    for unit in value.encode_utf16() {
        // JS evaluates `31 * hash + code` in float space, then `hash &=
        // hash` re-wraps via ToInt32 — the signed remainder modulo 2^32 of
        // the float product, which wrapping arithmetic reproduces exactly
        // inside f64 (2^53 precision).
        let product = (31.0 * f64::from(hash) + f64::from(unit)).rem_euclid(4_294_967_296.0);
        let signed = if product >= 2_147_483_648.0 {
            product - 4_294_967_296.0
        } else {
            product
        };
        hash = signed as i32;
    }

    let magnitude = (hash as i64).unsigned_abs();
    format!("{magnitude:x}")
}

/// One `ADD CONSTRAINT … FOREIGN KEY` plan — the fork's
/// `RelationsService.createOne` builder arguments.
#[derive(Debug, Clone, PartialEq)]
pub struct ForeignKeyPlan {
    /// The many-side collection (the altered table).
    pub collection: String,
    /// The many-side field.
    pub field: String,
    /// The constraint name — fork `getDefaultIndexName('foreign', …)`.
    pub constraint_name: String,
    /// The one-side collection.
    pub related_collection: String,
    /// The one-side primary column (fork: `schema.collections[c].primary`).
    pub related_primary: String,
    /// `schema.on_delete` passthrough — knex renders the value verbatim
    /// (capture: `on delete SET NULL` keeps the payload casing).
    pub on_delete: Option<String>,
    /// `schema.on_update` passthrough.
    pub on_update: Option<String>,
}

impl ForeignKeyPlan {
    /// The constraint clause in knex's render order — `ON UPDATE` first
    /// (`tablecompiler.js` renders `onUpdate` before `onDelete`), then
    /// `ON DELETE`; the action values ride verbatim.
    #[must_use]
    pub fn constraint_suffix(&self) -> String {
        let mut suffix = String::new();

        if let Some(update) = &self.on_update {
            suffix.push_str(" on update ");
            suffix.push_str(update);
        }

        if let Some(delete) = &self.on_delete {
            suffix.push_str(" on delete ");
            suffix.push_str(delete);
        }

        suffix
    }
}

/// The pg/mysql/mssql `ALTER TABLE ADD CONSTRAINT` statement (knex capture
/// verbatim).
///
/// # Errors
/// [`DbError::UnsupportedDialect`] for the dialects without an ALTER form —
/// sqlite rebuilds tables instead (`sqlite_rebuild_foreign_key_statements`),
/// which is what knex does there.
pub fn add_foreign_key_statement(
    dialect: crate::Dialect,
    plan: &ForeignKeyPlan,
) -> Result<Sql, DbError> {
    let table = quote_ddl_identifier(dialect, &plan.collection);
    let fk_column = quote_ddl_identifier(dialect, &plan.field);
    let name = quote_ddl_identifier(dialect, &plan.constraint_name);
    let other_table = quote_ddl_identifier(dialect, &plan.related_collection);
    let other_column = quote_ddl_identifier(dialect, &plan.related_primary);
    let suffix = plan.constraint_suffix();

    let sql = match dialect {
        crate::Dialect::Postgres | crate::Dialect::CockroachDb | crate::Dialect::MySql => format!(
            "alter table {table} add constraint {name} foreign key ({fk_column}) \
             references {other_table} ({other_column}){suffix}"
        ),
        crate::Dialect::MsSql => {
            // knex mssql compiles uppercase (`lowerCase` false) but keeps the
            // action values verbatim.
            let suffix = suffix
                .replace(" on update ", " ON UPDATE ")
                .replace(" on delete ", " ON DELETE ");
            format!(
                "ALTER TABLE {table} ADD CONSTRAINT {name} FOREIGN KEY ({fk_column}) \
                 REFERENCES {other_table} ({other_column}){suffix}"
            )
        }
        other => {
            return Err(DbError::UnsupportedDialect {
                dialect: other.as_client().to_owned(),
            });
        }
    };

    Ok(Sql::raw(sql))
}

/// The sqlite foreign-key add — a **table rebuild**, mirroring knex's
/// `SQLite3_DDL.foreign` (`dialects/sqlite3/schema/ddl.js`): the stored
/// `CREATE TABLE` text gains the table-constraint, a `_knex_temp_alterNNN`
/// table is created, the data copies, the original drops, the temp renames,
/// and the original table's indices re-create (knex re-runs the parsed
/// `createIndices` after the rename).
///
/// knex additionally runs `PRAGMA foreign_keys = OFF` before and `= ON`
/// after this sequence — both are **no-ops inside the fork's service
/// transaction scope** (SQLite ignores the pragma mid-transaction), so the
/// rebuild rides the scope's enforcement as-is. The `foreign_key_check`
/// probe (knex `generateAlterCommands` check) still runs to keep violations
/// loud — the caller executes it inside the same scope.
///
/// `stored_sql`/`stored_indices` are the `sqlite_master` reads the caller
/// performs (knex `getTableSql`).
///
/// # Errors
/// [`DbError::Configuration`] when the stored SQL cannot be re-opened (no
/// parseable end-of-column-list parenthesis, or the text does not name its
/// table) — loud, never a silent skip.
pub fn sqlite_rebuild_foreign_key_statements(
    table: &str,
    stored_sql: &str,
    stored_indices: &[String],
    plan: &ForeignKeyPlan,
    temp_suffix: u32,
) -> Result<Vec<Sql>, DbError> {
    // knex's temp spelling: `_knex_temp_alter` + `nanonum(3)` (3 digits).
    let temp_name = format!("_knex_temp_alter{temp_suffix:03}");

    let name = quote_ddl_identifier(crate::Dialect::Sqlite, &plan.constraint_name);
    let column = quote_ddl_identifier(crate::Dialect::Sqlite, &plan.field);
    let other_table = quote_ddl_identifier(crate::Dialect::Sqlite, &plan.related_collection);
    let other_column = quote_ddl_identifier(crate::Dialect::Sqlite, &plan.related_primary);

    let constraint = format!(
        ", CONSTRAINT {name} FOREIGN KEY ({column}) REFERENCES {other_table} ({other_column}){}",
        plan.constraint_suffix()
    );

    let open = splice_point(stored_sql)?;

    // Re-target the rebuilt text at the temp table. knex parses + recompiles
    // the stored SQL with the new table name (rendered in the sqlite3 wrap
    // style); we re-target the stored CREATE TABLE's table-name token — the
    // constraint's referenced table stays untouched (self-relations
    // reference the same name).
    let new_spelling = quote_ddl_identifier(crate::Dialect::Sqlite, &temp_name);
    let (span_start, span_end) = locate_table_name_span(stored_sql, table).ok_or_else(|| {
        DbError::Configuration(format!(
            "sqlite rebuild: stored sql for {table} does not name its table after CREATE TABLE"
        ))
    })?;

    // Two position-anchored edits over the original text, applied earliest
    // first with the offsets re-anchored after each insertion:
    // 1. the constraint splice at the column-list closer (`open`), and
    // 2. the table-name token replaced by the temp spelling.
    let mut edits: Vec<(usize, usize, String)> = vec![(open, open, constraint.clone())];
    edits.push((span_start, span_end, new_spelling.clone()));
    edits.sort_by_key(|(start, end, _)| (*start, *end));

    let mut rebuilt = String::with_capacity(stored_sql.len() + constraint.len());
    let mut cursor = 0usize;

    for (start, end, replacement) in &edits {
        rebuilt.push_str(&stored_sql[cursor..*start]);
        rebuilt.push_str(replacement);
        cursor = *end;
    }

    rebuilt.push_str(&stored_sql[cursor..]);

    let old_spelling = quote_ddl_identifier(crate::Dialect::Sqlite, table);

    let mut statements = vec![
        Sql::raw(rebuilt),
        Sql::raw(format!(
            "INSERT INTO {} SELECT * FROM {}",
            new_spelling, old_spelling
        )),
        Sql::raw(format!("DROP TABLE {old_spelling}")),
        Sql::raw(format!(
            "ALTER TABLE {new_spelling} RENAME TO {old_spelling}"
        )),
    ];

    for index_sql_text in stored_indices {
        statements.push(Sql::raw(index_sql_text.clone()));
    }

    Ok(statements)
}

/// Locate the **table-name token** following the `CREATE TABLE` keyword in a
/// stored `sqlite_master` text, regardless of the quoting style the installer
/// used (double-quoted like the fork's install DDL, backticked like knex's
/// compiler output, or bare). Returns the byte span covering the FULL quoted
/// (or bare) token, verified to name `table`.
fn locate_table_name_span(sql: &str, table: &str) -> Option<(usize, usize)> {
    let keyword_offset = sql.to_lowercase().find("create table")?;
    let mut cursor = keyword_offset + "create table".len();
    let bytes = sql.as_bytes();

    // Skip whitespace and an optional `IF NOT EXISTS`.
    loop {
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }

        if sql.get(cursor..cursor + "if not exists".len()) == Some("if not exists") {
            cursor += "if not exists".len();
            continue;
        }

        break;
    }

    match bytes.get(cursor) {
        Some(quote @ (b'\'' | b'"' | b'`' | b'[')) => {
            let closer = if *quote == b'[' { b']' } else { *quote };
            // The span covers the FULL quoted token — opening delimiter to
            // closing — so the retarget replacement (a fully-quoted spelling)
            // lands without re-quoting leftovers.
            let span_start = cursor;
            cursor += 1;
            let mut raw = Vec::new();

            while cursor < bytes.len() {
                if bytes[cursor] == closer {
                    if bytes.get(cursor + 1) == Some(&closer) {
                        raw.push(closer);
                        cursor += 2;
                        continue;
                    }
                    break;
                }
                raw.push(bytes[cursor]);
                cursor += 1;
            }

            if cursor >= bytes.len() {
                return None;
            }

            cursor += 1; // the closing delimiter
            let span_end = cursor;
            let decoded = String::from_utf8_lossy(&raw).into_owned();

            (decoded == table).then_some((span_start, span_end))
        }
        Some(_) => {
            let mut end = cursor;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'$')
            {
                end += 1;
            }

            (sql.get(cursor..end) == Some(table)).then_some((cursor, end))
        }
        None => None,
    }
}

/// Locate the end-of-column-list closing parenthesis in a stored
/// `CREATE TABLE` text (the byte offset where a table-constraint splices),
/// scanning depth with literal-quoting awareness (`''` doubling and the
/// `]]` / `` `` `` escapes).
fn splice_point(sql: &str) -> Result<usize, DbError> {
    let bytes = sql.as_bytes();
    let mut depth: u64 = 0;
    let mut index = 0usize;

    while index < bytes.len() {
        match bytes[index] {
            b'\'' | b'"' | b'`' | b'[' => {
                let closer = match bytes[index] {
                    b'\'' => b'\'',
                    b'"' => b'"',
                    b'`' => b'`',
                    _ => b']',
                };
                index += 1;
                let mut closed = false;

                while index < bytes.len() {
                    if bytes[index] == closer {
                        if bytes.get(index + 1) == Some(&closer) {
                            index += 2;
                            continue;
                        }
                        closed = true;
                        index += 1;
                        break;
                    }
                    index += 1;
                }

                if !closed {
                    return Err(DbError::Configuration(
                        "sqlite rebuild: unterminated quoted region in stored CREATE TABLE"
                            .to_owned(),
                    ));
                }
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(index);
                }
            }
            _ => {}
        }
        index += 1;
    }

    Err(DbError::Configuration(
        "sqlite rebuild: no closing column-list parenthesis in stored CREATE TABLE".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Dialect;

    fn column(name: &str, r#type: DdlType) -> DdlColumn {
        DdlColumn {
            name: name.to_owned(),
            r#type,
            max_length: None,
            precision: None,
            scale: None,
            nullable: true,
            default_value: None,
            is_primary_key: false,
            has_auto_increment: false,
        }
    }

    fn pk(name: &str, r#type: DdlType) -> DdlColumn {
        DdlColumn {
            is_primary_key: true,
            nullable: false,
            has_auto_increment: true,
            ..column(name, r#type)
        }
    }

    /// Capture `capture.js` (knex 3.1.0 sqlite3 `toSQL()`), the pack's field
    /// shapes verbatim.
    #[test]
    fn sqlite_create_table_matches_knex_capture() {
        let plan = CreateTablePlan {
            collection: "grc_assets".to_owned(),
            columns: vec![
                pk("id", DdlType::Increments),
                column("name", DdlType::String),
                column("annual_revenue_impact", DdlType::BigInteger),
                column("notes", DdlType::Text),
                column("active", DdlType::Boolean),
                column("scan_meta", DdlType::Json),
                column("assessment_date", DdlType::Timestamp),
                column("event_date", DdlType::DateTime),
            ],
            unique_constraints: Vec::new(),
            indexes: Vec::new(),
        };

        let sql = plan.statements(Dialect::Sqlite).expect("sqlite")[0]
            .text
            .clone();

        assert_eq!(
            sql,
            "create table `grc_assets` (`id` integer not null primary key autoincrement, \
             `name` varchar(255) null, `annual_revenue_impact` bigint null, \
             `notes` text null, `active` boolean null, `scan_meta` json null, \
             `assessment_date` datetime null, `event_date` datetime null)"
        );
    }

    /// Capture `capture2.cjs`: defaults/not-null/string-pk table constraint.
    #[test]
    fn sqlite_create_table_defaults_and_table_pk_follow_the_capture() {
        let mut n = column("n", DdlType::Integer);
        n.nullable = false;
        n.default_value = Some(Value::from(5));

        let mut s = column("s", DdlType::String);
        s.max_length = Some(Some(36));
        s.nullable = false;
        s.default_value = Some(Value::String("hello".to_owned()));

        let mut pk_column = column("id", DdlType::String);
        pk_column.is_primary_key = true;
        pk_column.nullable = false;

        let plan = CreateTablePlan {
            collection: "capture_two".to_owned(),
            columns: vec![pk_column, n, s],
            unique_constraints: Vec::new(),
            indexes: Vec::new(),
        };

        let sql = plan.statements(Dialect::Sqlite).expect("sqlite")[0]
            .text
            .clone();
        assert_eq!(
            sql,
            "create table `capture_two` (`id` varchar(255) not null, \
             `n` integer not null default '5', \
             `s` varchar(36) not null default 'hello', \
             primary key (`id`))"
        );
    }

    /// Capture `capture.js` (pg): serial pk, timestamptz, json.
    #[test]
    fn pg_create_table_matches_knex_capture() {
        let plan = CreateTablePlan {
            collection: "grc_assets".to_owned(),
            columns: vec![
                pk("id", DdlType::Increments),
                column("name", DdlType::String),
                column("active", DdlType::Boolean),
                column("scan_meta", DdlType::Json),
                column("assessment_date", DdlType::Timestamp),
                column("event_date", DdlType::DateTime),
            ],
            unique_constraints: Vec::new(),
            indexes: Vec::new(),
        };

        let sql = plan.statements(Dialect::Postgres).expect("pg")[0]
            .text
            .clone();
        assert_eq!(
            sql,
            "create table \"grc_assets\" (\"id\" serial primary key, \
             \"name\" varchar(255) null, \"active\" boolean null, \
             \"scan_meta\" json null, \"assessment_date\" timestamptz null, \
             \"event_date\" timestamp null)"
        );
    }

    /// Capture `capture2.cjs` (pg): string pk renders the named
    /// `${table}_pkey` table constraint.
    #[test]
    fn pg_string_pk_renders_the_named_table_constraint() {
        let mut pk_column = column("id", DdlType::String);
        pk_column.is_primary_key = true;
        pk_column.nullable = false;

        let plan = CreateTablePlan {
            collection: "capture_two".to_owned(),
            columns: vec![pk_column],
            unique_constraints: Vec::new(),
            indexes: Vec::new(),
        };

        let sql = plan.statements(Dialect::Postgres).expect("pg")[0]
            .text
            .clone();
        assert_eq!(
            sql,
            "create table \"capture_two\" (\"id\" varchar(255) not null, constraint \"capture_two_pkey\" primary key (\"id\"))"
        );
    }

    /// Capture `capture.js` (mysql): `int unsigned not null auto_increment
    /// primary key` and the quoted-int default.
    #[test]
    fn mysql_create_table_matches_knex_capture() {
        let mut n = column("n", DdlType::Integer);
        n.nullable = false;
        n.default_value = Some(Value::from(5));

        let plan = CreateTablePlan {
            collection: "capture_two".to_owned(),
            columns: vec![n],
            unique_constraints: Vec::new(),
            indexes: Vec::new(),
        };

        let sql = plan.statements(Dialect::MySql).expect("mysql")[0]
            .text
            .clone();
        assert_eq!(
            sql,
            "create table `capture_two` (`n` int not null default '5')"
        );
    }

    /// Capture `capture.js` (pg/mysql ALTER FK) and the verbatim action
    /// casing (`on delete SET NULL`).
    #[test]
    fn pg_and_mysql_foreign_keys_match_knex_capture() {
        let plan = ForeignKeyPlan {
            collection: "grc_risks".to_owned(),
            field: "asset".to_owned(),
            constraint_name: "grc_risks_asset_foreign".to_owned(),
            related_collection: "grc_assets".to_owned(),
            related_primary: "id".to_owned(),
            on_delete: Some("SET NULL".to_owned()),
            on_update: None,
        };

        let pg = add_foreign_key_statement(Dialect::Postgres, &plan)
            .expect("pg fk")
            .text;
        assert_eq!(
            pg,
            "alter table \"grc_risks\" add constraint \"grc_risks_asset_foreign\" \
             foreign key (\"asset\") references \"grc_assets\" (\"id\") on delete SET NULL"
        );

        let mysql = add_foreign_key_statement(Dialect::MySql, &plan)
            .expect("mysql fk")
            .text;
        assert_eq!(
            mysql,
            "alter table `grc_risks` add constraint `grc_risks_asset_foreign` \
             foreign key (`asset`) references `grc_assets` (`id`) on delete SET NULL"
        );
    }

    /// knex renders ON UPDATE before ON DELETE regardless of builder order
    /// (capture2 `capture_two_n_foreign`).
    #[test]
    fn on_update_renders_before_on_delete() {
        let plan = ForeignKeyPlan {
            collection: "capture_two".to_owned(),
            field: "n".to_owned(),
            constraint_name: "capture_two_n_foreign".to_owned(),
            related_collection: "other".to_owned(),
            related_primary: "id".to_owned(),
            on_delete: Some("NO ACTION".to_owned()),
            on_update: Some("CASCADE".to_owned()),
        };

        let sql = add_foreign_key_statement(Dialect::Postgres, &plan)
            .expect("fk")
            .text;
        assert!(
            sql.ends_with("on update CASCADE on delete NO ACTION"),
            "{sql}"
        );
    }

    /// The second-pass unique statements: sqlite/pg/mysql/mssql capture
    /// spellings (capture `capture2.cjs` + the mssql alterTable capture).
    #[test]
    fn unique_constraints_follow_the_per_dialect_captures() {
        let name = "grc_findings_tool_observation_unique";
        let columns = vec!["tool".to_owned(), "observation_id".to_owned()];

        assert_eq!(
            unique_constraint_sql(Dialect::Sqlite, "grc_findings", name, &columns).text,
            "create unique index `grc_findings_tool_observation_unique` on `grc_findings` (`tool`, `observation_id`)"
        );
        assert_eq!(
            unique_constraint_sql(Dialect::Postgres, "grc_findings", name, &columns).text,
            "alter table \"grc_findings\" add constraint \"grc_findings_tool_observation_unique\" unique (\"tool\", \"observation_id\")"
        );
        assert_eq!(
            unique_constraint_sql(Dialect::MySql, "grc_findings", name, &columns).text,
            "alter table `grc_findings` add unique `grc_findings_tool_observation_unique`(`tool`, `observation_id`)"
        );
        assert_eq!(
            unique_constraint_sql(Dialect::MsSql, "grc_findings", name, &columns).text,
            "CREATE UNIQUE INDEX [grc_findings_tool_observation_unique] ON [grc_findings] ([tool], [observation_id]) \
             WHERE [tool] IS NOT NULL AND [observation_id] IS NOT NULL"
        );
    }

    /// The fork's `getDefaultIndexName` + the 60-char hash suffix (verified
    /// against the fork's `getSimpleHash` — the capture pinned
    /// `70a55d09`).
    #[test]
    fn index_names_follow_the_fork_generator() {
        assert_eq!(
            index_name(IndexKind::Foreign, "grc_risks", "asset"),
            "grc_risks_asset_foreign"
        );
        assert_eq!(
            index_name(
                IndexKind::Foreign,
                "grc_control_tasks".repeat(6).as_str(),
                "controls_tested_field_name"
            ),
            "grc_control_tasksgrc_control_tasksgrc_cont__70a55d09_foreign"
        );
    }

    /// The `getSimpleHash` vectors (node run against the fork's own
    /// `packages/utils/shared/get-simple-hash.ts`).
    #[test]
    fn simple_hash_matches_the_fork_vectors() {
        assert_eq!(get_simple_hash(""), "0");
        assert_eq!(get_simple_hash("a"), "61");
        assert_eq!(get_simple_hash("hello"), "5e918d2");
        assert_eq!(get_simple_hash("zzzzzzzzzz"), "5e3bd3c0");
        assert_eq!(get_simple_hash("grc_risks_asset_foreign"), "29e7af23");
        assert_eq!(
            get_simple_hash(&format!(
                "{}{}",
                "grc_control_tasks".repeat(6),
                "_controls_tested_field_name_foreign"
            )),
            "70a55d09"
        );
    }

    /// The splice finds the column-list closer even with quoted parentheses
    /// inside defaults, keeps the original bytes verbatim, retargets the
    /// temp table, and recreates stored indices after the rename.
    #[test]
    fn sqlite_rebuild_splices_the_constraint_before_the_closer() {
        let stored = "CREATE TABLE \"notes_tbl\" (`id` integer not null primary key autoincrement, \
                      `name` varchar(255) default ('(') )";
        let plan = ForeignKeyPlan {
            collection: "notes_tbl".to_owned(),
            field: "asset".to_owned(),
            constraint_name: "notes_tbl_asset_foreign".to_owned(),
            related_collection: "others".to_owned(),
            related_primary: "id".to_owned(),
            on_delete: Some("SET NULL".to_owned()),
            on_update: None,
        };

        let statements = sqlite_rebuild_foreign_key_statements(
            "notes_tbl",
            stored,
            &["CREATE INDEX `idx` ON `notes_tbl` (`name`)".to_owned()],
            &plan,
            7,
        )
        .expect("rebuild");

        assert!(
            statements[0]
                .text
                .contains("CONSTRAINT `notes_tbl_asset_foreign` FOREIGN KEY (`asset`) REFERENCES `others` (`id`) on delete SET NULL"),
            "{}",
            statements[0].text
        );
        assert!(statements[0].text.ends_with(")"));
        // The retarget replaces the FULL quoted table token — exactly one
        // quoted spelling (sqlite3 wrap style, like knex's recompiled temp
        // name) — not the double-quote corruption an opening-quote-excluded
        // span once produced.
        assert!(
            statements[0]
                .text
                .starts_with("CREATE TABLE `_knex_temp_alter007`"),
            "{}",
            statements[0].text
        );
        assert_eq!(
            statements[1].text,
            "INSERT INTO `_knex_temp_alter007` SELECT * FROM `notes_tbl`"
        );
        assert_eq!(statements[2].text, "DROP TABLE `notes_tbl`");
        assert_eq!(
            statements[3].text,
            "ALTER TABLE `_knex_temp_alter007` RENAME TO `notes_tbl`"
        );
        assert_eq!(
            statements[4].text,
            "CREATE INDEX `idx` ON `notes_tbl` (`name`)"
        );
    }

    /// The knex-spelled stored shape (backticked identifiers, lowercase
    /// `create table`) AND the runtime-normalized sqlite_master spelling
    /// (SQLite ≥3.45 uppercases the leading CREATE TABLE keywords) both
    /// retarget the temp table cleanly.
    #[test]
    fn sqlite_rebuild_retargets_the_backtick_spellings() {
        let stored = "CREATE TABLE `notes_tbl` (`id` integer not null primary key autoincrement, \
                      `name` varchar(255) null)";
        let plan = ForeignKeyPlan {
            collection: "notes_tbl".to_owned(),
            field: "asset".to_owned(),
            constraint_name: "notes_tbl_asset_foreign".to_owned(),
            related_collection: "others".to_owned(),
            related_primary: "id".to_owned(),
            on_delete: Some("SET NULL".to_owned()),
            on_update: None,
        };

        let statements = sqlite_rebuild_foreign_key_statements("notes_tbl", stored, &[], &plan, 3)
            .expect("normalized rebuild");
        assert!(
            statements[0]
                .text
                .starts_with("CREATE TABLE `_knex_temp_alter003`"),
            "{}",
            statements[0].text
        );

        let lowercase = stored.to_lowercase();
        let statements =
            sqlite_rebuild_foreign_key_statements("notes_tbl", &lowercase, &[], &plan, 4)
                .expect("lowercase rebuild");
        assert!(
            statements[0]
                .text
                .starts_with("create table `_knex_temp_alter004`"),
            "{}",
            statements[0].text
        );
    }

    /// Unparseable stored SQL stays loud (CONTRACT `loud-fail-closed` row).
    #[test]
    fn sqlite_rebuild_fails_loud_on_unparseable_stored_sql() {
        let plan = ForeignKeyPlan {
            collection: "notes_tbl".to_owned(),
            field: "asset".to_owned(),
            constraint_name: "notes_tbl_asset_foreign".to_owned(),
            related_collection: "others".to_owned(),
            related_primary: "id".to_owned(),
            on_delete: None,
            on_update: None,
        };

        let error = sqlite_rebuild_foreign_key_statements(
            "notes_tbl",
            "create table `notes_tbl` (",
            &[],
            &plan,
            1,
        )
        .expect_err("loud");
        assert!(matches!(error, DbError::Configuration(_)), "{error:?}");
    }
}
