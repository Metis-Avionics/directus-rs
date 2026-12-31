//! SQL lowering for the items read engine.
//!
//! Port subset of `api/src/database/run-ast/` (`get-db-query` → `apply-query`),
//! scoped to the captured fixture shapes: scalar root reads, m2o children,
//! deep sub-params, aggregates, `group`, and meta counts. o2m/`m2m` children
//! and function fields raise the NotImplemented valve (router falls to the
//! Node rung; exhaustion degrades loudly to 503).
//!
//! SQL bytes are engine-internal (wire parity targets the JSON output); every
//! user value rides binds — quoted identifiers are the only inline text
//! (crates/db CONTRACT.toml audit point).

use directus_core::error::DirectusError;
use directus_db::Dialect;
use directus_db::SqlDialect;
use directus_db::{RowMap, Sql};
use directus_schema::{RegistryCollection, RegistryField, RegistrySchema};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

pub use crate::lower_selection::{
    RelationKind, Selection, SelectionChild, SelectionLeaf, parse_selection, resolve_relation,
};

/// The fork's `InvalidQueryError` shape for query validation failures.
pub fn invalid_query(reason: impl Into<String>) -> DirectusError {
    DirectusError::InvalidQuery {
        reason: reason.into(),
    }
}

/// The fork's forbidden message for a collection the accountability may not
/// read (byte-exact, including the "Queried in root." tail).
pub fn collection_forbidden(collection: &str) -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(format!(
            "You don't have permission to access collection \"{collection}\" or it does not exist. Queried in root."
        )),
    }
}

/// Maps a storage failure onto the fork's 503 service-unavailable shape.
pub fn db_error(error: directus_db::DbError) -> DirectusError {
    // The constraint families ride the fork's dialect-extraction classes
    // (`api/src/database/errors/dialects/{sqlite,pg,mysql,mssql}.ts`):
    // foreign-key → InvalidForeignKey (400, `Invalid foreign key.`), unique
    // → RecordNotUnique (400), not-null → NotNullViolation (400). The rest
    // degrades loud (ServiceUnavailable with the engine's reason).
    let text = error.to_string();

    if text.contains("FOREIGN KEY constraint failed")
        || text.contains("violates foreign key constraint")
        || text.contains("a foreign key constraint fails")
    {
        return DirectusError::InvalidForeignKey {
            collection: None,
            field: None,
            value: None,
            constraint: None,
        };
    }

    if text.contains("UNIQUE constraint failed")
        || text.contains("violates unique constraint")
        || text.contains("Duplicate entry")
    {
        return DirectusError::RecordNotUnique {
            collection: None,
            field: None,
            value: None,
            primary_key: None,
        };
    }

    if text.contains("NOT NULL constraint failed") || text.contains("violates not-null constraint")
    {
        return DirectusError::NotNullViolation {
            collection: None,
            field: None,
        };
    }

    DirectusError::ServiceUnavailable {
        service: "database".into(),
        reason: error.to_string(),
    }
}

// ── Statement assembly ────────────────────────────────────────────────────────

/// A select statement under assembly. Fragments render left-to-right in final
/// order; binds append in the same order, so `[WHERE][ORDER]` markers match.
pub struct Statement {
    dialect: Dialect,
    columns: String,
    from: String,
    joins: String,
    where_: String,
    where_binds: Vec<Value>,
    group: String,
    order: Vec<(String, &'static str)>,
    limit: Option<i64>,
    offset: Option<i64>,
    /// m2o field → related table (join dedupe; one join per relation).
    joined_relations: BTreeSet<String>,
}

impl Statement {
    /// An empty statement for a dialect; fragments assemble left-to-right.
    pub fn new(dialect: Dialect) -> Self {
        Self {
            dialect,
            columns: String::new(),
            from: String::new(),
            joins: String::new(),
            where_: String::new(),
            where_binds: Vec::new(),
            group: String::new(),
            order: Vec::new(),
            limit: None,
            offset: None,
            joined_relations: BTreeSet::new(),
        }
    }

    /// The dialect the statement renders for.
    pub fn dialect(&self) -> Dialect {
        self.dialect
    }

    /// Sets the FROM table (identifier-quoted at render).
    pub fn set_from(&mut self, table: &str) {
        self.from = self.dialect.quote_identifier(table);
    }

    /// `table.column [AS output]` select part.
    pub fn select_column(&mut self, table: &str, column: &str, output: Option<&str>) {
        let mut fragment = self.dialect.quote_identifier(table);
        fragment.push('.');
        fragment.push_str(&self.dialect.quote_identifier(column));

        if let Some(output) = output
            && output != column
        {
            fragment.push_str(" AS ");
            fragment.push_str(&self.dialect.quote_identifier(output));
        }

        if !self.columns.is_empty() {
            self.columns.push_str(", ");
        }

        self.columns.push_str(&fragment);
    }

    /// Raw select expression fragment (aggregates).
    pub fn select_expression(&mut self, fragment: String) {
        if !self.columns.is_empty() {
            self.columns.push_str(", ");
        }

        self.columns.push_str(&fragment);
    }

    /// LEFT JOIN (quoted, no binds), deduped per relation field.
    pub fn join_m2o(&mut self, base: &str, field: &str, related: &str, related_pk: &str) {
        if std::env::var("RS_DEBUG_SQL").is_ok() {
            eprintln!("JOIN m2o {base}.{field} -> {related}.{related_pk}");
        }
        if !self.joined_relations.insert(field.to_owned()) {
            return; // join already present
        }

        self.joins.push_str(" LEFT JOIN ");
        self.joins.push_str(&self.dialect.quote_identifier(related));
        self.joins.push_str(" ON ");
        self.joins.push_str(&qualified(self.dialect, base, field));
        self.joins.push_str(" = ");
        self.joins
            .push_str(&qualified(self.dialect, related, related_pk));
    }

    /// Qualified column for a (possibly relational) filter path. Only
    /// many-to-one paths lower natively.
    pub fn column_for_path(
        &mut self,
        schema: &RegistrySchema,
        collection: &str,
        path: &[String],
    ) -> Result<String, DirectusError> {
        // Fail closed on an empty path (2026-12-19 sweep): this was a
        // debug_assert-only guard, so release builds panicked indexing
        // path[0] on reachable filter shapes.
        if path.is_empty() {
            return Err(invalid_query("Invalid filter path: empty path"));
        }

        if path.len() == 1 {
            return Ok(qualified(self.dialect, collection, &path[0]));
        }

        let Some((related, RelationKind::ManyToOne)) =
            resolve_relation(schema, collection, &path[0])
        else {
            return Err(invalid_query(format!(
                "Filtering on \"{}\" is only supported on many-to-one fields",
                path.join(".")
            )));
        };

        let related_pk = schema
            .collection(&related)
            .map(|meta| meta.primary.clone())
            .unwrap_or_else(|| "id".to_owned());

        self.join_m2o(collection, &path[0], &related, &related_pk);

        Ok(qualified(
            self.dialect,
            &related,
            path.last().expect("non-empty path"),
        ))
    }

    /// Qualified column helper for external assembly.
    pub fn qualified_for(dialect: Dialect, table: &str, column: &str) -> String {
        qualified(dialect, table, column)
    }

    /// Whether no columns were selected (error at the engine boundary).
    pub fn columns_empty(&self) -> bool {
        self.columns.is_empty()
    }

    /// Facade hook for aggregate/group statements (column checks skipped).
    pub fn skip_column_check(&mut self) {}

    /// AND-join a raw fragment with binds (public entry for the engine's
    /// composed conditions, e.g. child pk IN lists).
    pub fn push_where_fragment(&mut self, fragment: &str, binds: Vec<Value>) {
        self.where_and(fragment.to_owned(), binds);
    }
    /// AND-join a rendered fragment into the WHERE. Fragments manage their
    /// own parentheses (the filter walker wraps in groups).
    pub fn where_and(&mut self, fragment: String, binds: Vec<Value>) {
        if !self.where_.is_empty() {
            self.where_.push_str(" AND ");
        }

        self.where_.push_str(&fragment);
        self.where_binds.extend(binds);
    }

    /// Sets the GROUP BY fragments (render order preserved).
    pub fn group_by(&mut self, fragments: Vec<String>) {
        self.group = fragments.join(", ");
    }

    /// Appends an ORDER BY part; direction is a fixed marker string.
    pub fn order_by(&mut self, fragment: String, desc: bool) {
        let direction = if desc { "desc" } else { "asc" };
        self.order.push((fragment, direction));
    }

    /// Sets LIMIT and OFFSET when present (fork's page arithmetic happens
    /// upstream; the statement only carries raw values).
    pub fn limit_offset(&mut self, limit: Option<i64>, offset: Option<i64>) {
        self.limit = limit;
        self.offset = offset;
    }

    /// Final assembly: `SELECT … FROM … [joins] [WHERE …] [GROUP BY …]
    /// [ORDER BY …] [LIMIT … OFFSET …]` with binds in marker order.
    ///
    /// Final assembly: `SELECT … FROM … [joins] [WHERE …] [GROUP BY …]
    /// [ORDER BY …] [LIMIT … OFFSET …]` with binds in marker order.
    ///
    /// mssql (knex-mssql `top()`/`offset()` lowering — the fork's duality):
    /// limit-only renders `SELECT TOP (?)` in the prefix; an offset renders
    /// `offset ? rows[ fetch next ? rows only]` after ORDER BY (T-SQL
    /// requires the ORDER BY, which every paginated fixture carries) and
    /// suppresses TOP. The limit/offset ride as bound parameters exactly
    /// where knex's `_getValueOrParameterFromAttribute` binds them.
    ///
    /// oracle (knex-oracle `_surroundQueryWithLimitAndOffset` lowering — the
    /// fork's ROWNUM duality, `node_modules/knex lib/dialects/oracle/query/
    /// oracle-querycompiler.js`): limit-only (or zero-offset) wraps
    /// `select * from (<inner>) where rownum <= ?`; an offset wraps
    /// `select * from (select row_.*, ROWNUM rownum_ from (<inner>) row_
    /// where rownum <= ?) where rownum_ > ?` with `endRow = offset + limit`
    /// (offset-only rides the fork's `10000000000000` sentinel as the bound
    /// endRow). The wrap binds ride AFTER the inner binds, exactly where
    /// knex's late `_getValueOrParameterFromAttribute` calls bind them.
    pub fn into_sql(mut self) -> Sql {
        let debug = std::env::var("RS_DEBUG_SQL").is_ok();
        let is_mssql = self.dialect == Dialect::MsSql;
        let is_oracle = self.dialect == Dialect::Oracle;
        let mssql_offset_only = is_mssql && self.offset.is_some_and(|offset| offset > 0);
        let mssql_top = is_mssql && self.limit.is_some() && !mssql_offset_only;

        let mut sql = String::from(if mssql_top {
            "SELECT TOP (?) "
        } else {
            "SELECT "
        });
        sql.push_str(&self.columns);
        sql.push_str(" FROM ");
        sql.push_str(&self.from);
        sql.push_str(&self.joins);

        let mut binds = Vec::new();

        if mssql_top {
            // Marker order == bind order: the TOP prefix is the first
            // parameter in the sent text.
            binds.push(Value::Number(self.limit.expect("top limit").into()));
        }

        if !self.where_.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&self.where_);
            binds.append(&mut self.where_binds);
        }

        if !self.group.is_empty() {
            sql.push_str(" GROUP BY ");
            sql.push_str(&self.group);
        }

        if !self.order.is_empty() {
            sql.push_str(" ORDER BY ");
            sql.push_str(
                &self
                    .order
                    .iter()
                    .map(|(fragment, direction)| format!("{fragment} {direction}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }

        if is_oracle {
            let has_limit = self.limit.is_some_and(|limit| limit >= 0);
            let offset = match self.offset {
                Some(offset) if offset > 0 => Some(offset),
                // fork: `if (hasLimit && !offset)` — a zero/absent offset is
                // javascript-falsy and rides the limit-only branch.
                _ => None,
            };

            match (offset, self.limit, has_limit) {
                // offset present: endRow = offset + limit[or the fork's
                // offset-only sentinel]; two wrap binds after the inner set.
                (Some(offset), _, _) => {
                    let end_row = offset
                        + self
                            .limit
                            .filter(|_| has_limit)
                            .unwrap_or(10_000_000_000_000);
                    sql = format!(
                        "select * from (select row_.*, ROWNUM rownum_ from ({sql}) row_ where rownum <= ?) where rownum_ > ?"
                    );
                    binds.push(Value::Number(end_row.into()));
                    binds.push(Value::Number(offset.into()));
                }
                // limit-only (zero offset): single rownum wrap.
                (_, Some(limit), true) => {
                    sql = format!("select * from ({sql}) where rownum <= ?");
                    binds.push(Value::Number(limit.into()));
                }
                _ => {}
            }

            if debug {
                eprintln!("SQL: {sql} | binds: {:?}", binds);
            }

            // Wrap binds ride after the inner (where) binds — text order ==
            // bind order, the shared convention.
            return Sql { text: sql, binds };
        }

        if is_mssql {
            match (self.offset, self.limit) {
                (Some(offset), limit) if offset > 0 => {
                    // T-SQL requires the ROWS suffix on OFFSET even bound.
                    sql.push_str(" OFFSET ? ROWS");
                    binds.push(Value::Number(offset.into()));
                    if let Some(limit) = limit {
                        sql.push_str(" FETCH NEXT ? ROWS ONLY");
                        binds.push(Value::Number(limit.into()));
                    }
                }
                // limit-only rode the TOP prefix; limit<0/-1 and offsetless
                // limit-zero are the unlimited read (fork `limit=-1` strips).
                _ => {}
            }
        } else if let Some(limit) = self.limit {
            sql.push_str(" LIMIT ?");
            binds.push(Value::Number(limit.into()));
        }

        if !is_mssql
            && let Some(offset) = self.offset
            && offset > 0
        {
            if self.limit.is_none() {
                // OFFSET without LIMIT: sqlite/pg both want a LIMIT
                sql.push_str(" LIMIT -1");
            }
            sql.push_str(" OFFSET ?");
            binds.push(Value::Number(offset.into()));
        }

        if debug {
            eprintln!("SQL: {sql} | binds: {:?}", binds);
        }

        Sql { text: sql, binds }
    }
}

fn qualified(dialect: Dialect, table: &str, column: &str) -> String {
    format!(
        "{}.{}",
        dialect.quote_identifier(table),
        dialect.quote_identifier(column)
    )
}

// ── Filter lowering (apply-query/filter + operator.ts port) ──────────────────

#[derive(Clone, Copy, PartialEq)]
enum Logical {
    And,
    Or,
}

impl Logical {
    fn keyword(self) -> &'static str {
        match self {
            Self::And => " AND ",
            Self::Or => " OR ",
        }
    }
}

/// WHERE assembly over a fork-shaped filter value (dotted keys stay flat)
/// plus the gate's merged permission filter (AND-joined after the base).
pub fn build_where(
    statement: &mut Statement,
    schema: &RegistrySchema,
    collection: &str,
    meta: &RegistryCollection,
    filter: Option<&Value>,
    permission_filter: Option<&Value>,
) -> Result<(), DirectusError> {
    if let Some(filter_value) = filter
        && !is_empty_object(filter_value)
    {
        walk_filter(
            statement,
            schema,
            collection,
            meta,
            filter_value,
            Logical::And,
        )?;
    }

    if let Some(permission) = permission_filter
        && !is_empty_object(permission)
    {
        walk_filter(
            statement,
            schema,
            collection,
            meta,
            permission,
            Logical::And,
        )?;
    }

    Ok(())
}

fn is_empty_object(value: &Value) -> bool {
    // ONLY a literal {} is empty (2026-12-19 sweep). The previous
    // is_none_or form treated every NON-object (string, array, number)
    // as empty: a malformed permission filter was skipped entirely
    // (unrestricted), and a non-object branch inside `_or` read as the
    // matches-all {} branch. Non-objects now reach walk_filter, which
    // refuses them as InvalidQuery.
    value.as_object().is_some_and(|map| map.is_empty())
}

/// Logical walk — `_and`/`_or` groups nest in parentheses with their joins;
/// field/operator leaves render through [`render_operator`].
fn walk_filter(
    statement: &mut Statement,
    schema: &RegistrySchema,
    collection: &str,
    meta: &RegistryCollection,
    filter: &Value,
    logical: Logical,
) -> Result<(), DirectusError> {
    let Value::Object(map) = filter else {
        return Err(invalid_query("Invalid filter object"));
    };

    if map.is_empty() {
        // `{}` = full-permission filter: matches all rows (fork short-circuit).
        return Ok(());
    }

    let mut fragment = String::new();
    let mut binds: Vec<Value> = Vec::new();
    let mut first = true;

    for (key, value) in map {
        match key.as_str() {
            "_and" | "_or" => {
                let group = walk_logical_group(statement, schema, collection, meta, value, key)?;

                if let Some((sub_fragment, sub_binds)) = group {
                    if !first {
                        fragment.push_str(logical.keyword());
                    }
                    fragment.push_str(&sub_fragment);
                    binds.extend(sub_binds);
                    first = false;
                }
            }
            "_some" | "_none" => {
                // Relational sub-filters are o2m-only constructs: valve.
                return Err(DirectusError::NotImplemented);
            }
            operator if operator.starts_with('_') => {
                return Err(invalid_query(format!(
                    "Invalid filter syntax: unexpected operator {operator}"
                )));
            }
            field_key => {
                let leaf = walk_field(statement, schema, collection, meta, field_key, value)?;

                if let Some((sub_fragment, sub_binds)) = leaf {
                    if !first {
                        fragment.push_str(logical.keyword());
                    }
                    fragment.push_str(&sub_fragment);
                    binds.extend(sub_binds);
                    first = false;
                }
            }
        }
    }

    if !first {
        statement.where_and(format!("({fragment})"), binds);
    }

    Ok(())
}

/// `_and`/`_or` array groups. An empty `{}` branch inside `_or` short-circuits
/// the whole group (fork: matches-all), inside `_and` is skipped.
fn walk_logical_group(
    statement: &mut Statement,
    schema: &RegistrySchema,
    collection: &str,
    meta: &RegistryCollection,
    value: &Value,
    key: &str,
) -> Result<Option<(String, Vec<Value>)>, DirectusError> {
    let Value::Array(items) = value else {
        return Err(invalid_query("Invalid filter object"));
    };

    // Fail-closed divergence (round two, 2026-12-19): an empty logical
    // group lowered to NO condition, so a permission filter of
    // `{"_or": []}` (or `_and`) was unrestricted. The fork no-ops it too;
    // like malformed `_between`, a stored restriction that spells nothing
    // refuses loud instead of widening.
    if items.is_empty() {
        return Err(invalid_query(format!(
            "Invalid filter operator \"{key}\": expected at least one branch"
        )));
    }

    let keyword = if key == "_and" {
        Logical::And
    } else {
        Logical::Or
    };
    let mut fragment = String::new();
    let mut binds: Vec<Value> = Vec::new();
    let mut first = true;

    for item in items {
        if is_empty_object(item) {
            if keyword == Logical::Or {
                // matches-all branch → the group is always true
                return Ok(None);
            }
            continue;
        }

        let sub = walk_filter_object(statement, schema, collection, meta, item)?;

        if let Some((sub_fragment, sub_binds)) = sub {
            if !first {
                fragment.push_str(keyword.keyword());
            }
            fragment.push_str(&sub_fragment);
            binds.extend(sub_binds);
            first = false;
        }
    }

    if first {
        return Ok(None);
    }

    // Nested binds: sub-fragments reference their binds inside sub_binds only
    // — the WHERE-level bind vec receives them in fragment order.
    Ok(Some((format!("({fragment})"), binds)))
}

/// AND-joined object walk inside a logical group.
fn walk_filter_object(
    statement: &mut Statement,
    schema: &RegistrySchema,
    collection: &str,
    meta: &RegistryCollection,
    filter: &Value,
) -> Result<Option<(String, Vec<Value>)>, DirectusError> {
    let Value::Object(map) = filter else {
        return Err(invalid_query("Invalid filter object"));
    };

    if map.is_empty() {
        return Ok(None);
    }

    let mut fragment = String::new();
    let mut binds: Vec<Value> = Vec::new();
    let mut first = true;

    for (key, value) in map {
        match key.as_str() {
            "_and" | "_or" => {
                let group = walk_logical_group(statement, schema, collection, meta, value, key)?;

                if let Some((sub_fragment, sub_binds)) = group {
                    if !first {
                        fragment.push_str(" AND ");
                    }
                    fragment.push_str(&sub_fragment);
                    binds.extend(sub_binds);
                    first = false;
                }
            }
            "_some" | "_none" => return Err(DirectusError::NotImplemented),
            operator if operator.starts_with('_') => {
                return Err(invalid_query(format!(
                    "Invalid filter syntax: unexpected operator {operator}"
                )));
            }
            field_key => {
                let leaf = walk_field(statement, schema, collection, meta, field_key, value)?;

                if let Some((sub_fragment, sub_binds)) = leaf {
                    if !first {
                        fragment.push_str(" AND ");
                    }
                    fragment.push_str(&sub_fragment);
                    binds.extend(sub_binds);
                    first = false;
                }
            }
        }
    }

    if first {
        return Ok(None);
    }

    Ok(Some((format!("({fragment})"), binds)))
}

/// Field leaf: `fieldKey` (flat, maybe dotted) with its operator object or
/// scalar shorthand. Nested relational objects hop through the schema.
fn walk_field(
    statement: &mut Statement,
    schema: &RegistrySchema,
    collection: &str,
    meta: &RegistryCollection,
    field_key: &str,
    value: &Value,
) -> Result<Option<(String, Vec<Value>)>, DirectusError> {
    let segments: Vec<String> = vec![field_key.to_owned()];

    match value {
        Value::Object(operator_map)
            if !operator_map.is_empty() && operator_map.keys().all(|key| key.starts_with('_')) =>
        {
            let mut fragment = String::new();
            let mut binds: Vec<Value> = Vec::new();
            let mut first = true;

            for (operator, compare) in operator_map {
                let rendered = render_operator(
                    statement, schema, collection, meta, &segments, operator, compare,
                )?;

                if let Some((sub_fragment, sub_binds)) = rendered {
                    if !first {
                        fragment.push_str(" AND ");
                    }
                    fragment.push_str(&sub_fragment);
                    binds.extend(sub_binds);
                    first = false;
                }
            }

            if first {
                return Ok(None);
            }

            Ok(Some((fragment, binds)))
        }
        Value::Object(map) => {
            // Fail closed (round two): `{field: {}}` lowered to no
            // condition (unrestricted permission filter), and a mixed
            // operator/relation object silently reinterpreted its
            // operator keys against the relation column. Both refuse.
            if map.is_empty() {
                return Err(invalid_query(
                    "Invalid filter object: empty field condition",
                ));
            }
            if map.keys().any(|key| key.starts_with('_')) {
                return Err(invalid_query(
                    "Invalid filter object: mixed operator and relation keys",
                ));
            }
            // Nested relational path: {author: {country: {_eq: 'US'}}}
            walk_relation_path(statement, schema, collection, meta, segments, map)
        }
        scalar => {
            // shorthand: {field: value} → _eq
            render_operator(
                statement, schema, collection, meta, &segments, "_eq", scalar,
            )
        }
    }
}

fn walk_relation_path(
    statement: &mut Statement,
    schema: &RegistrySchema,
    collection: &str,
    meta: &RegistryCollection,
    path: Vec<String>,
    map: &Map<String, Value>,
) -> Result<Option<(String, Vec<Value>)>, DirectusError> {
    let mut fragment = String::new();
    let mut binds: Vec<Value> = Vec::new();
    let mut first = true;

    if map.is_empty() {
        return Err(invalid_query(
            "Invalid filter object: empty field condition",
        ));
    }

    for (key, value) in map {
        let rendered = if key.starts_with('_') {
            render_operator(statement, schema, collection, meta, &path, key, value)?
        } else {
            // Clone per key: pushing onto the shared path made sibling
            // keys accumulate each other's segments (wrong column).
            let mut child_path = path.clone();
            child_path.push(key.clone());

            match value {
                Value::Object(nested) if !nested.is_empty() => {
                    walk_relation_path(statement, schema, collection, meta, child_path, nested)?
                }
                Value::Object(_) => {
                    return Err(invalid_query(
                        "Invalid filter object: empty field condition",
                    ));
                }
                scalar => render_operator(
                    statement,
                    schema,
                    collection,
                    meta,
                    &child_path,
                    "_eq",
                    scalar,
                )?,
            }
        };

        if let Some((sub_fragment, sub_binds)) = rendered {
            if !first {
                fragment.push_str(" AND ");
            }
            fragment.push_str(&sub_fragment);
            binds.extend(sub_binds);
            first = false;
        }
    }

    if first {
        return Ok(None);
    }

    Ok(Some((fragment, binds)))
}

/// `applyOperator` port: SQL per operator with the fork's null/empty families
/// and numeric casts (captured `Invalid numeric value` bytes). `Ok(None)` =
/// condition dropped (compareValue undefined / len!=2 between semantics).
#[allow(clippy::too_many_lines)]
fn render_operator(
    statement: &mut Statement,
    schema: &RegistrySchema,
    collection: &str,
    meta: &RegistryCollection,
    path: &[String],
    operator: &str,
    compare: &Value,
) -> Result<Option<(String, Vec<Value>)>, DirectusError> {
    let column = statement.column_for_path(schema, collection, path)?;

    // Null/empty operator families take their compare value UNCAST (fork:
    // the checks precede any value conversion — `_null` with `false` is a
    // no-op, not a numeric cast).
    let null_family = matches!(operator, "_null" | "_nnull" | "_empty" | "_nempty");

    let field_type = if null_family {
        None
    } else {
        target_field_type(schema, collection, path)
    };
    let compare = cast_compare_value(operator, compare, field_type.as_deref())?;

    let plain = |fragment: String,
                 binds: Vec<Value>|
     -> Result<Option<(String, Vec<Value>)>, DirectusError> {
        Ok(Some((fragment, binds)))
    };

    match operator {
        // Null/empty families (fork operator.js): the boolean compare
        // INVERTS, never disables — `_null:false` is IS NOT NULL and
        // `_nnull:false` is IS NULL. Round two (2026-12-19): the previous
        // guards dropped `_nnull:true` / `_nempty:true` (the natural JSON
        // permission-filter shape) and every `false` variant, silently
        // widening a permission filter to unrestricted.
        "_null" if compare.as_bool() != Some(false) => plain(format!("{column} IS NULL"), vec![]),
        "_nnull" if compare.as_bool() == Some(false) => plain(format!("{column} IS NULL"), vec![]),
        "_nnull" => plain(format!("{column} IS NOT NULL"), vec![]),
        "_null" => plain(format!("{column} IS NOT NULL"), vec![]),
        "_eq" | "_ieq" if compare.is_null() => plain(format!("{column} IS NULL"), vec![]),
        "_neq" | "_nieq" if compare.is_null() => plain(format!("{column} IS NOT NULL"), vec![]),
        "_empty" if compare.as_bool() != Some(false) => {
            plain(format!("({column} IS NULL OR {column} = '')"), vec![])
        }
        "_nempty" if compare.as_bool() == Some(false) => {
            plain(format!("({column} IS NULL OR {column} = '')"), vec![])
        }
        "_nempty" => plain(format!("({column} IS NOT NULL AND {column} != '')"), vec![]),
        "_empty" => plain(format!("({column} IS NOT NULL AND {column} != '')"), vec![]),

        // Scalar comparisons.
        "_eq" => plain(format!("{column} = ?"), vec![compare.clone()]),
        "_neq" => plain(format!("{column} != ?"), vec![compare.clone()]),
        "_ieq" if let Some(cmp) = compare.as_str() => plain(
            format!("LOWER({column}) = ?"),
            vec![Value::String(cmp.to_lowercase())],
        ),
        "_nieq" if let Some(cmp) = compare.as_str() => plain(
            format!("LOWER({column}) <> ?"),
            vec![Value::String(cmp.to_lowercase())],
        ),
        // 12.8 string operators: a non-string compare is a typed 400
        // (InvalidQuery), never a dropped condition or a 500.
        "_ieq" | "_nieq" => Err(invalid_query(format!(
            "Invalid filter operator \"{operator}\": expected a string value"
        ))),
        "_gt" => plain(format!("{column} > ?"), vec![compare.clone()]),
        "_gte" => plain(format!("{column} >= ?"), vec![compare.clone()]),
        "_lt" => plain(format!("{column} < ?"), vec![compare.clone()]),
        "_lte" => plain(format!("{column} <= ?"), vec![compare.clone()]),

        // LIKE families (byte-faithful patterns).
        "_contains" => plain(
            format!("{column} LIKE ?"),
            vec![Value::String(like_value(&compare, true, true))],
        ),
        "_ncontains" => plain(
            format!("{column} NOT LIKE ?"),
            vec![Value::String(like_value(&compare, true, true))],
        ),
        "_icontains" => plain(
            format!("LOWER({column}) LIKE ?"),
            vec![Value::String(
                like_value(&compare, true, true).to_lowercase(),
            )],
        ),
        "_nicontains" => plain(
            format!("LOWER({column}) NOT LIKE ?"),
            vec![Value::String(
                like_value(&compare, true, true).to_lowercase(),
            )],
        ),
        "_starts_with" => plain(
            format!("{column} LIKE ?"),
            vec![Value::String(like_value(&compare, false, true))],
        ),
        "_nstarts_with" => plain(
            format!("{column} NOT LIKE ?"),
            vec![Value::String(like_value(&compare, false, true))],
        ),
        "_istarts_with" => plain(
            format!("LOWER({column}) LIKE ?"),
            vec![Value::String(
                like_value(&compare, false, true).to_lowercase(),
            )],
        ),
        "_nistarts_with" => plain(
            format!("LOWER({column}) NOT LIKE ?"),
            vec![Value::String(
                like_value(&compare, false, true).to_lowercase(),
            )],
        ),
        "_ends_with" => plain(
            format!("{column} LIKE ?"),
            vec![Value::String(like_value(&compare, true, false))],
        ),
        "_nends_with" => plain(
            format!("{column} NOT LIKE ?"),
            vec![Value::String(like_value(&compare, true, false))],
        ),
        "_iends_with" => plain(
            format!("LOWER({column}) LIKE ?"),
            vec![Value::String(
                like_value(&compare, true, false).to_lowercase(),
            )],
        ),
        "_niends_with" => plain(
            format!("LOWER({column}) NOT LIKE ?"),
            vec![Value::String(
                like_value(&compare, true, false).to_lowercase(),
            )],
        ),

        // List + between families (fork: string CSV splits; empty → knex
        // short-circuit literals `1 = 0` / `1 = 1`).
        "_in" | "_nin" => {
            let values = match compare {
                Value::Array(items) => items.clone(),
                Value::String(text) => text
                    .split(',')
                    .map(|part| Value::String(part.trim().to_owned()))
                    .collect(),
                other => vec![other.clone()],
            };

            if values.is_empty() {
                let literal = if operator == "_in" { "1 = 0" } else { "1 = 1" };
                return plain(literal.to_owned(), vec![]);
            }

            let negator = if operator == "_in" { "" } else { " NOT" };
            let mut fragment = format!("{column}{negator} IN (");

            for (index, _value) in values.iter().enumerate() {
                if index > 0 {
                    fragment.push_str(", ");
                }
                fragment.push('?');
            }
            fragment.push(')');

            plain(fragment, values)
        }
        "_between" | "_nbetween" => {
            let mut values = match compare {
                Value::Array(items) => items.clone(),
                Value::String(text) => text
                    .split(',')
                    .map(|part| Value::String(part.trim().to_owned()))
                    .collect(),
                _ => Vec::new(),
            };

            if values.len() != 2 {
                // Fail-closed divergence (2026-12-19 sweep): the fork
                // silently ignores a malformed _between, which in a
                // PERMISSION filter widens the row set to unrestricted.
                // Refuse loud instead of dropping the condition.
                return Err(invalid_query(format!(
                    "Invalid filter operator \"{operator}\": expected exactly 2 values"
                )));
            }

            let low = values.remove(0);
            let high = values.remove(0);
            let negator = if operator == "_between" { "" } else { " NOT" };

            plain(
                format!("{column}{negator} BETWEEN ? AND ?"),
                vec![low, high],
            )
        }

        "_json" => {
            let Value::Object(entries) = compare else {
                // Fail-closed (2026-12-19 sweep): dropping a malformed
                // _json condition widens a permission filter.
                return Err(invalid_query(
                    "Invalid filter operator \"_json\": expected an object",
                ));
            };

            render_json_conditions(
                statement,
                schema,
                collection,
                meta,
                path,
                &entries,
                operator_field(path),
            )
        }

        "_intersects" | "_nintersects" | "_intersects_bbox" | "_nintersects_bbox" => {
            // Geometry helpers out of the M1 fixture scope (valve).
            Err(DirectusError::NotImplemented)
        }

        unknown => Err(invalid_query(format!(
            "Invalid filter operator \"{unknown}\""
        ))),
    }
}

fn operator_field(path: &[String]) -> String {
    path.last().cloned().unwrap_or_default()
}

/// `_json` conditions (applyJsonConditions port): each path renders the
/// dialect helper's json expression and the operator comparison after it.
fn render_json_conditions(
    statement: &mut Statement,
    schema: &RegistrySchema,
    collection: &str,
    _meta: &RegistryCollection,
    path: &[String],
    entries: &Map<String, Value>,
    _field: String,
) -> Result<Option<(String, Vec<Value>)>, DirectusError> {
    let column = statement.column_for_path(schema, collection, path)?;
    let (table, raw_column) = unquote_qualified(&column);

    let Some(field_meta) = schema
        .collection(&table)
        .and_then(|meta| meta.fields.get(&raw_column))
        .cloned()
    else {
        return Err(invalid_query(format!(
            "\"{table}.{raw_column}\" is not a JSON field"
        )));
    };

    if field_meta.r#type != "json" {
        return Err(invalid_query(format!(
            "\"{table}.{raw_column}\" is not a JSON field"
        )));
    }

    // Fail closed (round two): an empty `_json` object, a non-object
    // inner condition, and an empty logical array all lowered to NO
    // condition (dropped restriction), and only the FIRST operator of a
    // multi-operator inner object rendered. All refuse or render fully.
    if entries.is_empty() {
        return Err(invalid_query(
            "Invalid filter operator \"_json\": expected at least one condition",
        ));
    }

    let mut fragment = String::new();
    let mut binds: Vec<Value> = Vec::new();
    let mut first = true;

    for (path_key, inner) in entries {
        // Logical operators inside _json recurse as arrays of sub-groups.
        if path_key == "_or" || path_key == "_and" {
            let Value::Array(items) = inner else {
                return Err(invalid_query(format!(
                    "\"_json\" logical operator \"{path_key}\" must be an array"
                )));
            };

            if items.is_empty() {
                return Err(invalid_query(format!(
                    "\"_json\" logical operator \"{path_key}\" must not be empty"
                )));
            }

            for sub in items {
                let Some(rendered) = render_json_conditions(
                    statement,
                    schema,
                    collection,
                    _meta,
                    path,
                    sub.as_object().ok_or_else(|| {
                        invalid_query("\"_json\" logical operator entries must be objects")
                    })?,
                    _field.clone(),
                )?
                else {
                    continue;
                };

                if !first {
                    fragment.push_str(if path_key == "_or" { " OR " } else { " AND " });
                }

                fragment.push_str(&rendered.0);
                binds.extend(rendered.1);
                first = false;
            }

            continue;
        }

        let Some(inner_object) = inner.as_object() else {
            return Err(invalid_query(
                "Invalid filter operator \"_json\": conditions must be objects",
            ));
        };

        if inner_object.is_empty() {
            return Err(invalid_query(
                "Invalid filter operator \"_json\": empty condition",
            ));
        }

        for (operator, compare) in inner_object {
            let normalized_path = directus_db::parse_json_path(path_key).map_err(invalid_query)?;
            let expression = directus_db::json_column_expression(
                statement.dialect(),
                &table,
                &raw_column,
                directus_db::JsonOptions {
                    db_type: field_meta.db_type.as_deref(),
                    json_path: &normalized_path,
                    // fork: numeric return when the compare value is numeric
                    return_type: if compare.is_number() {
                        Some(directus_db::JsonReturnType::Numeric)
                    } else {
                        Some(directus_db::JsonReturnType::Text)
                    },
                },
            )
            .map_err(|error| invalid_query(error.to_string()))?;

            if !first {
                fragment.push_str(" AND ");
            }
            first = false;

            // The expression carries `?` markers + binds inline. (Rendered
            // per operator: a multi-operator inner object AND-joins every
            // operator, never just the first.) Case-insensitive arms wrap
            // the expression in LOWER(...) below, so the push lives in
            // each arm rather than here.

            // 12.8 case-insensitive string operators inside `_json`
            // (original implementation): LOWER on the extracted text,
            // lowercased bind; non-string compare refuses typed.
            if matches!(
                operator.as_str(),
                "_ieq" | "_nieq" | "_icontains" | "_nicontains"
            ) {
                let Some(text) = compare.as_str() else {
                    return Err(invalid_query(format!(
                        "Invalid filter operator \"{operator}\" inside _json: expected a string value"
                    )));
                };
                let (sql_op, bind) = match operator.as_str() {
                    "_ieq" => ("=", text.to_lowercase()),
                    "_nieq" => ("<>", text.to_lowercase()),
                    "_icontains" => ("LIKE", like_value(compare, true, true).to_lowercase()),
                    _ => ("NOT LIKE", like_value(compare, true, true).to_lowercase()),
                };
                fragment.push_str(&format!("LOWER({}) {sql_op} ?", expression.text));
                binds.extend(expression.binds);
                binds.push(Value::String(bind));
                continue;
            }

            fragment.push_str(&expression.text);
            binds.extend(expression.binds);

            let condition = match operator.as_str() {
                "_eq" => " = ?",
                "_neq" => " != ?",
                "_gt" => " > ?",
                "_gte" => " >= ?",
                "_lt" => " < ?",
                "_lte" => " <= ?",
                "_in" | "_nin" => {
                    let values: Vec<Value> = match compare {
                        Value::Array(items) => items.clone(),
                        Value::String(text) => text
                            .split(',')
                            .map(|part| Value::String(part.trim().to_owned()))
                            .collect(),
                        other => vec![other.clone()],
                    };

                    if values.is_empty() {
                        // Empty list would render `IN ()` (invalid SQL);
                        // refuse typed instead of relying on a DB error.
                        return Err(invalid_query(format!(
                            "Invalid filter operator \"{operator}\" inside _json: expected at least one value"
                        )));
                    }
                    let negator = if operator == "_in" { "" } else { " NOT" };
                    fragment.push_str(&format!("{negator} IN ("));
                    for (index, _) in values.iter().enumerate() {
                        if index > 0 {
                            fragment.push_str(", ");
                        }
                        fragment.push('?');
                    }
                    fragment.push(')');
                    binds.extend(values);
                    // already appended
                    continue;
                }
                other => {
                    return Err(invalid_query(format!(
                        "Invalid filter operator \"{other}\" inside _json"
                    )));
                }
            };

            fragment.push_str(condition);
            binds.push(compare.clone());
        }
    }

    if first {
        return Ok(None);
    }

    Ok(Some((format!("({fragment})"), binds)))
}

fn unquote_qualified(qualified: &str) -> (String, String) {
    let parts: Vec<String> = qualified
        .split('.')
        .map(|part| {
            part.trim_matches(|ch| ch == '"' || ch == '`' || ch == '[' || ch == ']')
                .to_owned()
        })
        .collect();

    (
        parts.first().cloned().unwrap_or_default(),
        parts.get(1).cloned().unwrap_or_default(),
    )
}

/// Target field type for casting: leaf column's registry type in its owning
/// collection (m2o hops resolve into the related table).
fn target_field_type(schema: &RegistrySchema, collection: &str, path: &[String]) -> Option<String> {
    if path.len() == 1 {
        return schema
            .collection(collection)
            .and_then(|meta| meta.fields.get(&path[0]))
            .map(|field| field.r#type.clone());
    }

    let Some((related, RelationKind::ManyToOne)) = resolve_relation(schema, collection, &path[0])
    else {
        return None;
    };

    schema
        .collection(&related)
        .and_then(|meta| meta.fields.get(path.last()?))
        .map(|field| field.r#type.clone())
}

/// `castToNumber` for numeric-typed fields (fork operator.ts); strings parse
/// non-`_in`/`_nin` comparisons and arrays cast per entry with the captured
/// `Invalid numeric value` error bytes.
fn cast_compare_value(
    operator: &str,
    compare: &Value,
    field_type: Option<&str>,
) -> Result<Value, DirectusError> {
    let Some(field_type) = field_type else {
        return Ok(compare.clone());
    };

    let numeric = matches!(field_type, "integer" | "float" | "decimal" | "bigInteger");

    if !numeric {
        return Ok(compare.clone());
    }

    match compare {
        Value::Null | Value::Number(_) => Ok(compare.clone()),
        Value::String(text) => match operator {
            "_in" | "_nin" | "_between" | "_nbetween" => Ok(Value::String(text.clone())),
            _ => {
                let parsed: f64 = text
                    .parse()
                    .map_err(|_| invalid_query("Invalid numeric value"))?;
                Ok(Value::Number(number_f64(parsed)))
            }
        },
        Value::Array(items) => {
            let mut cast = Vec::with_capacity(items.len());

            for item in items {
                match item {
                    Value::Array(_) => return Err(invalid_query("Invalid numeric value")),
                    Value::Number(_) => cast.push(item.clone()),
                    Value::String(text) => {
                        let parsed: f64 = text
                            .parse()
                            .map_err(|_| invalid_query("Invalid numeric value"))?;
                        cast.push(Value::Number(number_f64(parsed)));
                    }
                    other => cast.push(other.clone()),
                }
            }

            Ok(Value::Array(cast))
        }
        other => Ok(other.clone()),
    }
}

fn number_f64(value: f64) -> serde_json::Number {
    serde_json::Number::from_f64(value).unwrap_or(serde_json::Number::from(0))
}

fn like_value(value: &Value, prefix: bool, suffix: bool) -> String {
    let raw = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        other => other.to_string(),
    };

    format!(
        "{}{}{}",
        if prefix { "%" } else { "" },
        raw,
        if suffix { "%" } else { "" }
    )
}

// ── Search (apply-search.ts port) ────────────────────────────────────────────

/// Whether a field participates in `search` (fork rule: searchable AND not
/// concealed).
pub fn field_is_searchable(field: &RegistryField) -> bool {
    field.searchable && !field.special.iter().any(|special| special == "conceal")
}

/// One OR-group over all searchable fields for a `search` term
/// (`apply-search.ts` port: string/text LIKE lower, numeric equality when the
/// term parses, uuid equality on valid uuid shape; no applicable fields →
/// `1 = 0`).
pub fn render_search_group(
    statement: &mut Statement,
    collection: &str,
    meta: &RegistryCollection,
    search: &str,
    allowed_fields: Option<&std::collections::BTreeSet<String>>,
) -> Result<(), DirectusError> {
    let fields: Vec<(&String, &RegistryField)> = meta
        .field_order
        .iter()
        .filter_map(|name| meta.fields.get(name).map(|field| (name, field)))
        .filter(|(_, field)| field_is_searchable(field))
        // Dogfood 2026-12-18: search is not a substring oracle over fields
        // the permission rows never granted. `None` = unrestricted (admin
        // or a `*` grant); `Some(set)` intersects the searchable fields
        // with the caller's field allowlist.
        .filter(|(name, _)| allowed_fields.is_none_or(|allowed| allowed.contains(*name)))
        .collect();

    let mut fragment = String::new();
    let mut binds: Vec<Value> = Vec::new();
    let mut any = false;

    for (name, field) in &fields {
        let condition: Option<(String, Value)> = match field.r#type.as_str() {
            "string" | "text" => {
                let condition = format!(
                    "LOWER({}) LIKE ?",
                    qualified(statement.dialect(), collection, name)
                );
                Some((
                    condition,
                    Value::String(format!("%{}%", search.to_lowercase())),
                ))
            }
            "integer" | "float" | "decimal" | "bigInteger" => {
                // fork: numeric fields included only when the term parses
                let Ok(number) = search.parse::<f64>() else {
                    continue;
                };
                Some((
                    qualified(statement.dialect(), collection, name),
                    Value::Number(number_f64(number)),
                ))
            }
            "uuid" => {
                if !is_uuid_shape(search) {
                    continue;
                }
                Some((
                    qualified(statement.dialect(), collection, name),
                    Value::String(search.to_owned()),
                ))
            }
            _ => None,
        };

        if let Some((condition, bind)) = condition {
            if any {
                fragment.push_str(" OR ");
            }
            fragment.push_str(&condition);

            // numeric/uuid conditions are bare columns: append the comparison
            if field.r#type != "string" && field.r#type != "text" {
                fragment.push_str(" = ?");
            }

            binds.push(bind);
            any = true;
        }
    }

    if !any {
        // fork: needsFallbackCondition → orWhereRaw('1 = 0')
        statement.where_and("1 = 0".to_owned(), vec![]);
        return Ok(());
    }

    statement.where_and(format!("({fragment})"), binds);
    Ok(())
}

fn is_uuid_shape(search: &str) -> bool {
    search.len() == 36
        && search.chars().filter(|ch| *ch == '-').count() == 4
        && search.chars().all(|ch| ch.is_ascii_hexdigit() || ch == '-')
}

// ── Aggregates (apply-aggregate.ts port) ─────────────────────────────────────

/// Builds the aggregate expression fragment for one `count(field)`-style
/// entry, dialect-aware, binding nothing user-controlled directly.
pub fn aggregate_expression(
    statement: &mut Statement,
    collection: &str,
    operation: &str,
    field: &str,
    meta: &RegistryCollection,
) -> Result<String, DirectusError> {
    let alias = |name: &str| statement.dialect.quote_identifier(name);

    match operation {
        "countAll" => Ok(format!("COUNT(*) AS {}", alias("countAll"))),
        "count" => match field {
            "*" => Ok(format!("COUNT(*) AS {}", alias("count"))),
            _ => {
                let column = meta
                    .fields
                    .get(field)
                    .ok_or_else(|| collection_forbidden(collection))?;
                Ok(format!(
                    "COUNT({}) AS {}",
                    qualified(statement.dialect(), collection, &column.field),
                    alias(&format!("count->{field}")),
                ))
            }
        },
        "countDistinct" => {
            let column = meta
                .fields
                .get(field)
                .ok_or_else(|| collection_forbidden(collection))?;
            Ok(format!(
                "COUNT(DISTINCT {}) AS {}",
                qualified(statement.dialect(), collection, &column.field),
                alias(&format!("countDistinct->{field}")),
            ))
        }
        "sum" | "sumDistinct" | "avg" | "avgDistinct" | "min" | "max" => {
            let column = meta
                .fields
                .get(field)
                .ok_or_else(|| collection_forbidden(collection))?;

            let function = match operation {
                "sum" | "sumDistinct" => "SUM",
                "avg" | "avgDistinct" => "AVG",
                "min" => "MIN",
                "max" => "MAX",
                _ => unreachable!(),
            };

            let distinct = if operation.ends_with("Distinct") {
                "DISTINCT "
            } else {
                ""
            };

            Ok(format!(
                "{function}({distinct}{}) AS {}",
                qualified(statement.dialect(), collection, &column.field),
                alias(&format!("{operation}->{field}")),
            ))
        }
        unknown => Err(invalid_query(format!(
            "Unsupported aggregate operation \"{unknown}\""
        ))),
    }
}

// ── Sort (apply-sort.ts port subset) ────────────────────────────────────────

/// knex alias → JSON nesting (`deep-map-response.ts` subset): `sum->views` →
/// `{sum: {views: …}}`, siblings merge into their group object.
pub fn shaped_item(row: RowMap) -> Value {
    let mut shaped = Map::new();
    let mut nested: Map<String, Value> = Map::new();

    for (key, value) in row {
        if key.contains("->") {
            let mut parts = key.splitn(2, "->");
            let group = parts.next().unwrap_or("").to_owned();
            let rest = parts.next().unwrap_or("").to_owned();

            let group_entry = nested
                .entry(group)
                .or_insert_with(|| Value::Object(Map::new()));

            if let Value::Object(group_map) = group_entry {
                group_map.insert(rest, value);
            }
        } else {
            shaped.insert(key, value);
        }
    }

    for (group_key, group_value) in nested {
        shaped.insert(group_key, group_value);
    }

    Value::Object(shaped)
}

/// Shapes raw driver rows into the fork's item objects (per-field casts driven
/// by schema types at the call site).
pub fn shaped_items(rows: Vec<RowMap>) -> Vec<Value> {
    let _ = 0;

    rows.into_iter().map(shaped_item).collect()
}

/// Row shaping: JSON-typed columns arriving as strings parse to documents
/// (fork payload cast-json); everything else keeps the driver's value.
pub fn shape_payload_value(field: Option<&RegistryField>, value: &mut Value) {
    let Some(field) = field else { return };

    if field.r#type == "json"
        && let Value::String(text) = value
        && let Ok(parsed) = serde_json::from_str::<Value>(text)
        && (parsed.is_object() || parsed.is_array())
    {
        *value = parsed;
    }
}

const _UNUSED_MARKER: &str = "removed placeholder in favor of clean search rendering";

#[cfg(test)]
mod failopen_tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn schema_and_meta() -> (RegistrySchema, RegistryCollection) {
        let meta = RegistryCollection {
            collection: "posts".to_owned(),
            primary: "id".to_owned(),
            singleton: false,
            note: Value::Null,
            sort_field: None,
            accountability: "all".to_owned(),
            status: "active".to_owned(),
            fields: BTreeMap::new(),
            field_order: vec!["id".to_owned(), "views".to_owned()],
        };
        let schema = RegistrySchema {
            collections: BTreeMap::from([("posts".to_owned(), Arc::new(meta.clone()))]),
            relations: Vec::new(),
        };
        (schema, meta)
    }

    /// Fail-open sweep 2026-12-19: malformed conditions refuse instead of
    /// being dropped (dropping widens a permission filter), and a
    /// non-object permission filter / `_or` branch is never matches-all.
    #[test]
    fn malformed_filter_conditions_refuse_not_drop() {
        let (schema, meta) = schema_and_meta();
        for permission in [
            json!({"views": {"_between": [1]}}),
            json!({"views": {"_json": "nope"}}),
            json!("not-an-object"),
            json!({"_or": ["garbage"]}),
            json!([{"views": {"_eq": 1}}]),
        ] {
            let mut statement = Statement::new(Dialect::Sqlite);
            let result = build_where(
                &mut statement,
                &schema,
                "posts",
                &meta,
                None,
                Some(&permission),
            );
            assert!(
                result.is_err(),
                "permission filter {permission} must refuse"
            );
        }
        // The literal {} permission filter stays unrestricted (fork), and
        // a well-formed restriction still lowers.
        let mut statement = Statement::new(Dialect::Sqlite);
        assert!(
            build_where(
                &mut statement,
                &schema,
                "posts",
                &meta,
                None,
                Some(&json!({}))
            )
            .is_ok()
        );
        let mut statement = Statement::new(Dialect::Sqlite);
        assert!(
            build_where(
                &mut statement,
                &schema,
                "posts",
                &meta,
                None,
                Some(&json!({"views": {"_between": [1, 5]}})),
            )
            .is_ok()
        );
    }

    /// Round two: null/empty family truth table is fork-exact — the
    /// boolean inverts, never drops. `_nnull:true` (the natural JSON
    /// permission shape) must render IS NOT NULL, not vanish.
    #[test]
    fn null_empty_family_inverts_never_drops() {
        let (schema, meta) = schema_and_meta();
        for (filter, needle) in [
            (json!({"views": {"_nnull": true}}), "IS NOT NULL"),
            (json!({"views": {"_nnull": false}}), "IS NULL"),
            (json!({"views": {"_null": false}}), "IS NOT NULL"),
            (json!({"views": {"_null": true}}), "IS NULL"),
            (json!({"views": {"_nempty": true}}), "IS NOT NULL"),
            (json!({"views": {"_empty": false}}), "IS NOT NULL"),
            (json!({"views": {"_nempty": false}}), "IS NULL"),
        ] {
            let mut statement = Statement::new(Dialect::Sqlite);
            build_where(&mut statement, &schema, "posts", &meta, None, Some(&filter))
                .expect("lowers");
            assert!(
                statement.where_.contains(needle),
                "{filter} must render {needle}, got {:?}",
                statement.where_
            );
            // IS NULL must not be satisfied by IS NOT NULL text.
            if needle == "IS NULL" {
                assert!(!statement.where_.contains("IS NOT NULL"), "{filter}");
            }
        }
    }

    /// Round two: empty logical groups, empty field conditions, mixed
    /// operator/relation objects, and empty `_json` refuse instead of
    /// lowering to no condition (unrestricted permission filter).
    #[test]
    fn empty_and_mixed_conditions_refuse_not_widen() {
        let (mut schema, mut meta) = schema_and_meta();
        // `views` as a real json field so `_json` shapes reach the
        // condition checks instead of the not-a-json-field refusal.
        meta.fields.insert(
            "views".to_owned(),
            RegistryField {
                field: "views".to_owned(),
                r#type: "json".to_owned(),
                db_type: Some("json".to_owned()),
                default_value: Value::Null,
                nullable: true,
                generated: false,
                special: Vec::new(),
                alias: false,
                searchable: false,
            },
        );
        schema
            .collections
            .insert("posts".to_owned(), Arc::new(meta.clone()));
        for permission in [
            json!({"_or": []}),
            json!({"_and": []}),
            json!({"views": {}}),
            json!({"views": {"_eq": 1, "nested": {"_eq": 2}}}),
            json!({"views": {"_json": {}}}),
            json!({"views": {"_json": {"a": "nope"}}}),
            json!({"views": {"_json": {"a": {}}}}),
            json!({"views": {"_json": {"_or": []}}}),
            json!({"views": {"_json": {"a": {"_in": []}}}}),
            json!({"views": {"_json": {"a": {"_nin": []}}}}),
        ] {
            let mut statement = Statement::new(Dialect::Sqlite);
            assert!(
                build_where(
                    &mut statement,
                    &schema,
                    "posts",
                    &meta,
                    None,
                    Some(&permission),
                )
                .is_err(),
                "permission filter {permission} must refuse"
            );
        }
    }

    #[test]
    fn empty_column_path_refuses_not_panics() {
        let (schema, _meta) = schema_and_meta();
        let mut statement = Statement::new(Dialect::Sqlite);
        assert!(statement.column_for_path(&schema, "posts", &[]).is_err());
    }

    /// Directus 12.8.0 case-insensitive string operators (`_ieq`,
    /// `_nieq`, `_nicontains`): LOWER-wrapped column, lowercased bind,
    /// null `_ieq`/`_nieq` keep the null-family meaning, and a
    /// non-string compare refuses typed instead of dropping.
    #[test]
    fn case_insensitive_operators_lower_and_bind_lowercased() {
        let (schema, meta) = schema_and_meta();
        for (filter, needle, bind) in [
            (
                json!({"views": {"_ieq": "Directus"}}),
                "LOWER(",
                Some(json!("directus")),
            ),
            (
                json!({"views": {"_nieq": "Directus"}}),
                "<> ?",
                Some(json!("directus")),
            ),
            (
                json!({"views": {"_nicontains": "RECT"}}),
                "NOT LIKE ?",
                Some(json!("%rect%")),
            ),
            (json!({"views": {"_ieq": null}}), "IS NULL", None),
            (json!({"views": {"_nieq": null}}), "IS NOT NULL", None),
        ] {
            let mut statement = Statement::new(Dialect::Sqlite);
            build_where(&mut statement, &schema, "posts", &meta, Some(&filter), None)
                .expect("lowers");
            assert!(
                statement.where_.contains(needle),
                "{filter} must render {needle}, got {:?}",
                statement.where_
            );
            if let Some(bind) = bind {
                assert_eq!(statement.where_binds, vec![bind], "{filter}");
            } else {
                assert!(statement.where_binds.is_empty(), "{filter}");
            }
        }
        for filter in [
            json!({"views": {"_ieq": 42}}),
            json!({"views": {"_nieq": true}}),
            json!({"views": {"_ieq": ["a"]}}),
        ] {
            let mut statement = Statement::new(Dialect::Sqlite);
            assert!(
                build_where(&mut statement, &schema, "posts", &meta, Some(&filter), None).is_err(),
                "{filter} must refuse typed"
            );
        }
    }
}
