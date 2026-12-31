//! Engine facade: executes parsed queries against a dialect pool with a
//! resolved registry schema (`run-ast` port subset — see lower/lower_selection
//! module docs for scope).

use crate::lower::{
    RelationKind, aggregate_expression, build_where, collection_forbidden, db_error, invalid_query,
    render_search_group, shaped_items,
};
use crate::lower_selection::{SelectionChild, parse_selection};
use crate::params::{AggregateValue, ItemsQuery, QUERY_LIMIT_DEFAULT};
use directus_core::error::DirectusError;
use directus_db::Dialect;
use directus_db::SqlDialect;
use directus_db::{Db, RowMap, Sql};
use directus_schema::{RegistryCollection, RegistrySchema};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// Permission rows from the gate (non-admin): their filters merge into the
/// query before execution (field masking M1 subset — the rows' `permissions`
/// filter AND-jins with the query filter; per-row CASE/WHEN masking is the
/// documented seam).
#[derive(Clone)]
pub struct Engine<'a> {
    /// The database the SQL runs on.
    pub db: &'a Db,
    /// The schema the query resolves against.
    pub schema: &'a RegistrySchema,
    /// The permission rows merged into every query (field-mask seam).
    pub gate_rows: Vec<directus_permissions::policy::PermissionRow>,
}

impl Engine<'_> {
    fn dialect(&self) -> Dialect {
        self.db.dialect()
    }

    fn merged_permission_filter(&self) -> Result<Option<Value>, DirectusError> {
        let mut merged: Option<Value> = None;

        for row in &self.gate_rows {
            let Some(filter) = &row.permissions else {
                continue;
            };
            // Fail closed (2026-12-19 sweep, HIGH): only a literal {}
            // permission filter means unrestricted. A non-object filter
            // (unparsed JSON text, array, scalar) was previously SKIPPED,
            // silently dropping the row-level restriction. Refuse loud.
            // A literal null filter is the stored "no restriction"
            // (fork parity), like `{}`. Every other non-object refuses.
            if filter.is_null() {
                continue;
            }
            match filter.as_object() {
                Some(map) if map.is_empty() => continue,
                Some(_) => {}
                None => {
                    return Err(invalid_query(
                        "Invalid permission filter: expected an object",
                    ));
                }
            }

            merged = Some(match merged {
                None => filter.clone(),
                Some(existing) => serde_json::json!({ "_and": [existing, filter.clone()] }),
            });
        }

        Ok(merged)
    }

    /// `readByQuery` port — shaped items.
    pub async fn read_by_query(
        &self,
        collection: &str,
        query: &ItemsQuery,
    ) -> Result<Vec<Value>, DirectusError> {
        // Aggregate/group branch (fork: the aggregate||group code path).
        let aggregate_present = query
            .aggregate
            .as_ref()
            .is_some_and(|aggregate| !aggregate.is_empty());
        let group_present = query.group.as_ref().is_some_and(|group| !group.is_empty());

        if aggregate_present || group_present {
            return self.run_aggregate(collection, query).await;
        }

        let Some(selection) = parse_selection(self.schema, collection, query)? else {
            return Err(invalid_query("Aggregate query without selections"));
        };

        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        let items = self
            .read_by_query_selection(collection, meta, query, &selection)
            .await?;

        // Output shaping: JSON string parse + requested-key order.
        Ok(self.shape_rows_selection(meta, items, &selection))
    }

    async fn read_by_query_selection(
        &self,
        collection: &str,
        meta: &RegistryCollection,
        query: &ItemsQuery,
        selection: &crate::lower_selection::Selection,
    ) -> Result<Vec<RowMap>, DirectusError> {
        let rows = self
            .run_root_with_children(
                collection,
                meta,
                query,
                &selection.leaves,
                &selection.children,
            )
            .await?;

        let mut items: Vec<RowMap> = rows;

        for child in &selection.children {
            self.merge_m2o_children(collection, child, &mut items)
                .await?;
        }

        Ok(items)
    }

    /// Read with a pre-built selection (the API layer attaches `deep`
    /// parameters to the children before the child merges).
    pub async fn read_by_query_with_selection(
        &self,
        collection: &str,
        query: &ItemsQuery,
        selection: &crate::lower_selection::Selection,
    ) -> Result<Vec<Value>, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        let items = self
            .read_by_query_selection(collection, meta, query, selection)
            .await?;

        Ok(self.shape_rows_selection(meta, items, selection))
    }

    /// `readOne` port: pk filter + row → single item; MISSING rows and
    /// malformed keys raise the fork's plain `ForbiddenError` (privacy — capture:
    /// `/items/blog_posts/99999` → 403 FORBIDDEN "You don't have permission to
    /// access this.").
    pub async fn read_one(
        &self,
        collection: &str,
        key: &str,
        query: &ItemsQuery,
    ) -> Result<Value, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        validate_key(meta, key)?;

        let mut filtered = query.clone();
        let key_filter = serde_json::json!({ meta.primary.clone(): { "_eq": key } });

        filtered.filter = Some(match query.filter.clone() {
            Some(existing) => serde_json::json!({ "_and": [ key_filter, existing ] }),
            None => key_filter,
        });

        // readOne has no implicit limit cap.
        filtered.limit = Some(-1);

        let items = self.read_by_query(collection, &filtered).await?;

        match items.into_iter().next() {
            Some(item) => Ok(item),
            None => Err(DirectusError::Forbidden { reason: None }),
        }
    }

    /// Runs a root query with nested children — the deep-select executor
    /// (`read_by_query` with relations fan out to per-child queries shaped
    /// back into the response).
    pub async fn run_root_with_children(
        &self,
        collection: &str,
        meta: &RegistryCollection,
        query: &ItemsQuery,
        leaves: &[crate::lower_selection::SelectionLeaf],
        children: &[SelectionChild],
    ) -> Result<Vec<RowMap>, DirectusError> {
        let mut statement = crate::lower::Statement::new(self.dialect());

        statement.set_from(collection);
        statement.set_from(collection);

        // Columns: requested scalar leaves (output keys), plus child FKs for
        // batching (fork parseCurrentLevel injects required keys).
        let mut selected: BTreeSet<String> = BTreeSet::new();

        for leaf in leaves {
            let Some(column) = meta.fields.get(&leaf.column) else {
                return Err(invalid_query(format!("Unknown field \"{}\"", leaf.column)));
            };
            selected.insert(leaf.output.clone());
            statement.select_column(collection, &column.field, Some(&leaf.output));
        }

        for child in children {
            if meta.fields.contains_key(&child.field) && selected.insert(child.field.clone()) {
                statement.select_column(collection, &child.field, Some(&child.field));
            }
        }

        if statement_needs_pk_fallback(&selected, meta) {
            statement.select_column(collection, &meta.primary, Some(&meta.primary));
        }

        if statement.columns_empty() {
            return Err(invalid_query("Fields cannot be an empty string"));
        }

        // WHERE: base filter + gate permission filter (+ search group).
        build_where(
            &mut statement,
            self.schema,
            collection,
            meta,
            query.filter.as_ref(),
            self.merged_permission_filter()?.as_ref(),
        )?;

        if let Some(search) = &query.search {
            // Non-admin search rides the permission rows' field allowlist
            // (dogfood 2026-12-18); admin / `*` grants stay unrestricted.
            let allowed = search_allowed_fields(&self.gate_rows);
            render_search_group(&mut statement, collection, meta, search, allowed.as_ref())?;
        }

        // ORDER BY (fork sort; relational paths register their joins).
        if let Some(sort_entries) = &query.sort {
            for entry in sort_entries {
                let trimmed = entry.trim();
                if trimmed.is_empty() || trimmed == "-" {
                    return Err(invalid_query("\"sort\" entries cannot be empty"));
                }

                let (field, desc) = match trimmed.strip_prefix('-') {
                    Some(field) if !field.is_empty() => (field, true),
                    Some(_) => return Err(invalid_query("\"sort\" entries cannot be empty")),
                    None => (trimmed, false),
                };

                let parts: Vec<String> = field.split('.').map(str::to_owned).collect();
                let column = statement.column_for_path(self.schema, collection, &parts)?;
                statement.order_by(column, desc);
            }
        }

        // LIMIT/OFFSET: absent limit → QUERY_LIMIT_DEFAULT (fork get-db-query).
        let limit = match query.limit {
            Some(-1) => None,
            Some(limit) => Some(limit),
            None => Some(QUERY_LIMIT_DEFAULT),
        };
        let offset = query.effective_offset();
        statement.limit_offset(limit, Some(offset));

        let sql = statement.into_sql();

        self.db.fetch_rows(&sql).await.map_err(db_error)
    }

    /// m2o child reads + merge (`mergeWithParentItems` shape).
    ///
    /// N+1 fix (2026-12-26): the fork runs the child query **per parent**;
    /// this port previously mirrored that (one SELECT per parent row).
    /// Now distinct FK values are collected first and fetched with chunked
    /// `pk IN (…)` queries (500 binds/chunk), indexed by pk, then merged.
    /// Deep filter + gate filter + deep sort semantics are preserved:
    /// rows arrive in deep-sort order and the first row per pk wins,
    /// matching the old per-parent `ORDER BY … LIMIT 1`.
    pub async fn merge_m2o_children(
        &self,
        _collection: &str,
        child: &SelectionChild,
        items: &mut [RowMap],
    ) -> Result<(), DirectusError> {
        let related_meta = self
            .schema
            .collection(&child.related_collection)
            .ok_or_else(|| collection_forbidden(&child.related_collection))?;

        let deep = &child.deep;
        let child_sort = deep.get("sort").and_then(sort_entries_from_deep);

        // Distinct non-null FKs, first-seen order (deterministic binds).
        fn fk_key(v: &Value) -> String {
            match v {
                Value::String(s) => format!("s:{s}"),
                Value::Number(n) => format!("n:{n}"),
                other => format!("j:{other}"),
            }
        }
        let mut distinct: Vec<Value> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for row in items.iter() {
            let fk = row.get(&child.field).cloned().unwrap_or(Value::Null);
            if !fk.is_null() && seen.insert(fk_key(&fk)) {
                distinct.push(fk);
            }
        }
        if distinct.is_empty() {
            for row in items.iter_mut() {
                row.insert(child.field.clone(), Value::Null);
            }
            return Ok(());
        }

        let child_keys: Vec<String> = child
            .children
            .iter()
            .filter(|leaf| related_meta.fields.contains_key(&leaf.column))
            .map(|leaf| leaf.output.clone())
            .collect();
        let pk_requested = child_keys.contains(&related_meta.primary);

        // Batched child SELECTs: requested leaves + pk (stripped after
        // indexing when unrequested), deep filter + gate filter, pk IN chunk.
        let mut by_pk: std::collections::HashMap<String, RowMap> = std::collections::HashMap::new();
        for chunk in distinct.chunks(500) {
            let mut select = crate::lower::Statement::new(self.dialect());
            select.set_from(&child.related_collection);
            for leaf in &child.children {
                if let Some(column) = related_meta.fields.get(&leaf.column) {
                    select.select_column(
                        &child.related_collection,
                        &column.field,
                        Some(&leaf.output),
                    );
                }
            }
            if !pk_requested && let Some(pk_column) = related_meta.fields.get(&related_meta.primary)
            {
                select.select_column(
                    &child.related_collection,
                    &pk_column.field,
                    Some(&related_meta.primary),
                );
            }
            crate::lower::build_where(
                &mut select,
                self.schema,
                &child.related_collection,
                related_meta,
                deep.get("filter"),
                self.merged_permission_filter()?.as_ref(),
            )?;
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let pk_fragment = format!(
                "({} IN ({placeholders}))",
                crate::lower::Statement::qualified_for(
                    self.dialect(),
                    &child.related_collection,
                    &related_meta.primary,
                )
            );
            select.push_where_fragment(&pk_fragment, chunk.to_vec());
            if let Some(sort_entries) = &child_sort {
                for entry in sort_entries {
                    let trimmed = entry.trim();
                    let (field, desc) = match trimmed.strip_prefix('-') {
                        Some(field) if !field.is_empty() => (field, true),
                        Some(_) => continue,
                        None => (trimmed, false),
                    };
                    let parts: Vec<String> = field.split('.').map(str::to_owned).collect();
                    let column =
                        select.column_for_path(self.schema, &child.related_collection, &parts)?;
                    select.order_by(column, desc);
                }
            }
            let child_rows = self
                .db
                .fetch_rows(&select.into_sql())
                .await
                .map_err(db_error)?;
            for child_row in child_rows {
                if let Some(pk) = child_row.get(&related_meta.primary) {
                    // First row per pk in deep-sort order wins (LIMIT 1 parity).
                    by_pk.entry(fk_key(pk)).or_insert(child_row);
                }
            }
        }

        for row in items.iter_mut() {
            let fk = row.get(&child.field).cloned().unwrap_or(Value::Null);
            if fk.is_null() {
                row.insert(child.field.clone(), Value::Null);
                continue;
            }
            match by_pk.get(&fk_key(&fk)) {
                Some(child_row) => {
                    let mut merged = child_row.clone();
                    if !pk_requested {
                        merged.shift_remove(&related_meta.primary);
                    }
                    row.insert(child.field.clone(), Value::Object(merged));
                }
                None => {
                    row.insert(child.field.clone(), Value::Null);
                }
            }
        }
        Ok(())
    }

    /// Aggregate and/or group query (fork: aggregate||group code path).
    async fn run_aggregate(
        &self,
        collection: &str,
        query: &ItemsQuery,
    ) -> Result<Vec<Value>, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        let mut statement = crate::lower::Statement::new(self.dialect());
        statement.set_from(collection);
        statement.set_from(collection);
        statement.skip_column_check();

        let select_parts: &mut Vec<String> = &mut Vec::new();

        if let Some(aggregate) = &query.aggregate {
            for (operation, value) in aggregate {
                match value {
                    AggregateValue::InvalidObject(_) => {
                        // Correct-aggregate parity: typed shape error. The
                        // ReplicateForkBytes parity never reaches SQL — the
                        // gate intercepts with the fork's crash bytes.
                        return Err(invalid_query(format!(
                            "Aggregate operation \"{operation}\" expects a field list"
                        )));
                    }
                    AggregateValue::Fields(fields) => {
                        for field in fields {
                            select_parts.push(aggregate_expression(
                                &mut statement,
                                collection,
                                operation,
                                field,
                                meta,
                            )?);
                        }
                    }
                }
            }
        }

        if let Some(group) = &query.group {
            for group_field in group {
                let Some(column) = meta.fields.get(group_field) else {
                    return Err(invalid_query(format!("Unknown field \"{group_field}\"")));
                };
                select_parts.push(group_column(statement.dialect(), collection, &column.field));
            }
        }

        for part in select_parts.drain(..) {
            statement.select_expression(part);
        }

        build_where(
            &mut statement,
            self.schema,
            collection,
            meta,
            query.filter.as_ref(),
            self.merged_permission_filter()?.as_ref(),
        )?;

        if let Some(group) = &query.group
            && !group.is_empty()
        {
            let group_parts: Vec<String> = group
                .iter()
                .map(|field| group_column(statement.dialect(), collection, field))
                .collect();
            statement.group_by(group_parts);

            // fork get-allowed-sort.ts: "When group by is used, default to the
            // first column provided in the group by clause" — the injected sort
            // rides the AST query, and apply-query's `sort[0] === group[0]`
            // special case orders by that column ascending. MySQL 8+ has no
            // implicit GROUP BY sort, so without this the scan order (InnoDB
            // PK order) leaks to the wire — surfaced as the mysql rung capture
            // divergence (`{"published":1},{"published":0}` vs the fork's
            // ascending groups); pg matched only by hash-order coincidence.
            let group_sort = group_column(statement.dialect(), collection, &group[0]);

            match query.sort.as_ref() {
                Some(sort) if sort.len() == 1 && sort[0] == group[0] => {
                    statement.order_by(group_sort.clone(), false)
                }
                Some(_) => {}
                None => statement.order_by(group_sort, false),
            }
        }

        // Lane A: aggregate/groupBy honours limit/offset like the
        // root read (previously every group materialised regardless
        // of `limit`). Absent limit -> QUERY_LIMIT_DEFAULT.
        let limit = match query.limit {
            Some(-1) => None,
            Some(limit) => Some(limit),
            None => Some(QUERY_LIMIT_DEFAULT),
        };
        statement.limit_offset(limit, Some(query.effective_offset()));

        let sql = statement.into_sql();
        let rows = self.db.fetch_rows(&sql).await.map_err(db_error)?;

        Ok(shaped_items(rows))
    }

    /// `MetaService.getMetaForQuery` port — ONLY `total_count`/`filter_count`.
    pub async fn meta_counts(
        &self,
        collection: &str,
        query: &ItemsQuery,
    ) -> Result<Map<String, Value>, DirectusError> {
        let Some(meta) = self.schema.collection(collection) else {
            return Err(collection_forbidden(collection));
        };

        let mut counts = Map::new();

        if let Some(requested) = &query.meta {
            for key in requested {
                match key.as_str() {
                    "total_count" => {
                        let count = self.filter_count(collection, meta, None).await?;
                        counts.insert("total_count".into(), Value::Number(count.into()));
                    }
                    "filter_count" => {
                        let count = self
                            .filter_count(collection, meta, query.filter.as_ref())
                            .await?;
                        counts.insert("filter_count".into(), Value::Number(count.into()));
                    }
                    _ => unreachable!("meta validated upstream"),
                }
            }
        }

        Ok(counts)
    }

    async fn filter_count(
        &self,
        collection: &str,
        meta: &RegistryCollection,
        filter: Option<&Value>,
    ) -> Result<i64, DirectusError> {
        let mut statement = crate::lower::Statement::new(self.dialect());
        statement.set_from(collection);
        statement.set_from(collection);
        statement.skip_column_check();

        // Relational filter paths count DISTINCT primary keys (fork hasJoins).
        let relational = filter.map(flatten_has_relation).unwrap_or(false);

        let count_expression = if relational {
            format!(
                "COUNT(DISTINCT {}) AS {}",
                qualified_pk(statement.dialect(), collection, &meta.primary),
                statement.dialect().quote_identifier("count"),
            )
        } else {
            format!(
                "COUNT(*) AS {}",
                statement.dialect().quote_identifier("count")
            )
        };

        statement.select_expression(count_expression);

        if relational && let Some(value) = filter {
            // register the joins for the relational paths
            for path in crate::params::flatten_filter(value) {
                if path.len() > 1 {
                    statement.column_for_path(self.schema, collection, &path)?;
                }
            }
        }

        build_where(
            &mut statement,
            self.schema,
            collection,
            meta,
            filter,
            self.merged_permission_filter()?.as_ref(),
        )?;

        let sql = statement.into_sql();
        let rows = self.db.fetch_rows(&sql).await.map_err(db_error)?;

        // fork meta.ts: `Number(records[0].count ?? 0)`. The count rides an
        // int8 column: on postgres the driver surfaces it as text (a string at
        // the fork), on sqlite as a number — both fold onto the JS number.
        let count = rows
            .first()
            .and_then(|row| row.get("count"))
            .and_then(|value| match value {
                Value::Number(number) => number
                    .as_i64()
                    .or_else(|| number.as_f64().map(|f| f as i64)),
                Value::String(text) => text.parse::<i64>().ok(),
                _ => None,
            })
            .unwrap_or(0);

        Ok(count)
    }

    /// Minimal create path (`createOne` returning the fork's node shape).
    pub async fn create_one(
        &self,
        collection: &str,
        payload: &Value,
    ) -> Result<Value, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        let Value::Object(fields) = payload else {
            return Err(DirectusError::InvalidPayload {
                reason: "No data was provided".into(),
            });
        };

        if fields.is_empty() {
            return Err(DirectusError::InvalidPayload {
                reason: "No fields were provided".into(),
            });
        }

        let mut insert = Sql::empty();
        let mut columns = String::new();
        let mut placeholders = String::new();
        let mut bind_values: Vec<Value> = Vec::new();

        insert.push_raw("INSERT INTO ");
        insert.push_raw(&self.dialect().quote_identifier(collection));
        insert.push_raw(" (");

        for (field, value) in fields {
            let Some(column) = meta.fields.get(field) else {
                return Err(DirectusError::Forbidden {
                    reason: Some(format!(
                        "You don't have permission to access field \"{field}\" in collection \"{collection}\" or it does not exist. Queried in root."
                    )),
                });
            };

            if !columns.is_empty() {
                columns.push_str(", ");
                placeholders.push_str(", ");
            }

            columns.push_str(&self.dialect().quote_identifier(&column.field));
            placeholders.push('?');
            bind_values.push(cast_write_value(column, value));
        }

        insert.push_raw(&columns);
        insert.push_raw(") VALUES (");
        insert.push_raw(&placeholders);
        insert.push_raw(")");

        // Lane C race hunt (2026-12-25): the read-back key MUST come
        // from the insert itself. The previous shape committed, then
        // selected ORDER BY pk DESC LIMIT 1 — concurrent creators
        // received each other's rows (unmasked, incl. ungranted
        // fields), and an explicit low pk returned a pre-existing
        // row. RETURNING / OUTPUT / LAST_INSERT_ID pin the key to
        // this statement inside the same transaction scope.
        let pk_quoted = self.dialect().quote_identifier(&meta.primary);
        let mut tx = self.db.begin_transaction().await.map_err(db_error)?;
        let key: String = match self.dialect() {
            Dialect::Postgres | Dialect::CockroachDb | Dialect::Redshift | Dialect::Sqlite => {
                insert.push_raw(" RETURNING ");
                insert.push_raw(&pk_quoted);
                insert.push_raw(" AS ");
                insert.push_raw(&self.dialect().quote_identifier("__created_pk"));
                insert.binds = bind_values;
                let rows = match tx.fetch_rows(&insert).await {
                    Ok(rows) => rows,
                    Err(error) => {
                        tx.rollback().await;
                        return Err(db_error(error));
                    }
                };
                rows.into_iter()
                    .next()
                    .and_then(|row| row.get("__created_pk").cloned())
                    .map(|value| match value {
                        Value::String(text) => text,
                        other => other.to_string(),
                    })
                    .ok_or(DirectusError::Internal)?
            }
            Dialect::MsSql => {
                // OUTPUT rides between the column list and VALUES in
                // T-SQL; rebuild the fragment in that order.
                let mut output_insert = Sql::empty();
                output_insert.push_raw("INSERT INTO ");
                output_insert.push_raw(&self.dialect().quote_identifier(collection));
                output_insert.push_raw(" (");
                output_insert.push_raw(&columns);
                output_insert.push_raw(") OUTPUT INSERTED.");
                output_insert.push_raw(&pk_quoted);
                output_insert.push_raw(" AS ");
                output_insert.push_raw(&self.dialect().quote_identifier("__created_pk"));
                output_insert.push_raw(" VALUES (");
                output_insert.push_raw(&placeholders);
                output_insert.push_raw(")");
                output_insert.binds = bind_values;
                let rows = match tx.fetch_rows(&output_insert).await {
                    Ok(rows) => rows,
                    Err(error) => {
                        tx.rollback().await;
                        return Err(db_error(error));
                    }
                };
                rows.into_iter()
                    .next()
                    .and_then(|row| row.get("__created_pk").cloned())
                    .map(|value| match value {
                        Value::String(text) => text,
                        other => other.to_string(),
                    })
                    .ok_or(DirectusError::Internal)?
            }
            Dialect::MySql => {
                insert.binds = bind_values;
                if let Err(error) = tx.execute(&insert).await {
                    tx.rollback().await;
                    return Err(db_error(error));
                }
                // Same connection, same scope: LAST_INSERT_ID is this
                // insert's key even under concurrent creators. An
                // explicit pk in the payload wins over the identity.
                if let Some(explicit) = fields.get(&meta.primary) {
                    match explicit {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    }
                } else {
                    let rows = match tx
                        .fetch_rows(&Sql::raw("SELECT LAST_INSERT_ID() AS __created_pk"))
                        .await
                    {
                        Ok(rows) => rows,
                        Err(error) => {
                            tx.rollback().await;
                            return Err(db_error(error));
                        }
                    };
                    rows.into_iter()
                        .next()
                        .and_then(|row| row.get("__created_pk").cloned())
                        .map(|value| match value {
                            Value::String(text) => text,
                            other => other.to_string(),
                        })
                        .ok_or(DirectusError::Internal)?
                }
            }
            Dialect::Oracle => {
                // Recorded residual: the oracle driver surface here
                // has no RETURNING bind-out, so the key rides an
                // explicit payload pk or the in-scope max(pk) probe.
                // Concurrent oracle creators without explicit pks can
                // still cross read-backs — labelled, not hidden.
                insert.binds = bind_values;
                if let Err(error) = tx.execute(&insert).await {
                    tx.rollback().await;
                    return Err(db_error(error));
                }
                if let Some(explicit) = fields.get(&meta.primary) {
                    match explicit {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    }
                } else {
                    let mut probe = Sql::empty();
                    probe.push_raw("SELECT max(");
                    probe.push_raw(&pk_quoted);
                    probe.push_raw(") AS ");
                    probe.push_raw(&self.dialect().quote_identifier("__created_pk"));
                    probe.push_raw(" FROM ");
                    probe.push_raw(&self.dialect().quote_identifier(collection));
                    let rows = match tx.fetch_rows(&probe).await {
                        Ok(rows) => rows,
                        Err(error) => {
                            tx.rollback().await;
                            return Err(db_error(error));
                        }
                    };
                    rows.into_iter()
                        .next()
                        .and_then(|row| row.get("__created_pk").cloned())
                        .map(|value| match value {
                            Value::String(text) => text,
                            other => other.to_string(),
                        })
                        .ok_or(DirectusError::Internal)?
                }
            }
        };
        tx.commit().await.map_err(db_error)?;

        // Read-back by the inserted key only (registry field order +
        // shaping ride read_back_by_key).
        self.read_back_by_key(collection, &key).await
    }

    /// Key bind with the PG uuid cast (sqlx declares text; the fork's
    /// untyped driver param coerces server-side — see `cast_suffix`).
    fn push_key_bind(&self, sql: &mut Sql, meta: &RegistryCollection, key: &str) {
        let pk_type = meta
            .fields
            .get(&meta.primary)
            .map(|field| field.r#type.as_str())
            .unwrap_or_default();
        match pk_type {
            "integer" | "bigInteger" => {
                sql.push_bind(Value::from(key.parse::<i64>().unwrap_or_default()));
            }
            "uuid" => {
                sql.push_bind(Value::String(key.to_owned()));
                sql.push_raw(&directus_db::cast_suffix(self.dialect(), "uuid"));
            }
            _ => sql.push_bind(Value::String(key.to_owned())),
        }
    }

    /// Lane C race hunt (2026-12-25): fold the gate rows' merged
    /// permission filter into the write WHERE as a pk subquery, so
    /// authorization is re-proved by the database at write time.
    /// The pre-write visibility read alone is a TOCTOU window (batch
    /// prepare + writer-gate queue widen it to seconds): a row that
    /// leaves the filter — or a permission revoked — between check
    /// and write must affect 0 rows, which callers treat as refusal.
    /// The derived-table wrap keeps MySQL from rejecting an UPDATE
    /// whose subquery reads the target table (error 1093).
    fn push_permission_predicate(
        &self,
        statement: &mut Sql,
        collection: &str,
        meta: &RegistryCollection,
    ) -> Result<(), DirectusError> {
        let Some(filter) = self.merged_permission_filter()? else {
            return Ok(());
        };
        let mut sub = crate::lower::Statement::new(self.dialect());
        sub.set_from(collection);
        sub.select_column(collection, &meta.primary, None);
        build_where(&mut sub, self.schema, collection, meta, None, Some(&filter))?;
        let sub_sql = sub.into_sql();
        statement.push_raw(" AND ");
        statement.push_raw(&self.dialect().quote_identifier(&meta.primary));
        statement.push_raw(" IN (SELECT ");
        statement.push_raw(&self.dialect().quote_identifier(&meta.primary));
        statement.push_raw(" FROM (");
        statement.push_raw(&sub_sql.text);
        statement.push_raw(") AS ");
        statement.push_raw(&self.dialect().quote_identifier("__perm_scope"));
        statement.push_raw(")");
        statement.binds.extend(sub_sql.binds);
        Ok(())
    }

    /// One UPDATE statement for `key` (batch callers compose several into
    /// a single transaction). Unknown fields refuse with the create path's
    /// field-access Forbidden bytes; the primary key itself is never
    /// rewritten by an update payload (fork strips it in updateOne).
    pub fn update_statement(
        &self,
        collection: &str,
        key: &str,
        payload: &Map<String, Value>,
    ) -> Result<Sql, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;
        validate_key(meta, key)?;

        let mut statement = Sql::empty();
        statement.push_raw("UPDATE ");
        statement.push_raw(&self.dialect().quote_identifier(collection));
        statement.push_raw(" SET ");

        let mut first = true;
        for (field, value) in payload {
            if field == &meta.primary {
                continue;
            }
            let Some(column) = meta.fields.get(field) else {
                return Err(DirectusError::Forbidden {
                    reason: Some(format!(
                        "You don't have permission to access field \"{field}\" in collection \"{collection}\" or it does not exist. Queried in root."
                    )),
                });
            };
            if column.alias {
                return Err(DirectusError::Forbidden {
                    reason: Some(format!(
                        "You don't have permission to access field \"{field}\" in collection \"{collection}\" or it does not exist. Queried in root."
                    )),
                });
            }
            if !first {
                statement.push_raw(", ");
            }
            first = false;
            statement.push_raw(&self.dialect().quote_identifier(&column.field));
            statement.push_raw(" = ");
            statement.push_bind(cast_write_value(column, value));
            if column.r#type == "uuid" {
                statement.push_raw(&directus_db::cast_suffix(self.dialect(), "uuid"));
            }
        }

        if first {
            return Err(DirectusError::InvalidPayload {
                reason: "No fields were provided".into(),
            });
        }

        statement.push_raw(" WHERE ");
        statement.push_raw(&self.dialect().quote_identifier(&meta.primary));
        statement.push_raw(" = ");
        self.push_key_bind(&mut statement, meta, key);
        self.push_permission_predicate(&mut statement, collection, meta)?;
        Ok(statement)
    }

    /// One DELETE statement for `key`.
    pub fn delete_statement(&self, collection: &str, key: &str) -> Result<Sql, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;
        validate_key(meta, key)?;

        let mut statement = Sql::empty();
        statement.push_raw("DELETE FROM ");
        statement.push_raw(&self.dialect().quote_identifier(collection));
        statement.push_raw(" WHERE ");
        statement.push_raw(&self.dialect().quote_identifier(&meta.primary));
        statement.push_raw(" = ");
        self.push_key_bind(&mut statement, meta, key);
        self.push_permission_predicate(&mut statement, collection, meta)?;
        Ok(statement)
    }

    /// Read-back of one row by key in registry field order (fork
    /// updateOne → readByQuery on the key). Missing → plain Forbidden
    /// (readOne privacy semantics).
    pub async fn read_back_by_key(
        &self,
        collection: &str,
        key: &str,
    ) -> Result<Value, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;
        validate_key(meta, key)?;

        let mut select = Sql::empty();
        select.push_raw("SELECT ");
        select.push_raw(
            &meta
                .field_order
                .iter()
                .map(|field| self.dialect().quote_identifier(field))
                .collect::<Vec<_>>()
                .join(", "),
        );
        select.push_raw(" FROM ");
        select.push_raw(&self.dialect().quote_identifier(collection));
        select.push_raw(" WHERE ");
        select.push_raw(&self.dialect().quote_identifier(&meta.primary));
        select.push_raw(" = ");
        self.push_key_bind(&mut select, meta, key);

        let rows = self.db.fetch_rows(&select).await.map_err(db_error)?;
        let mut row = rows
            .into_iter()
            .next()
            .ok_or(DirectusError::Forbidden { reason: None })?;
        for (name, value) in row.iter_mut() {
            if let Some(field) = meta.fields.get(name) {
                crate::lower::shape_payload_value(Some(field), value);
            }
        }
        // Registry field order on the wire (RowMap order is driver order).
        let mut object = Map::new();
        for field in &meta.field_order {
            if let Some(value) = row.remove(field) {
                object.insert(field.clone(), value);
            }
        }
        for (name, value) in row {
            object.insert(name, value);
        }
        Ok(Value::Object(object))
    }

    /// Key bind with the PG uuid cast (sqlx declares text; the fork's
    /// untyped driver param coerces server-side — see `cast_suffix`).
    fn push_key_bind(&self, sql: &mut Sql, meta: &RegistryCollection, key: &str) {
        let pk_type = meta
            .fields
            .get(&meta.primary)
            .map(|field| field.r#type.as_str())
            .unwrap_or_default();
        match pk_type {
            "integer" | "bigInteger" => {
                sql.push_bind(Value::from(key.parse::<i64>().unwrap_or_default()));
            }
            "uuid" => {
                sql.push_bind(Value::String(key.to_owned()));
                sql.push_raw(&directus_db::cast_suffix(self.dialect(), "uuid"));
            }
            _ => sql.push_bind(Value::String(key.to_owned())),
        }
    }

    /// One UPDATE statement for `key` (batch callers compose several into
    /// a single transaction). Unknown fields refuse with the create path's
    /// field-access Forbidden bytes; the primary key itself is never
    /// rewritten by an update payload (fork strips it in updateOne).
    pub fn update_statement(
        &self,
        collection: &str,
        key: &str,
        payload: &Map<String, Value>,
    ) -> Result<Sql, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;
        validate_key(meta, key)?;

        let mut statement = Sql::empty();
        statement.push_raw("UPDATE ");
        statement.push_raw(&self.dialect().quote_identifier(collection));
        statement.push_raw(" SET ");

        let mut first = true;
        for (field, value) in payload {
            if field == &meta.primary {
                continue;
            }
            let Some(column) = meta.fields.get(field) else {
                return Err(DirectusError::Forbidden {
                    reason: Some(format!(
                        "You don't have permission to access field \"{field}\" in collection \"{collection}\" or it does not exist. Queried in root."
                    )),
                });
            };
            if column.alias {
                return Err(DirectusError::Forbidden {
                    reason: Some(format!(
                        "You don't have permission to access field \"{field}\" in collection \"{collection}\" or it does not exist. Queried in root."
                    )),
                });
            }
            if !first {
                statement.push_raw(", ");
            }
            first = false;
            statement.push_raw(&self.dialect().quote_identifier(&column.field));
            statement.push_raw(" = ");
            statement.push_bind(cast_write_value(column, value));
            if column.r#type == "uuid" {
                statement.push_raw(&directus_db::cast_suffix(self.dialect(), "uuid"));
            }
        }

        if first {
            return Err(DirectusError::InvalidPayload {
                reason: "No fields were provided".into(),
            });
        }

        statement.push_raw(" WHERE ");
        statement.push_raw(&self.dialect().quote_identifier(&meta.primary));
        statement.push_raw(" = ");
        self.push_key_bind(&mut statement, meta, key);
        Ok(statement)
    }

    /// One DELETE statement for `key`.
    pub fn delete_statement(&self, collection: &str, key: &str) -> Result<Sql, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;
        validate_key(meta, key)?;

        let mut statement = Sql::empty();
        statement.push_raw("DELETE FROM ");
        statement.push_raw(&self.dialect().quote_identifier(collection));
        statement.push_raw(" WHERE ");
        statement.push_raw(&self.dialect().quote_identifier(&meta.primary));
        statement.push_raw(" = ");
        self.push_key_bind(&mut statement, meta, key);
        Ok(statement)
    }

    /// Read-back of one row by key in registry field order (fork
    /// updateOne → readByQuery on the key). Missing → plain Forbidden
    /// (readOne privacy semantics).
    pub async fn read_back_by_key(
        &self,
        collection: &str,
        key: &str,
    ) -> Result<Value, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;
        validate_key(meta, key)?;

        let mut select = Sql::empty();
        select.push_raw("SELECT ");
        select.push_raw(
            &meta
                .field_order
                .iter()
                .map(|field| self.dialect().quote_identifier(field))
                .collect::<Vec<_>>()
                .join(", "),
        );
        select.push_raw(" FROM ");
        select.push_raw(&self.dialect().quote_identifier(collection));
        select.push_raw(" WHERE ");
        select.push_raw(&self.dialect().quote_identifier(&meta.primary));
        select.push_raw(" = ");
        self.push_key_bind(&mut select, meta, key);

        let rows = self.db.fetch_rows(&select).await.map_err(db_error)?;
        let mut row = rows
            .into_iter()
            .next()
            .ok_or(DirectusError::Forbidden { reason: None })?;
        for (name, value) in row.iter_mut() {
            if let Some(field) = meta.fields.get(name) {
                crate::lower::shape_payload_value(Some(field), value);
            }
        }
        // Registry field order on the wire (RowMap order is driver order).
        let mut object = Map::new();
        for field in &meta.field_order {
            if let Some(value) = row.remove(field) {
                object.insert(field.clone(), value);
            }
        }
        for (name, value) in row {
            object.insert(name, value);
        }
        Ok(Value::Object(object))
    }

    /// Batched read-back by keys (N+1 fix 2026-12-26): chunked
    /// `pk IN (…)` queries instead of one SELECT per key, returned in
    /// the caller's key order. Any missing key refuses Forbidden,
    /// matching per-key [`Engine::read_back_by_key`] semantics.
    pub async fn read_back_by_keys(
        &self,
        collection: &str,
        keys: &[String],
    ) -> Result<Vec<Value>, DirectusError> {
        let meta = self
            .schema
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;
        for key in keys {
            validate_key(meta, key)?;
        }
        let mut by_pk: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
        for chunk in keys.chunks(500) {
            let mut select = Sql::empty();
            select.push_raw("SELECT ");
            select.push_raw(
                &meta
                    .field_order
                    .iter()
                    .map(|field| self.dialect().quote_identifier(field))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            select.push_raw(" FROM ");
            select.push_raw(&self.dialect().quote_identifier(collection));
            select.push_raw(" WHERE ");
            select.push_raw(&self.dialect().quote_identifier(&meta.primary));
            select.push_raw(" IN (");
            for (i, key) in chunk.iter().enumerate() {
                if i > 0 {
                    select.push_raw(", ");
                }
                self.push_key_bind(&mut select, meta, key);
            }
            select.push_raw(")");
            let rows = self.db.fetch_rows(&select).await.map_err(db_error)?;
            for mut row in rows {
                for (name, value) in row.iter_mut() {
                    if let Some(field) = meta.fields.get(name) {
                        crate::lower::shape_payload_value(Some(field), value);
                    }
                }
                let pk = row
                    .get(&meta.primary)
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_default();
                let mut object = Map::new();
                for field in &meta.field_order {
                    if let Some(value) = row.remove(field) {
                        object.insert(field.clone(), value);
                    }
                }
                for (name, value) in row {
                    object.insert(name, value);
                }
                by_pk.insert(pk, Value::Object(object));
            }
        }
        keys.iter()
            .map(|key| {
                by_pk
                    .get(key)
                    .cloned()
                    .ok_or(DirectusError::Forbidden { reason: None })
            })
            .collect()
    }

    /// Shaping with the selection's requested-key order (`*.*` capture:
    /// relational child keys come before scalars) + JSON string parse.
    pub fn shape_rows_selection(
        &self,
        meta: &RegistryCollection,
        rows: Vec<RowMap>,
        selection: &crate::lower_selection::Selection,
    ) -> Vec<Value> {
        let _ = &mut shape_rows_public_marker();

        rows.into_iter()
            .map(|row| {
                let mut object = Map::new();

                for entry in &selection.order {
                    match entry {
                        crate::lower_selection::SelectionOrder::Leaf(index) => {
                            let Some(leaf) = selection.leaves.get(*index) else {
                                continue;
                            };

                            let mut value = row.get(&leaf.output).cloned().unwrap_or(Value::Null);

                            if let Some(field) = meta.fields.get(&leaf.column) {
                                crate::lower::shape_payload_value(Some(field), &mut value);
                            }

                            object.insert(leaf.output.clone(), value);
                        }
                        crate::lower_selection::SelectionOrder::Child(index) => {
                            let Some(child) = selection.children.get(*index) else {
                                continue;
                            };

                            let mut value = row.get(&child.field).cloned().unwrap_or(Value::Null);

                            // JSON parse on child scalars (child objects keep
                            // their SELECT order).
                            if let Value::Object(child_object) = &mut value {
                                for (key, value) in child_object.iter_mut() {
                                    if let Some(field) = lookup_child_field(
                                        &child.related_collection,
                                        key,
                                        self.schema,
                                    ) {
                                        crate::lower::shape_payload_value(Some(field), value);
                                    }
                                }
                            }

                            object.insert(child.field.clone(), value);
                        }
                    }
                }

                Value::Object(object)
            })
            .collect()
    }

    /// Row-level shape without a selection (create read-back: table order).
    pub fn shape_rows(
        &self,
        collection: &str,
        meta: &RegistryCollection,
        rows: Vec<RowMap>,
    ) -> Vec<Value> {
        let _ = collection;

        rows.into_iter()
            .map(|row| {
                let mut object = Map::new();

                // JSON-typed columns parse from strings (fork payload cast).
                for key in meta.field_order.iter().chain(row.keys()) {
                    if let Some(mut value) = row.get(key).cloned() {
                        if let Some(field) = meta.fields.get(key) {
                            crate::lower::shape_payload_value(Some(field), &mut value);
                        }
                        object.insert(key.clone(), value);
                    }
                }

                shaped_item_from_map(object)
            })
            .collect()
    }
}

fn shape_rows_public_marker() {}

fn lookup_child_field<'a>(
    related_collection: &'a str,
    key: &str,
    schema: &'a RegistrySchema,
) -> Option<&'a directus_schema::RegistryField> {
    schema
        .collection(related_collection)
        .and_then(|collection| collection.fields.get(key))
}

/// `mergeWithParentItems` output key order — plain row keys first, then the
/// nested `->` groups (aggregate alias nesting), then relational merges.
fn shaped_item_from_map(object: Map<String, Value>) -> Value {
    // Aggregate alias groups: `a->b` keys nest at response time.
    let mut plain = Map::new();
    let mut nested: Map<String, Value> = Map::new();

    for (key, value) in object {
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
            plain.insert(key, value);
        }
    }

    for (group_key, group_value) in nested {
        plain.insert(group_key, group_value);
    }

    Value::Object(plain)
}

fn group_column(dialect: Dialect, collection: &str, field: &str) -> String {
    crate::lower::Statement::qualified_for(dialect, collection, field)
}

fn qualified_pk(dialect: Dialect, collection: &str, primary: &str) -> String {
    crate::lower::Statement::qualified_for(dialect, collection, primary)
}

fn flatten_has_relation(value: &Value) -> bool {
    crate::params::flatten_filter(value)
        .iter()
        .any(|path| path.len() > 1)
}

fn statement_needs_pk_fallback(selected: &BTreeSet<String>, _meta: &RegistryCollection) -> bool {
    selected.is_empty()
}

fn cast_write_value(column: &directus_schema::RegistryField, value: &Value) -> Value {
    match value {
        Value::Number(_) | Value::Bool(_) | Value::String(_) | Value::Null => value.clone(),
        Value::Array(_) | Value::Object(_) => match column.r#type.as_str() {
            "json" => value.clone(),
            _ => Value::String(value.to_string()),
        },
    }
}

/// `validateKeys` port: integer PKs reject non-integer keys with the fork's
/// plain ForbiddenError (capture: `/items/blog_posts/notanumber` → 403).
fn validate_key(meta: &RegistryCollection, key: &str) -> Result<(), DirectusError> {
    if let Some(error) = validate_key_internal(meta, key) {
        return Err(error);
    }
    Ok(())
}

fn validate_key_internal(meta: &RegistryCollection, key: &str) -> Option<DirectusError> {
    let pk_type = meta
        .fields
        .get(&meta.primary)
        .map(|field| field.r#type.clone());

    match pk_type.as_deref() {
        Some("integer") | Some("bigInteger") => {
            if key.parse::<i64>().is_err() {
                return Some(DirectusError::Forbidden { reason: None });
            }
        }
        Some("uuid") if (key.len() != 36 || key.chars().filter(|ch| *ch == '-').count() != 4) => {
            return Some(DirectusError::Forbidden { reason: None });
        }
        _ => {}
    }

    None
}

fn sort_entries_from_deep(value: &Value) -> Option<Vec<String>> {
    let raw = value.as_str()?;

    Some(
        raw.split(',')
            .filter(|part| !part.trim().is_empty())
            .map(|part| part.trim().to_owned())
            .collect(),
    )
}

// `resolve_relation` re-export shim for engine-level joins
#[allow(unused_imports)]
use crate::lower::Statement as LowerStatement;

#[allow(unused)]
fn _unused(_: RelationKind) {}

/// Field allowlist for the search oracle: `None` = unrestricted (admin —
/// no gate rows — or an explicit `*` grant); otherwise the union of the
/// rows' granted fields. Round two (2026-12-19): a row whose `fields`
/// cell was null/empty (`None`) previously counted as unrestricted here
/// while `validate_path_permissions` granted it nothing — search became
/// a substring oracle over fields the caller was never granted. `None`
/// now contributes no fields, matching the gate.
fn search_allowed_fields(
    gate_rows: &[directus_permissions::policy::PermissionRow],
) -> Option<std::collections::BTreeSet<String>> {
    if gate_rows.is_empty()
        || gate_rows.iter().any(|row| {
            row.fields
                .as_ref()
                .is_some_and(|fields| fields.iter().any(|field| field == "*"))
        })
    {
        return None;
    }
    Some(
        gate_rows
            .iter()
            .filter_map(|row| row.fields.as_ref())
            .flat_map(|fields| fields.iter().cloned())
            .collect(),
    )
}

#[cfg(test)]
mod failopen_tests {
    use super::*;
    use directus_permissions::policy::PermissionRow;

    fn row(fields: Option<Vec<String>>) -> PermissionRow {
        PermissionRow {
            policy: "p".to_owned(),
            collection: "posts".to_owned(),
            action: "read".to_owned(),
            fields,
            permissions: None,
            validation: None,
            raw: Default::default(),
        }
    }

    /// Round two: null-fields rows grant no search fields; only admin
    /// (no rows) or an explicit `*` is unrestricted.
    #[test]
    fn search_allowlist_null_fields_grant_nothing() {
        assert_eq!(search_allowed_fields(&[]), None);
        assert_eq!(
            search_allowed_fields(&[row(Some(vec!["*".to_owned()]))]),
            None
        );
        assert_eq!(
            search_allowed_fields(&[row(None)]),
            Some(std::collections::BTreeSet::new())
        );
        assert_eq!(
            search_allowed_fields(&[row(None), row(Some(vec!["title".to_owned()]))]),
            Some(std::collections::BTreeSet::from(["title".to_owned()]))
        );
    }
}
