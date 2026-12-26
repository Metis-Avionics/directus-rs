//! Schema registry — the `get-schema.ts` port for the read engine.
//!
//! Mirrors `api/src/utils/get-schema.ts` + `getDatabaseSchema`:
//!
//! 1. per-dialect physical introspection
//!    ([`crate::introspect::DbIntrospection`])
//!    gives tables, columns, primary keys and raw data types;
//! 2. the `directus_*` metadata tables are read ([`crate::meta`]): rows merge in the
//!    fork's exact order — physical columns first, then `directus_fields`
//!    meta rows (alias fields created when `special ∈ ALIAS_TYPES`), and
//!    relations from `directus_relations`;
//! 3. system collections (`@directus/system-data`, 33 rows) always exist with
//!    their static meta, singleton only for `directus_settings`.
//!
//! ## Cache seam (S2, wave-3 doc)
//!
//! [`SchemaRegistry`] caches the built [`RegistrySchema`] behind
//! `directus_cache::Generation`: `schema()` re-serves until `invalidate`
//! bumps the generation, mirroring the fork's schemaCache delete-on-write but
//! swapping delete for generation rebind. **theSix integration seam (wave 3,
//! docs/PLATFORM_INTEGRATION.md):** theSix 0.6.0 becomes the policy source for
//! *when* invalidation happens (governor bake-outs / kill switches) and daf-six
//! backs the sealed tier; this type keeps `Arc<RegisteredSchema>` + generation
//! so the tier can seal response caches against the exact generation a read
//! was computed under. Nothing theSix-specific is implemented here — the API
//! surface (generation pin, rebind-on-invalidate) already matches the tier
//! contract so wave 3 swaps the backing store without moving call sites.

use crate::local_type::{ALIAS_TYPES, local_type};
use crate::meta::RelationRow;
use crate::system_data::system_collection_rows;
use directus_cache::Generation;
use directus_db::{Db, DbError};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

/// One resolved field of a collection (fork: the entry value of
/// `SchemaOverview.collections[c].fields`).
#[derive(Debug, Clone, PartialEq)]
pub struct RegistryField {
    /// The field name.
    pub field: String,
    /// Fork node type (`integer`, `string`, `m2o`, `unknown`, …) as a string,
    /// matching the fork's open union on the wire.
    pub r#type: String,
    /// SQL column type (`varchar(255)`, `jsonb`, …), `null` for alias fields —
    /// the fork keeps `dBType` optional exactly like this.
    pub db_type: Option<String>,
    /// The resolved default (raw literal normalized by the meta layer).
    pub default_value: Value,
    /// Whether the column admits NULL.
    pub nullable: bool,
    /// Whether the column is generated.
    pub generated: bool,
    /// The `toArray(special)` markers (uuid, user-updated, …).
    pub special: Vec<String>,
    /// Whether the field is an alias (no backing SQL column).
    pub alias: bool,
    /// Whether the field is searchable.
    pub searchable: bool,
}

/// One resolved collection (fork: `SchemaOverview.collections[c]`).
#[derive(Debug, Clone, PartialEq)]
pub struct RegistryCollection {
    /// The collection name.
    pub collection: String,
    /// Primary key column name; the fork drops collections without one.
    pub primary: String,
    /// Whether the collection is a singleton.
    pub singleton: bool,
    /// `meta.note` passthrough.
    pub note: Value,
    /// The collection's sort field, when set.
    pub sort_field: Option<String>,
    /// The accountability class the meta pins.
    pub accountability: String,
    /// `active | archived` (fork: collectionMeta.status, system rows default active).
    pub status: String,
    /// Fields keyed by name.
    pub fields: BTreeMap<String, RegistryField>,
    /// Field names in physical/introspection order — wildcard `*` expansion
    /// emits SELECT columns in this order (knex preserves column order; the
    /// fork's overview object keeps it too).
    pub field_order: Vec<String>,
}

impl RegistryCollection {
    /// Fork `isCollectionActive` (packages/utils): archived means inactive.
    pub fn is_active(&self) -> bool {
        self.status != "archived"
    }
}

/// One resolved relation (fork: `SchemaOverview.relations` entry); this is the
/// subset the items-read gate and the query lowering need. The raw
/// `directus_relations` row rides along for wire fidelity.
#[derive(Debug, Clone, PartialEq)]
pub struct RegistryRelation {
    /// The many-side collection.
    pub collection: String,
    /// The many-side field.
    pub field: String,
    /// The one-side collection.
    pub related_collection: String,
    /// The one-side alias field (o2m pointer), when set.
    pub one_field: Option<String>,
    /// Junction's opposite field for m2m; rides from the raw row.
    pub junction_field: Option<String>,
    /// Raw `directus_relations` row (key order preserved).
    pub meta: Map<String, Value>,
}

/// What every request resolves against: collections keyed by name, relation
/// rows, exactly like the fork's `SchemaOverview`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RegistrySchema {
    /// Collections keyed by name. Entries are `Arc`-shared so a scoped
    /// refresh clones the map (pointer bumps) instead of deep-cloning
    /// every collection — deep clone was O(collections) CPU per create
    /// wave at thousands of collections (round-five mixed arm).
    pub collections: BTreeMap<String, Arc<RegistryCollection>>,
    /// The relation rows, in storage order.
    pub relations: Vec<RegistryRelation>,
}

impl RegistrySchema {
    /// The collection's resolved entry, `None` when unknown.
    pub fn collection(&self, name: &str) -> Option<&RegistryCollection> {
        self.collections.get(name).map(Arc::as_ref)
    }

    /// Relations whose many side is `collection`.
    pub fn relations_for(&self, collection: &str) -> Vec<&RegistryRelation> {
        self.relations
            .iter()
            .filter(|relation| relation.collection == collection)
            .collect()
    }

    /// Resolve the related collection of `collection.field` (many side → one
    /// side) or the o2m reverse. `None` when the field is not relational.
    pub fn related_collection_of(&self, collection: &str, field: &str) -> Option<&str> {
        self.relations
            .iter()
            .find(|relation| {
                (relation.collection == collection && relation.field == field)
                    || (relation.related_collection == collection
                        && relation.one_field.as_deref() == Some(field))
            })
            .map(|relation| {
                if relation.collection == collection && relation.field == field {
                    relation.related_collection.as_str()
                } else {
                    relation.collection.as_str()
                }
            })
    }
}

/// Cached schema + generation seal (module docs describe the wave-3 seam).
pub struct SchemaRegistry {
    generation: Arc<Generation>,
    inner: RwLock<(u64, Arc<RegistrySchema>)>,
    /// Single-flight rebuild state (round-five collections-collapse fix,
    /// 2026-12-19): `dirty_seq` counts invalidate calls (each is issued
    /// only after its write committed); `built_seq` is the dirty sequence
    /// the sealed snapshot is known to cover. Concurrent invalidators
    /// coalesce onto one rebuild instead of each re-introspecting the
    /// whole database — the old shape turned N concurrent collection
    /// creates into N full rebuilds competing for the connection pool.
    rebuild: tokio::sync::Mutex<RebuildState>,
}

#[derive(Default)]
struct RebuildState {
    dirty_seq: u64,
    built_seq: u64,
    /// A full rebuild is owed (unscoped invalidate registered).
    pending_full: bool,
    /// Collections owed a scoped refresh (created since `built_seq`).
    pending_collections: Vec<String>,
}

impl SchemaRegistry {
    /// Build the registry by constructing the first snapshot from `db`.
    pub async fn connect(db: &Db) -> Result<Self, DbError> {
        let schema = Arc::new(build_schema(db).await?);
        let generation = Arc::new(Generation::initial());
        let sealed = generation.current();
        Ok(Self {
            generation,
            inner: RwLock::new((sealed, schema)),
            rebuild: tokio::sync::Mutex::new(RebuildState::default()),
        })
    }

    /// Current schema, sealed against the generation it was built under.
    pub fn schema(&self) -> (Arc<RegistrySchema>, u64) {
        let guard = self.inner.read().expect("schema registry lock");
        (Arc::clone(&guard.1), guard.0)
    }

    /// Re-build the snapshot from the database and re-seal (fork:
    /// schemaCache delete-on-write → generation rebind). Cache tier entries
    /// computed under the old generation become misses, never stale serves.
    ///
    /// Coalescing contract: the caller must have committed its write
    /// before calling. The call returns only once the sealed snapshot
    /// covers that write — either this call performs the rebuild, or a
    /// concurrent rebuild whose snapshot point is after this call
    /// registered does. A rebuild that fails propagates its error to the
    /// caller that performed it; coalesced waiters then retry as the
    /// rebuilder rather than serving a stale snapshot (fail-closed).
    pub async fn invalidate(&self, db: &Db) -> Result<u64, DbError> {
        self.drive(db, None).await
    }

    /// Scoped invalidate for collection creates: refresh only the named
    /// collections' entries (scoped catalog + meta reads through the
    /// identical merge) instead of re-introspecting the whole database.
    /// Full-rebuild cost grew O(collections) per create wave — at a few
    /// thousand collections that alone re-created the collapse latency.
    /// Same coalescing contract as [`SchemaRegistry::invalidate`]; a
    /// concurrent unscoped invalidate (or a dialect without scoped
    /// introspection) upgrades the wave to a full rebuild.
    pub async fn invalidate_created(
        &self,
        db: &Db,
        collections: &[String],
    ) -> Result<u64, DbError> {
        // Empty scoped invalidate is a no-op, never a full rebuild:
        // zero created collections owe zero refresh work
        // (reinvestigation 2026-12-25 empty-array side effect).
        if collections.is_empty() {
            return Ok(self.generation.current());
        }
        self.drive(db, Some(collections)).await
    }

    async fn drive(&self, db: &Db, created: Option<&[String]>) -> Result<u64, DbError> {
        let my_seq = {
            let mut state = self.rebuild.lock().await;
            state.dirty_seq += 1;
            match created {
                Some(names) => state.pending_collections.extend(names.iter().cloned()),
                None => state.pending_full = true,
            }
            state.dirty_seq
        };

        {
            // One rebuilder at a time; waiters queue here holding no pool
            // connection (their write scope is already closed). Single
            // pass: a waiter either finds its sequence already covered or
            // becomes the rebuilder for everything registered so far.
            let mut state = self.rebuild.lock().await;

            if state.built_seq >= my_seq {
                return Ok(self.generation.current());
            }

            // Snapshot point: every invalidate registered up to here had
            // committed before registering, so a build starting now sees
            // those writes. Later registrations trigger one more wave.
            let covering = state.dirty_seq;
            let full = state.pending_full;
            let pending = std::mem::take(&mut state.pending_collections);
            state.pending_full = false;

            let schema = match self.rebuild_snapshot(db, full, &pending).await {
                Ok(schema) => schema,
                Err(error) => {
                    // Restore the owed work: waiters retry as rebuilder
                    // rather than serving a stale snapshot (fail-closed).
                    state.pending_full |= full;
                    state.pending_collections.extend(pending);
                    return Err(error);
                }
            };
            let new_generation = self.generation.bump();
            {
                let mut guard = self.inner.write().expect("schema registry lock");
                *guard = (new_generation, Arc::new(schema));
            }
            state.built_seq = covering;
            tracing::info!(
                generation = new_generation,
                "schema registry re-sealed (generation bump on invalidate)"
            );
            Ok(new_generation)
        }
    }

    /// Produce the next snapshot: full rebuild, or scoped refresh of the
    /// pending collections lifted into a clone of the sealed snapshot.
    async fn rebuild_snapshot(
        &self,
        db: &Db,
        full: bool,
        pending: &[String],
    ) -> Result<RegistrySchema, DbError> {
        if full || pending.is_empty() {
            return build_schema(db).await;
        }

        // Round-six state-growth fix (2026-12-19): the three scoped
        // slices ride ONE pinned read-scope connection, sequentially.
        // As three concurrent pool checkouts, each could land on a
        // connection whose schema cookie the create's own DDL had just
        // bumped — up to three full schema re-parses (~200 ms each at
        // ~6,000 tables, measured) for sub-ms queries, per create.
        // Pinned: at most one reparse, and the slices read one
        // snapshot. No scoped reader off sqlite: full rebuild, never
        // a partial guess.
        if db.dialect() != directus_db::Dialect::Sqlite {
            return build_schema(db).await;
        }
        let mut scope = db.begin_read_scope().await?;
        let slices = async {
            let introspection =
                crate::introspect::introspect_tables_in_scope(&mut scope, pending).await?;
            let collections_meta =
                crate::meta::read_collections_for_in_scope(&mut scope, db.dialect(), pending)
                    .await?;
            let fields_meta =
                crate::meta::read_fields_for_in_scope(&mut scope, db.dialect(), pending).await?;
            Ok::<_, DbError>((introspection, collections_meta, fields_meta))
        }
        .await;
        scope.rollback().await;
        let (introspection, collections_meta, fields_meta) = slices?;
        let mini = merge_schema(introspection, collections_meta, fields_meta, Vec::new());

        let mut next = (*self.schema().0).clone();
        for name in pending {
            match mini.collections.get(name) {
                Some(entry) => {
                    next.collections.insert(name.clone(), entry.clone());
                }
                // Meta-only (no physical table) or dropped: the full
                // merge has no entry either — mirror it exactly.
                None => {
                    next.collections.remove(name);
                }
            }
        }
        Ok(next)
    }

    /// Generation a read was computed under — the value a cache tier seals
    /// against (wave 3 rebind contract).
    pub fn current_generation(&self) -> u64 {
        self.generation.current()
    }
}

/// Is this one of the 33 `@directus/system-data` collections? Mirrors
/// `isSystemCollection` (prefix + exact list membership).
pub fn is_system_collection(collection: &str) -> bool {
    system_collection_rows()
        .iter()
        .any(|row| row.collection == collection)
}

/// Build the full [`RegistrySchema`]: introspection + directus_* metadata, in
/// the fork's merge order (`getDatabaseSchema`).
pub async fn build_schema(db: &Db) -> Result<RegistrySchema, DbError> {
    // The four catalog/meta reads are independent; run them concurrently
    // (round-five fix: sequential round trips were pure latency on every
    // invalidate). Merge order below is unchanged.
    let (introspection, collections_meta, fields_meta, relations_meta) = tokio::join!(
        crate::introspect::introspect(db),
        crate::meta::read_collections(db),
        crate::meta::read_fields(db),
        crate::meta::read_relations(db),
    );
    Ok(merge_schema(
        introspection?,
        collections_meta?,
        fields_meta?,
        relations_meta?,
    ))
}

/// The fork merge (`getDatabaseSchema` order) over already-read inputs.
/// Split from [`build_schema`] so the scoped refresh can run the identical
/// merge over a subset of inputs (named collections only) and lift those
/// entries into the sealed snapshot — equivalence by construction, pinned
/// by the differential test in `tests/registry_fixture.rs`.
fn merge_schema(
    introspection: crate::introspect::DbIntrospection,
    collections_meta: Vec<crate::meta::CollectionRow>,
    fields_meta: Vec<crate::meta::FieldRow>,
    relations_meta: Vec<crate::meta::RelationRow>,
) -> RegistrySchema {
    let mut collections: BTreeMap<String, RegistryCollection> = BTreeMap::new();

    // 1. Introspected tables → collections with column fields
    //    (fork: `for (const [collection, info] of Object.entries(schemaOverview))`).
    for table in introspection.tables.values() {
        if table.name.contains(' ') {
            // fork: "has a space in the name and will be ignored"
            tracing::warn!(table = %table.name, "collection has a space in the name; ignored");
            continue;
        }

        let Some(primary) = table.primary_key() else {
            tracing::warn!(table = %table.name, "no primary key column; collection ignored");
            continue;
        };

        let collection = &table.name;
        let mut fields = BTreeMap::new();
        let mut order = Vec::new();

        for column in &table.columns {
            let field_type = local_type(&column.data_type, None);
            fields.insert(
                column.name.clone(),
                RegistryField {
                    field: column.name.clone(),
                    r#type: field_type.clone(),
                    db_type: Some(column.data_type.clone()),
                    default_value: crate::meta::default_value_for(column, &field_type),
                    nullable: !column.not_null,
                    generated: false,
                    special: Vec::new(),
                    alias: false,
                    searchable: true,
                },
            );

            order.push(column.name.clone());
        }

        collections.insert(
            collection.clone(),
            RegistryCollection {
                collection: collection.clone(),
                primary: primary.to_owned(),
                singleton: false,
                note: Value::Null,
                sort_field: None,
                accountability: "all".to_owned(),
                status: "active".to_owned(),
                fields,
                field_order: order,
            },
        );
    }

    // 2. System collections from static system data
    //    (fork: `collections = [...allCollections, ...systemCollectionRows]`).
    for row in system_collection_rows() {
        if let Some(existing) = collections.get_mut(row.collection) {
            // The physical table exists (introspection picked up the columns);
            // the static meta overlays it (fork merges collectionMeta over the row).
            existing.singleton = row.singleton;
            existing.note = row
                .note
                .map(|note| Value::String(note.to_owned()))
                .unwrap_or(Value::Null);
            existing.sort_field = row
                .sort_field
                .map(str::to_owned)
                .or(existing.sort_field.clone());
            existing.accountability = row
                .accountability
                .map(str::to_owned)
                .unwrap_or_else(|| existing.accountability.clone());
        } else {
            // System collection without a physical table: still resolves (fields
            // empty), reads through the items route are gated before use.
            collections.insert(
                row.collection.to_owned(),
                RegistryCollection {
                    collection: row.collection.to_owned(),
                    primary: "id".to_owned(),
                    singleton: row.singleton,
                    note: row
                        .note
                        .map(|note| Value::String(note.to_owned()))
                        .unwrap_or(Value::Null),
                    sort_field: row.sort_field.map(str::to_owned),
                    accountability: row
                        .accountability
                        .map(str::to_owned)
                        .unwrap_or_else(|| "all".to_owned()),
                    status: "active".to_owned(),
                    fields: BTreeMap::new(),
                    field_order: Vec::new(),
                },
            );
        }
    }

    // 3. directus_collections meta overlays user collections
    //    (fork: `collectionMeta = collections.find(…)` for status/singleton/…).
    for meta in &collections_meta {
        let Some(collection) = collections.get_mut(&meta.collection) else {
            continue;
        };

        collection.singleton = meta.singleton;
        collection.note = meta.note.clone();
        collection.sort_field = meta.sort_field.clone();
        collection.accountability = meta
            .accountability
            .clone()
            .unwrap_or_else(|| collection.accountability.clone());
        // fork: status = !system && 'status' in meta ? meta.status : 'active'
        collection.status = meta.status.clone().unwrap_or_else(|| "active".into());
    }

    // 4. directus_fields overlay + alias fields
    //    (fork: fields loop, ALIAS_TYPES gate, then per-row merge).
    for row in &fields_meta {
        let Some(collection) = collections.get_mut(&row.collection) else {
            continue;
        };

        let special: Vec<String> = row.special.clone();

        let is_alias = special
            .iter()
            .any(|marker| ALIAS_TYPES.contains(&marker.as_str()));

        // Fork reads `existing` before insert: clone out the snapshot values it
        // overlays instead of holding the immutable borrow.
        let existing = collection.fields.get(&row.field).cloned();

        if !is_alias && existing.is_none() {
            continue;
        }

        let field_type = match (&existing, row.special.is_empty()) {
            (Some(field), false) => {
                local_type(field.db_type.as_deref().unwrap_or(""), Some(&special))
            }
            (Some(field), true) => field.r#type.clone(),
            (None, _) => "alias".to_owned(),
        };

        let entry = collection
            .fields
            .entry(row.field.clone())
            .or_insert_with(|| RegistryField {
                field: row.field.clone(),
                r#type: "alias".to_owned(),
                db_type: None,
                default_value: Value::Null,
                nullable: true,
                generated: false,
                special: Vec::new(),
                alias: true,
                searchable: true,
            });

        entry.r#type = field_type;
        entry.special = special;
        entry.searchable = row.searchable;
        entry.db_type = existing.as_ref().and_then(|field| field.db_type.clone());
        entry.default_value = existing
            .as_ref()
            .map(|field| field.default_value.clone())
            .unwrap_or(Value::Null);
        entry.nullable = existing
            .as_ref()
            .map(|field| field.nullable)
            .unwrap_or(true);
    }

    // 5. Relations from directus_relations rows
    //    (fork: relationsService.readAll; system relation rows out of M1 scope —
    //    see module docs).
    let relations = relations_meta
        .into_iter()
        .map(|row: RelationRow| RegistryRelation {
            collection: row.many_collection.clone(),
            field: row.many_field.clone(),
            related_collection: row.one_collection.clone(),
            one_field: row.one_field.clone(),
            junction_field: row.junction_field.clone(),
            meta: row.raw,
        })
        .collect();

    RegistrySchema {
        collections: collections
            .into_iter()
            .map(|(name, entry)| (name, Arc::new(entry)))
            .collect(),
        relations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_collections_cover_the_33_fork_rows_and_settings_is_singleton() {
        let rows = system_collection_rows();
        assert_eq!(rows.len(), 33);
        assert!(
            rows.iter()
                .any(|row| row.collection == "directus_settings" && row.singleton)
        );
        assert!(
            rows.iter()
                .all(|row| row.collection != "directus_settings" || row.singleton)
        );
        assert!(is_system_collection("directus_users"));
        assert!(is_system_collection("directus_access"));
        assert!(!is_system_collection("authors"));
        assert!(!is_system_collection("directus_unknown"));
        assert!(!is_system_collection("directusx"));
    }

    #[test]
    fn collection_active_matches_fork_is_collection_active() {
        let mut collection = RegistryCollection {
            collection: "c".into(),
            primary: "id".into(),
            singleton: false,
            note: Value::Null,
            sort_field: None,
            accountability: "all".into(),
            status: "active".into(),
            fields: BTreeMap::new(),
            field_order: Vec::new(),
        };
        assert!(collection.is_active());
        collection.status = "archived".into();
        assert!(!collection.is_active());
    }
}
