//! The write-path db-error translation — fork
//! `api/src/utils/translate-database-error.ts` / `packages/errors`: the
//! driver's constraint failures render the typed Directus exceptions (400
//! family), everything else surfaces as the 500 envelope.
//!
//! Dialect signals (the sqlite/pg/mysql driver messages the forks surfaces):
//! * foreign-key violation → `InvalidForeignKeyError` (400, extensions keep
//!   the `collection/field/value/constraint` keys — nulls ride the wire),
//! * unique violation → `RecordNotUniqueError` (400),
//! * not-null violation → `NotNullViolationError` (400).

use directus_core::error::DirectusError;
use directus_db::DbError;

/// Translate one engine failure onto the fork's exception surface. The
/// constraint families are the shared seam's translation (the query engine's
/// `db_error` — one code path per dialect family); the unmapped residue
/// degrades to the fork's unhandled-exception envelope (`errorHandler`'s
/// 500 `An unexpected error occurred.`), NOT the read engine's
/// ServiceUnavailable (that is the read rung's loud-degradation posture; the
/// apply path answers the fork's 500 for unexpected write failures).
#[must_use]
pub fn translate_db_error(error: DbError) -> DirectusError {
    // Disk-full is typed 503 (operator-actionable), never the generic
    // 500 envelope (lane C unhappy-path 2026-12-25).
    if error.is_storage_full() {
        return DirectusError::ServiceUnavailable {
            service: "database".into(),
            reason: "storage full".into(),
        };
    }
    match directus_query::lower::db_error(error) {
        DirectusError::ServiceUnavailable { .. } => DirectusError::Internal,
        translated => translated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dialect messages the fork surfaces land on the 400 family; the
    /// rest stays the 500 envelope.
    #[test]
    fn constraint_failures_translate_onto_the_typed_errors() {
        assert!(matches!(
            translate_db_error(DbError::Configuration(
                "FOREIGN KEY constraint failed".to_owned(),
            )),
            DirectusError::InvalidForeignKey { .. }
        ));
        assert!(matches!(
            translate_db_error(DbError::Configuration(
                "SQLSTATE 23503: violates foreign key constraint \"fk\"".to_owned(),
            )),
            DirectusError::InvalidForeignKey { .. }
        ));
        assert!(matches!(
            translate_db_error(DbError::Configuration(
                "UNIQUE constraint failed: directus_collections.collection".to_owned(),
            )),
            DirectusError::RecordNotUnique { .. }
        ));
        assert!(matches!(
            translate_db_error(DbError::Configuration(
                "NOT NULL constraint failed: t.col".to_owned(),
            )),
            DirectusError::NotNullViolation { .. }
        ));
        assert!(matches!(
            translate_db_error(DbError::Configuration("generic pool failure".to_owned())),
            DirectusError::Internal
        ));
        // Lane C unhappy: disk-full is typed 503, never generic 500.
        assert!(matches!(
            translate_db_error(DbError::Configuration(
                "database or disk is full".to_owned(),
            )),
            DirectusError::ServiceUnavailable { .. }
        ));
    }
}
