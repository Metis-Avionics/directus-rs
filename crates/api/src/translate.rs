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

/// Translate one engine failure onto the fork's exception surface.
#[must_use]
pub fn translate_db_error(error: DbError) -> DirectusError {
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

    DirectusError::Internal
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
    }
}
