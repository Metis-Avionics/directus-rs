//! `getLocalType` port (`api/src/utils/get-local-type.ts`): SQL column data
//! types mapped to the fork's node-type vocabulary, driven by
//! `localTypeMap[dataType.split('(')[0]]` with the special-case override branch.

/// Fork-exact `localTypeMap`. Keys are lowercase data types with the size
/// suffix (`varchar(255)`) stripped by [`local_type`].
const LOCAL_TYPE_MAP: &[(&str, &str)] = &[
    // Shared
    ("boolean", "boolean"),
    ("tinyint", "integer"),
    ("smallint", "integer"),
    ("mediumint", "integer"),
    ("int", "integer"),
    ("integer", "integer"),
    ("serial", "integer"),
    ("bigint", "bigInteger"),
    ("bigserial", "bigInteger"),
    ("clob", "text"),
    ("tinytext", "text"),
    ("mediumtext", "text"),
    ("longtext", "text"),
    ("text", "text"),
    ("varchar", "string"),
    ("longvarchar", "string"),
    ("varchar2", "string"),
    ("nvarchar", "string"),
    ("image", "binary"),
    ("ntext", "text"),
    ("char", "string"),
    ("date", "date"),
    ("datetime", "dateTime"),
    ("timestamp", "timestamp"),
    ("time", "time"),
    ("float", "float"),
    ("double", "float"),
    ("double precision", "float"),
    ("real", "float"),
    ("decimal", "decimal"),
    ("numeric", "integer"),
    // Geometries
    ("geometry", "geometry"),
    ("point", "geometry.Point"),
    ("linestring", "geometry.LineString"),
    ("polygon", "geometry.Polygon"),
    ("multipoint", "geometry.MultiPoint"),
    ("multilinestring", "geometry.MultiLineString"),
    ("multipolygon", "geometry.MultiPolygon"),
    // MySQL
    ("string", "text"),
    ("year", "integer"),
    ("blob", "binary"),
    ("mediumblob", "binary"),
    ("int unsigned", "integer"),
    ("tinyint unsigned", "integer"),
    ("smallint unsigned", "integer"),
    ("mediumint unsigned", "integer"),
    ("bigint unsigned", "integer"),
    // MS SQL
    ("bit", "boolean"),
    ("smallmoney", "float"),
    ("money", "float"),
    ("datetimeoffset", "timestamp"),
    ("datetime2", "dateTime"),
    ("smalldatetime", "dateTime"),
    ("nchar", "text"),
    ("binary", "binary"),
    ("varbinary", "binary"),
    ("uniqueidentifier", "uuid"),
    // Postgres / Cockroachdb
    ("json", "json"),
    ("jsonb", "json"),
    ("uuid", "uuid"),
    ("int2", "integer"),
    ("serial4", "integer"),
    ("int4", "integer"),
    ("serial8", "bigInteger"),
    ("int8", "bigInteger"),
    ("bool", "boolean"),
    ("character varying", "string"),
    ("character", "string"),
    ("interval", "string"),
    ("_varchar", "string"),
    ("bpchar", "string"),
    ("timestamptz", "timestamp"),
    ("timestamp with time zone", "timestamp"),
    ("timestamp with local time zone", "timestamp"),
    ("timestamp without time zone", "dateTime"),
    ("timestamp without local time zone", "dateTime"),
    ("timetz", "time"),
    ("time with time zone", "time"),
    ("time without time zone", "time"),
    ("float4", "float"),
    ("float8", "float"),
    ("citext", "text"),
    // Oracle
    ("number", "integer"),
    ("sdo_geometry", "geometry"),
    // SQLite
    ("integerfirst", "integer"),
];

/// Special markers in `directus_fields.special` that alias a column onto a
/// date/time shape — in the fork's exact precedence order
/// (`api/src/utils/get-local-type.ts` special branch).
const DATE_SPECIALS: &[(&str, &str)] = &[
    ("cast-timestamp", "timestamp"),
    ("cast-datetime", "dateTime"),
    ("date-created", "dateTime"),
    ("date-updated", "dateTime"),
    ("cast-date", "date"),
    ("cast-csv", "csv"),
];

/// `getLocalType(column)` — column subset: `data_type` plus optional `special`.
///
/// Returns `"unknown"` for unmapped types (the fork keeps the same sentinel
/// rather than erroring).
pub fn local_type(data_type: &str, special: Option<&[String]>) -> String {
    if let Some(special) = special {
        if special.iter().any(|marker| marker == "json") {
            return "json".to_owned();
        }

        for (marker, mapped) in DATE_SPECIALS {
            if special.iter().any(|value| value == marker) {
                return (*mapped).to_owned();
            }
        }
    }

    let lowered = data_type.trim().to_lowercase();
    let key = lowered.split('(').next().unwrap_or("").trim().to_owned();
    let key = if lowered.starts_with("integer") && lowered.contains("first") {
        // SQLite reports `INTEGER PRIMARY KEY` as 'integerfirst' upstream; our
        // sqlite PRAGMA yields 'INTEGER' directly, but keep the fork's entry.
        "integerfirst".to_owned()
    } else {
        key
    };

    LOCAL_TYPE_MAP
        .iter()
        .find(|(needle, _)| *needle == key)
        .map(|(_, mapped)| (*mapped).to_owned())
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Fork `ALIAS_TYPES` (`api/src/constants.ts`): special markers that make a
/// *meta-only* field (no column) enter the schema as an alias field.
pub const ALIAS_TYPES: &[&str] = &["alias", "o2m", "m2m", "m2a", "o2a", "files", "translations"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_fixture_column_spellings() {
        assert_eq!(local_type("varchar(255)", None), "string");
        assert_eq!(local_type("INTEGER", None), "integer");
        assert_eq!(local_type("boolean", None), "boolean");
        // Postgres spellings for the dialect ladder.
        assert_eq!(local_type("character varying", None), "string");
        assert_eq!(local_type("int4", None), "integer");
        assert_eq!(local_type("jsonb", None), "json");
        assert_eq!(local_type("timestamp with time zone", None), "timestamp");
        // Unmapped types ride through as the fork's sentinel.
        assert_eq!(local_type("weird-custom", None), "unknown");
    }

    #[test]
    fn special_overrides_beat_the_column_type() {
        assert_eq!(local_type("varchar(255)", Some(&["json".into()])), "json");
        assert_eq!(local_type("timestamp", Some(&["cast-date".into()])), "date");
        assert_eq!(
            local_type("text", Some(&["cast-timestamp".into()])),
            "timestamp"
        );
        // unknown specials do not change the column mapping
        assert_eq!(local_type("text", Some(&["meh".into()])), "text");
    }

    #[test]
    fn size_suffix_is_stripped_before_lookup() {
        assert_eq!(local_type("decimal(12,6)", None), "decimal");
        assert_eq!(local_type("CHAR(36)", None), "string");
    }
}
