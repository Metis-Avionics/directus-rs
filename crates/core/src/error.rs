//! The Directus exception taxonomy, mirrored one-to-one from the Node fork.
//!
//! Reference: `/home/mint/directus/packages/errors/src` (codes.ts + errors/*.ts,
//! fork commit `68857f7`, "Exclude deleted fields from export field defaults
//! (#28601)"). Each variant carries:
//!
//! * the upstream wire `code` (e.g. `INVALID_CREDENTIALS`),
//! * the upstream HTTP status,
//! * a byte-exact reconstruction of the upstream message constructor.
//!
//! The wire failure shape is `{ errors: [{ message, extensions: { …, code } }] }`;
//! Node spreads the error extensions first and inserts `code` last
//! (fork: `api/src/middleware/errors/error-handler.ts`). [`crate::envelope`]
//! reproduces exactly that key order.
//!
//! `DirectusError` intentionally uses a hand-written `Display`: several
//! upstream message constructors are conditional string concatenations, which
//! must be reproduced branch-for-branch rather than approximated.
//!
//! One variant is *not* upstream: [`DirectusError::NotImplemented`], the
//! fallback-to-Node valve used by the router (see crate and modules docs).

use serde_json::{Map, Value};
use std::fmt;

/// A single relational edge in the cycle reported by
/// [`DirectusError::ImportCyclicalRelation`], upstream shape
/// `{ collection, field, related }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CyclicalRelation {
    /// The collection the cycle's edge starts from.
    pub collection: String,
    /// The field carrying the relational edge.
    pub field: String,
    /// The collection the edge points into.
    pub related: String,
}

/// Which invalid license state rejected a key, upstream `LicenseInvalidFailure`.
/// Serialized on the wire with the exact upstream snake_case strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseInvalidFailure {
    /// The license server could not verify the key.
    Verification,
    /// The key's validity window has closed.
    Expired,
    /// The license was canceled by its holder.
    Canceled,
    /// The license was suspended.
    Suspended,
    /// The key itself is not a valid license key.
    InvalidKey,
    /// The key's activation allowance is exhausted.
    ActivationLimit,
    /// The key does not match the instance it is bound to.
    BindingMismatch,
}

impl LicenseInvalidFailure {
    /// The wire string for the license failure (upstream snake_case).
    pub fn as_wire(&self) -> &'static str {
        match self {
            Self::Verification => "verification",
            Self::Expired => "expired",
            Self::Canceled => "canceled",
            Self::Suspended => "suspended",
            Self::InvalidKey => "invalid_key",
            Self::ActivationLimit => "activation_limit",
            Self::BindingMismatch => "binding_mismatch",
        }
    }
}

/// The FailedValidation extension payload — Boxed: the variant keeps the
/// taxonomy's size discipline (clippy `result_large_err` — the envelope
/// enum must stay small; the pre-existing variants sit well under the
/// 240-byte ceiling).
#[derive(Debug, Clone, PartialEq)]
pub struct FailedValidationExt {
    /// The violated field.
    pub field: String,
    /// The item path before the field (empty at the top level).
    pub path: Vec<Value>,
    /// The violated rule type (`required`, `nnull`, `email`, …).
    pub r#type: String,
    /// The allowed value(s) for the `valid` family (`eq`/`in`/`gt`/…).
    pub valid: Option<Value>,
    /// The forbidden value(s) for the `invalid` family (`neq`/`nin`/…).
    pub invalid: Option<Value>,
    /// The matched text for the `contains` family.
    pub substring: Option<String>,
}

/// The boxed-variant convenience constructors (the create-gate's rule misses).
impl FailedValidationExt {
    /// A top-level `required` miss — `_submitted` fails for the field.
    pub fn required(field: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            path: Vec::new(),
            r#type: "required".to_owned(),
            valid: None,
            invalid: None,
            substring: None,
        }
    }

    /// A top-level `nnull` miss — `_nnull` fails for the field.
    pub fn nnull(field: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            path: Vec::new(),
            r#type: "nnull".to_owned(),
            valid: None,
            invalid: None,
            substring: None,
        }
    }
}

/// The exceptions the Node API can put on the wire. Variant names mirror the
/// upstream classes with the `Error` suffix dropped
/// (`InvalidCredentialsError` → [`DirectusError::InvalidCredentials`], …).
///
/// `NotImplemented` is the only non-upstream variant: it is the M0–M3
/// fallback-to-Node valve and must never reach a client through the native
/// rung — the router intercepts it (crates/router, docs/MIGRATION_PHASES.md).
#[derive(Debug, Clone, PartialEq)]
pub enum DirectusError {
    /// **AddonNotAvailableError** · `ADDON_NOT_AVAILABLE` · 409
    AddonNotAvailable,
    /// **AddonNotFoundError** · `ADDON_NOT_FOUND` · 404
    AddonNotFound,
    /// **AddonQuantityOutOfRangeError** · `ADDON_QUANTITY_OUT_OF_RANGE` · 422
    AddonQuantityOutOfRange,
    /// **CollectionInactiveError** · `COLLECTION_INACTIVE` · 403
    CollectionInactive {
        /// The inactive collection's name.
        collection: String,
    },
    /// **ContainsNullValuesError** · `CONTAINS_NULL_VALUES` · 400
    ContainsNullValues {
        /// The collection holding the offending field.
        collection: String,
        /// The field that must not be null.
        field: String,
    },
    /// **ContentTooLargeError** · `CONTENT_TOO_LARGE` · 413
    ContentTooLarge,
    /// **EmailLimitExceededError** · `EMAIL_LIMIT_EXCEEDED` · 429
    EmailLimitExceeded {
        /// The upstream `points` limit (absent in some upstream paths).
        points: Option<u64>,
        /// Upstream `duration` is in seconds; the message renders `duration * 1000`
        /// through the long human form of the `ms` library.
        duration_secs: Option<u64>,
        /// The upstream optional free-text `message`.
        message: Option<String>,
    },
    /// **ForbiddenError** · `FORBIDDEN` · 403
    Forbidden {
        /// Upstream `reason?: string`, omitted from the wire when absent.
        reason: Option<String>,
    },
    /// **FailedValidationError** · `FAILED_VALIDATION` · 400
    ///
    /// The field-validation family — the fork carries this error in
    /// `@directus/validation`, not `packages/errors` (fork citations:
    /// `packages/validation/src/errors/failed-validation.ts`
    /// messageConstructor + `utils/joi-to-error-extensions.ts`; the create
    /// gate renders it from `processPayload`'s `_submitted`/`_nnull`
    /// fieldValidationRules and Joi's `any.required` mapping). The typed
    /// suffix arms mirror the fork's full `messageConstructor` switch.
    FailedValidation(Box<FailedValidationExt>),
    /// **HitRateLimitError** · `REQUESTS_EXCEEDED` · 429
    ///
    /// The message is fixed at construction time against `Date.now()`
    /// (upstream behavior): [`DirectusError::hit_rate_limit`] derives
    /// `retry_after_ms`, while `reset_unix_ms` feeds the `reset` extension.
    HitRateLimit {
        /// The configured rate-limit cap that was hit.
        limit: u32,
        /// When the limiter window resets (upstream `Date.now()` + `reset`).
        reset_unix_ms: i64,
        /// How long the caller must wait (upstream `msBeforeNext`).
        retry_after_ms: i64,
    },
    /// **IllegalAssetTransformationError** · `ILLEGAL_ASSET_TRANSFORMATION` · 400
    IllegalAssetTransformation {
        /// The transformations the request named that the schema forbids.
        invalid_transformations: Vec<String>,
    },
    /// **ImportCyclicalRelationError** · `IMPORT_CYCICAL`-shaped family member · 422
    ImportCyclicalRelation {
        /// The collections involved in the cycle.
        collections: Vec<String>,
        /// The concrete edges forming the cycle.
        relations: Vec<CyclicalRelation>,
    },
    /// **InternalServerError** · `INTERNAL_SERVER_ERROR` · 500
    Internal,
    /// **InvalidCredentialsError** · `INVALID_CREDENTIALS` · 401
    InvalidCredentials,
    /// **InvalidForeignKeyError** · `INVALID_FOREIGN_KEY` · 400
    ///
    /// Upstream extensions keep `collection/field/value/constraint` on the wire
    /// even when `null`; [`Self::extensions`] reproduces that.
    InvalidForeignKey {
        /// The collection holding the foreign key (may be absent upstream).
        collection: Option<String>,
        /// The foreign-key field (may be absent upstream).
        field: Option<String>,
        /// The rejected value (may be absent upstream).
        value: Option<String>,
        /// The constraint that spoke (may be absent upstream).
        constraint: Option<String>,
    },
    /// **InvalidInviteError** · `INVALID_INVITE` · 400
    InvalidInvite,
    /// **InvalidIpError** · `INVALID_IP` · 401
    InvalidIp,
    /// **InvalidOtpError** · `INVALID_OTP` · 401
    InvalidOtp,
    /// **InvalidPayloadError** · `INVALID_PAYLOAD` · 400
    InvalidPayload {
        /// Why the payload failed validation.
        reason: String,
    },
    /// **InvalidPathParameterError** · `INVALID_PATH_PARAMETER` · 400
    InvalidPathParameter {
        /// Why the path parameter failed validation.
        reason: String,
    },
    /// **InvalidProviderError** · `INVALID_PROVIDER` · 403
    InvalidProvider,
    /// **InvalidProviderConfigError** · `INVALID_PROVIDER_CONFIG` · 503
    InvalidProviderConfig {
        /// The misconfigured provider's name.
        provider: String,
        /// Upstream `reason?: string` — optional, so omitted from the wire
        /// when absent (unlike the `null`-keeping family above).
        reason: Option<String>,
    },
    /// **InvalidQueryError** · `INVALID_QUERY` · 400
    InvalidQuery {
        /// Why the query string/params failed validation.
        reason: String,
    },
    /// **InvalidTokenError** · `INVALID_TOKEN` · 403
    ///
    /// Note: upstream status is **403**, not 401.
    InvalidToken,
    /// **LicenseInvalidError** · `LICENSE_INVALID` · 400
    LicenseInvalid {
        /// Which invalid license state rejected the key.
        failure: LicenseInvalidFailure,
        /// The reason the license rejected the key.
        reason: String,
    },
    /// **LimitExceededError** · `LIMIT_EXCEEDED` · 403
    LimitExceeded {
        /// The exceeded limit's category name.
        category: String,
    },
    /// **MethodNotAllowedError** · `METHOD_NOT_ALLOWED` · 405
    ///
    /// The response carries the `Allow` header built from `allowed`
    /// (fork: `error-handler.ts`, `res.header('Allow', …)`).
    MethodNotAllowed {
        /// The methods the route allows (the `Allow` header's source).
        allowed: Vec<String>,
        /// The method the request used.
        current: String,
    },
    /// **NotNullViolationError** · `NOT_NULL_VIOLATION` · 400
    NotNullViolation {
        /// The collection whose insert violated the constraint (optional upstream).
        collection: Option<String>,
        /// The NOT NULL field (optional upstream).
        field: Option<String>,
    },
    /// **OutOfDateError** · `OUT_OF_DATE` · 503
    OutOfDate,
    /// **RangeNotSatisfiableError** · `RANGE_NOT_SATISFIABLE` · 416
    ///
    /// Upstream `Range` is `{ start?: number, end?: number }`.
    RangeNotSatisfiable {
        /// The requested range start (absent for suffix ranges).
        start: Option<i64>,
        /// The requested range end (absent for open ranges).
        end: Option<i64>,
    },
    /// **RecordNotUniqueError** · `RECORD_NOT_UNIQUE` · 400
    RecordNotUnique {
        /// The collection holding the unique constraint (optional upstream).
        collection: Option<String>,
        /// The violated field (optional upstream).
        field: Option<String>,
        /// The repeated value (optional upstream).
        value: Option<String>,
        /// Whether the violation was on the primary key (optional upstream).
        primary_key: Option<bool>,
    },
    /// **ResourceRestrictedError** · `RESOURCE_RESTRICTED` · 403
    ResourceRestricted {
        /// The restricted resource's category name.
        category: String,
    },
    /// **RouteNotFoundError** · `ROUTE_NOT_FOUND` · 404
    RouteNotFound {
        /// The path that matched no route.
        path: String,
    },
    /// **ServiceUnavailableError** · `SERVICE_UNAVAILABLE` · 503
    ServiceUnavailable {
        /// The service that is down.
        service: String,
        /// Why it is down.
        reason: String,
    },
    /// **TimeoutError** · `OUT_OF_TIME` · 408
    ///
    /// Upstream maps `TimeoutError` onto the `OUT_OF_TIME` code.
    Timeout {
        /// The timed-out operation's category name.
        category: String,
        /// The elapsed time that crossed the budget (millis).
        duration_ms: i64,
    },
    /// **TokenExpiredError** · `TOKEN_EXPIRED` · 401
    TokenExpired,
    /// **UnexpectedResponseError** · `UNEXPECTED_RESPONSE` · 503
    UnexpectedResponse,
    /// **UnprocessableContentError** · `UNPROCESSABLE_CONTENT` · 422
    UnprocessableContent {
        /// Why the (syntactically valid) content is not processable.
        reason: String,
    },
    /// **UnsupportedMediaTypeError** · `UNSUPPORTED_MEDIA_TYPE` · 415
    UnsupportedMediaType {
        /// The `Content-Type` the request carried.
        media_type: String,
        /// Wire key is `where` (upstream extension field name).
        where_: String,
    },
    /// **UserSuspendedError** · `USER_SUSPENDED` · 401
    UserSuspended,
    /// **ValueOutOfRangeError** · `VALUE_OUT_OF_RANGE` · 400
    ValueOutOfRange {
        /// The collection whose field rejected the value (optional upstream).
        collection: Option<String>,
        /// The range-constrained field (optional upstream).
        field: Option<String>,
        /// The out-of-range value (optional upstream).
        value: Option<String>,
    },
    /// **ValueTooLongError** · `VALUE_TOO_LONG` · 400
    ValueTooLong {
        /// The collection whose field rejected the length (optional upstream).
        collection: Option<String>,
        /// The length-constrained field (optional upstream).
        field: Option<String>,
        /// The too-long value (optional upstream).
        value: Option<String>,
    },
    /// **VersionHashMismatchError** · `VERSION_HASH_MISMATCH` · 422
    VersionHashMismatch,
    /// **NotImplemented** · `NOT_IMPLEMENTED` · 501 — *not upstream.*
    ///
    /// The strangler-fig valve: a Rust handler raises this when the route it is
    /// serving has no native implementation yet. The router treats it as "try
    /// the next rung" (proxy → node) and logs the fallback loudly; it must not
    /// escape to clients while the Node rung is reachable.
    NotImplemented,
}

impl DirectusError {
    /// Convenience constructor mirroring the upstream throw sites: fixes the
    /// hit-rate-limit message against the current time, like
    /// `new HitRateLimitError({ limit, reset })` does (message is computed
    /// once, when the error is created).
    pub fn hit_rate_limit(limit: u32, reset_unix_ms: i64) -> Self {
        let now = unix_millis_now();
        Self::HitRateLimit {
            limit,
            reset_unix_ms,
            retry_after_ms: reset_unix_ms - now,
        }
    }

    /// Upstream wire code (`extensions.code`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::AddonNotAvailable => "ADDON_NOT_AVAILABLE",
            Self::AddonNotFound => "ADDON_NOT_FOUND",
            Self::AddonQuantityOutOfRange => "ADDON_QUANTITY_OUT_OF_RANGE",
            Self::CollectionInactive { .. } => "COLLECTION_INACTIVE",
            Self::ContainsNullValues { .. } => "CONTAINS_NULL_VALUES",
            Self::ContentTooLarge => "CONTENT_TOO_LARGE",
            Self::EmailLimitExceeded { .. } => "EMAIL_LIMIT_EXCEEDED",
            Self::FailedValidation { .. } => "FAILED_VALIDATION",
            Self::Forbidden { .. } => "FORBIDDEN",
            Self::HitRateLimit { .. } => "REQUESTS_EXCEEDED",
            Self::IllegalAssetTransformation { .. } => "ILLEGAL_ASSET_TRANSFORMATION",
            Self::ImportCyclicalRelation { .. } => "IMPORT_CYCLICAL_RELATION",
            Self::Internal => "INTERNAL_SERVER_ERROR",
            Self::InvalidCredentials => "INVALID_CREDENTIALS",
            Self::InvalidForeignKey { .. } => "INVALID_FOREIGN_KEY",
            Self::InvalidInvite => "INVALID_INVITE",
            Self::InvalidIp => "INVALID_IP",
            Self::InvalidOtp => "INVALID_OTP",
            Self::InvalidPayload { .. } => "INVALID_PAYLOAD",
            Self::InvalidPathParameter { .. } => "INVALID_PATH_PARAMETER",
            Self::InvalidProviderConfig { .. } => "INVALID_PROVIDER_CONFIG",
            Self::InvalidProvider => "INVALID_PROVIDER",
            Self::InvalidQuery { .. } => "INVALID_QUERY",
            Self::InvalidToken => "INVALID_TOKEN",
            Self::LicenseInvalid { .. } => "LICENSE_INVALID",
            Self::LimitExceeded { .. } => "LIMIT_EXCEEDED",
            Self::MethodNotAllowed { .. } => "METHOD_NOT_ALLOWED",
            Self::NotNullViolation { .. } => "NOT_NULL_VIOLATION",
            Self::NotImplemented => "NOT_IMPLEMENTED",
            Self::OutOfDate => "OUT_OF_DATE",
            Self::RangeNotSatisfiable { .. } => "RANGE_NOT_SATISFIABLE",
            Self::RecordNotUnique { .. } => "RECORD_NOT_UNIQUE",
            Self::ResourceRestricted { .. } => "RESOURCE_RESTRICTED",
            Self::RouteNotFound { .. } => "ROUTE_NOT_FOUND",
            Self::ServiceUnavailable { .. } => "SERVICE_UNAVAILABLE",
            Self::Timeout { .. } => "OUT_OF_TIME",
            Self::TokenExpired => "TOKEN_EXPIRED",
            Self::UnexpectedResponse => "UNEXPECTED_RESPONSE",
            Self::UnprocessableContent { .. } => "UNPROCESSABLE_CONTENT",
            Self::UnsupportedMediaType { .. } => "UNSUPPORTED_MEDIA_TYPE",
            Self::UserSuspended => "USER_SUSPENDED",
            Self::ValueOutOfRange { .. } => "VALUE_OUT_OF_RANGE",
            Self::ValueTooLong { .. } => "VALUE_TOO_LONG",
            Self::VersionHashMismatch => "VERSION_HASH_MISMATCH",
        }
    }

    /// Upstream HTTP status (the `status` argument passed to `createError`).
    pub fn status(&self) -> u16 {
        match self {
            Self::AddonNotAvailable => 409,
            Self::AddonNotFound => 404,
            Self::AddonQuantityOutOfRange => 422,
            Self::CollectionInactive { .. } => 403,
            Self::ContainsNullValues { .. } => 400,
            Self::ContentTooLarge => 413,
            Self::EmailLimitExceeded { .. } => 429,
            Self::FailedValidation { .. } => 400,
            Self::Forbidden { .. } => 403,
            Self::HitRateLimit { .. } => 429,
            Self::IllegalAssetTransformation { .. } => 400,
            Self::ImportCyclicalRelation { .. } => 422,
            Self::Internal => 500,
            Self::InvalidCredentials => 401,
            Self::InvalidForeignKey { .. } => 400,
            Self::InvalidInvite => 400,
            Self::InvalidIp => 401,
            Self::InvalidOtp => 401,
            Self::InvalidPayload { .. } => 400,
            Self::InvalidPathParameter { .. } => 400,
            Self::InvalidProviderConfig { .. } => 503,
            Self::InvalidProvider => 403,
            Self::InvalidQuery { .. } => 400,
            Self::InvalidToken => 403,
            Self::LicenseInvalid { .. } => 400,
            Self::LimitExceeded { .. } => 403,
            Self::MethodNotAllowed { .. } => 405,
            Self::NotNullViolation { .. } => 400,
            Self::NotImplemented => 501,
            Self::OutOfDate => 503,
            Self::RangeNotSatisfiable { .. } => 416,
            Self::RecordNotUnique { .. } => 400,
            Self::ResourceRestricted { .. } => 403,
            Self::RouteNotFound { .. } => 404,
            Self::ServiceUnavailable { .. } => 503,
            Self::Timeout { .. } => 408,
            Self::TokenExpired => 401,
            Self::UnexpectedResponse => 503,
            Self::UnprocessableContent { .. } => 422,
            Self::UnsupportedMediaType { .. } => 415,
            Self::UserSuspended => 401,
            Self::ValueOutOfRange { .. } => 400,
            Self::ValueTooLong { .. } => 400,
            Self::VersionHashMismatch => 422,
        }
    }

    /// Byte-exact reproduction of the upstream message constructor.
    pub fn message(&self) -> String {
        match self {
            Self::AddonNotAvailable => {
                "Addon exists but is not available on the current plan.".into()
            }
            Self::AddonNotFound => {
                "Addon id is not in the catalog for the current subscription.".into()
            }
            Self::AddonQuantityOutOfRange => {
                "Quantity is outside the allowed range for this addon.".into()
            }
            Self::CollectionInactive { collection } => {
                format!("Collection \"{collection}\" is inactive.")
            }
            Self::ContainsNullValues { collection, field } => {
                format!("Field \"{field}\" in collection \"{collection}\" contains null values.")
            }
            Self::ContentTooLarge => "Uploaded content is too large.".into(),
            Self::EmailLimitExceeded {
                points,
                duration_secs,
                message,
            } => {
                let mut parts = vec!["Email sending limit exceeded.".to_string()];
                if let (Some(points), Some(duration_secs)) = (points, duration_secs) {
                    let plural = if *points != 1 { "s" } else { "" };
                    parts.push(format!(
                        "Limit of {points} email{plural} every {}.",
                        fmt_ms_long(*duration_secs as i64 * 1_000)
                    ));
                }
                if let Some(message) = message {
                    parts.push(message.clone());
                }
                parts.join(" ")
            }
            Self::Forbidden { reason } => reason
                .clone()
                .unwrap_or_else(|| "You don't have permission to access this.".into()),
            Self::HitRateLimit { retry_after_ms, .. } => {
                format!(
                    "Too many requests, retry after {}.",
                    fmt_ms_short(*retry_after_ms)
                )
            }
            Self::IllegalAssetTransformation { .. } => "Illegal asset transformation.".into(),
            Self::ImportCyclicalRelation { collections, .. } => format!(
                "Can't import collections [{}] because they form a relational cycle with only non-nullable foreign keys.",
                collections.join(", ")
            ),
            Self::Internal => "An unexpected error occurred.".into(),
            Self::InvalidCredentials => "Invalid user credentials.".into(),
            Self::InvalidForeignKey {
                collection,
                field,
                value,
                constraint,
            } => {
                let mut m = String::from("Invalid foreign key");
                if let Some(value) = value {
                    m.push_str(&format!(" \"{value}\""));
                }
                if let Some(field) = field {
                    m.push_str(&format!(" for field \"{field}\""));
                }
                if let Some(collection) = collection {
                    m.push_str(&format!(" in collection \"{collection}\""));
                }
                if let Some(constraint) = constraint
                    && field.is_none()
                    && collection.is_none()
                {
                    m.push_str(&format!(" for constraint \"{constraint}\""));
                }
                m.push('.');
                m
            }
            Self::InvalidInvite => "This invite is no longer valid.".into(),
            Self::InvalidIp => "Invalid IP address.".into(),
            Self::InvalidOtp => "Invalid user OTP.".into(),
            Self::InvalidPayload { reason } => format!("Invalid payload. {reason}."),
            Self::FailedValidation(ext) => {
                let FailedValidationExt {
                    field,
                    path,
                    r#type,
                    valid,
                    invalid,
                    substring,
                } = &**ext;

                let at_path = if path.is_empty() {
                    String::new()
                } else {
                    let pieces = path
                        .iter()
                        .map(|piece| match piece {
                            Value::String(text) => text.clone(),
                            other => other.to_string(),
                        })
                        .collect::<Vec<_>>()
                        .join(".");
                    format!(" at \"{pieces}\"")
                };

                let mut message = format!("Validation failed for field \"{field}\"{at_path}.");

                if let Some(valid) = valid {
                    match r#type.as_str() {
                        "eq" => {
                            message += &format!(" Value has to be {}.", quote_valid(valid));
                        }
                        "ieq" => {
                            message += &format!(
                                " Value has to be {} (case-insensitive).",
                                quote_valid(valid)
                            );
                        }
                        "lt" => {
                            message +=
                                &format!(" Value has to be less than {}.", quote_valid(valid))
                        }
                        "lte" => {
                            message += &format!(
                                " Value has to be less than or equal to {}.",
                                quote_valid(valid)
                            );
                        }
                        "gt" => {
                            message +=
                                &format!(" Value has to be greater than {}.", quote_valid(valid));
                        }
                        "gte" => {
                            message += &format!(
                                " Value has to be greater than or equal to {}.",
                                quote_valid(valid)
                            );
                        }
                        "in" => {
                            message += &format!(" Value has to be one of {}.", quote_list(valid));
                        }
                        _ => {}
                    }
                }

                if let Some(invalid) = invalid {
                    match r#type.as_str() {
                        "neq" => {
                            message += &format!(" Value can't be {}.", quote_valid(invalid));
                        }
                        "nieq" => {
                            message += &format!(
                                " Value can't be {} (case-insensitive).",
                                quote_valid(invalid)
                            );
                        }
                        "nin" => {
                            message += &format!(" Value can't be one of {}.", quote_list(invalid));
                        }
                        _ => {}
                    }
                }

                if let Some(substring) = substring {
                    match r#type.as_str() {
                        "contains" => message += &format!(" Value has to contain \"{substring}\"."),
                        "icontains" => {
                            message += &format!(
                                " Value has to contain \"{substring}\" (case-insensitive)."
                            );
                        }
                        "ncontains" => {
                            message += &format!(" Value can't contain \"{substring}\".");
                        }
                        "nicontains" => {
                            message += &format!(
                                " Value can't contain \"{substring}\" (case-insensitive)."
                            );
                        }
                        _ => {}
                    }
                }

                match r#type.as_str() {
                    "null" => message += " Value has to be null.",
                    "nnull" => message += " Value can't be null.",
                    "empty" => message += " Value has to be empty.",
                    "nempty" => message += " Value can't be empty.",
                    "required" => message += " Value is required.",
                    "regex" => message += " Value doesn't have the correct format.",
                    "email" => message += " Value has to be a valid email address.",
                    "unsafe" => message += " Value is not a safe number.",
                    _ => {
                        // An unmapped type rides the bare prefix (the fork's
                        // constructor falls through the whole switch too).
                    }
                }

                message
            }
            Self::InvalidPathParameter { reason } => format!("Invalid path parameter. {reason}."),
            Self::InvalidProviderConfig { .. } => "Invalid config.".into(),
            Self::InvalidProvider => "Invalid provider.".into(),
            Self::InvalidQuery { reason } => format!("Invalid query. {reason}."),
            Self::InvalidToken => "Invalid token.".into(),
            Self::LicenseInvalid { reason, .. } => {
                format!("License key cannot be applied. {reason}")
            }
            Self::LimitExceeded { category } => format!("{category} limit exceeded."),
            Self::MethodNotAllowed { allowed, current } => format!(
                "Invalid method \"{current}\" used. Should be one of {}.",
                allowed
                    .iter()
                    .map(|m| format!("\"{m}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::NotNullViolation { collection, field } => value_message(
                None,
                field.as_deref(),
                collection.as_deref(),
                "can't be null.",
                false,
            ),
            Self::NotImplemented => {
                "Not implemented in the Rust service; the router must fall back to the Node rung."
                    .into()
            }
            Self::OutOfDate => {
                "Operation could not be executed: Your current instance of Directus is out of date."
                    .into()
            }
            Self::RangeNotSatisfiable { start, end } => format!(
                "Range \"{}-{}\" is invalid or the file's size doesn't match the requested range.",
                start.map(|s| s.to_string()).unwrap_or_default(),
                end.map(|e| e.to_string()).unwrap_or_default(),
            ),
            Self::RecordNotUnique {
                collection,
                field,
                value,
                ..
            } => value_message(
                value.as_deref(),
                field.as_deref(),
                collection.as_deref(),
                "has to be unique.",
                false,
            ),
            Self::ResourceRestricted { category } => {
                format!("{category} is a restricted resource.")
            }
            Self::RouteNotFound { path } => format!("Route {path} doesn't exist."),
            Self::ServiceUnavailable { service, reason } => {
                format!("Service \"{service}\" is unavailable. {reason}.")
            }
            Self::Timeout {
                category,
                duration_ms,
            } => {
                format!("{category} timed out after {}.", fmt_ms_long(*duration_ms))
            }
            Self::TokenExpired => "Token expired.".into(),
            Self::UnexpectedResponse => "Received an unexpected response.".into(),
            Self::UnprocessableContent { reason } => format!("Can't process content. {reason}."),
            Self::UnsupportedMediaType { media_type, where_ } => {
                format!("Unsupported media type \"{media_type}\" in {where_}.")
            }
            Self::UserSuspended => "User suspended.".into(),
            Self::ValueOutOfRange {
                collection,
                field,
                value,
            } => value_message(
                value.as_deref(),
                field.as_deref(),
                collection.as_deref(),
                "is out of range.",
                true,
            ),
            Self::ValueTooLong {
                collection,
                field,
                value,
            } => value_message(
                value.as_deref(),
                field.as_deref(),
                collection.as_deref(),
                "is too long.",
                false,
            ),
            Self::VersionHashMismatch => {
                "Main item has changed since this version was last updated.".into()
            }
        }
    }

    /// The error's extension object, *without* `code` — Node spreads
    /// `error.extensions` before inserting `code`, so this map is built in the
    /// upstream extension-field insertion order and the caller appends `code`
    /// (see [`crate::envelope::ErrorEntry`]).
    ///
    /// Upstream distinguishes three wire shapes, reproduced here:
    /// * `void`-constructed classes → empty map (e.g. [`Self::Forbidden`]
    ///   with `reason: None`),
    /// * optional fields → key present only when `Some`
    ///   (e.g. [`Self::InvalidProviderConfig`] `reason`),
    /// * `string | null` interface fields → key always present, `null` when
    ///   absent (e.g. [`Self::InvalidForeignKey`], [`Self::NotNullViolation`]).
    pub fn extensions(&self) -> Map<String, Value> {
        let mut m = Map::new();
        match self {
            Self::CollectionInactive { collection } => {
                m.insert("collection".into(), collection.clone().into());
            }
            Self::ContainsNullValues { collection, field } => {
                m.insert("collection".into(), collection.clone().into());
                m.insert("field".into(), field.clone().into());
            }
            Self::Forbidden {
                reason: Some(reason),
            } => {
                m.insert("reason".into(), reason.clone().into());
            }
            Self::Forbidden { reason: None } => {}
            Self::HitRateLimit {
                limit,
                reset_unix_ms,
                ..
            } => {
                m.insert("limit".into(), (*limit as u64).into());
                m.insert("reset".into(), iso8601_from_unix_ms(*reset_unix_ms).into());
            }
            Self::IllegalAssetTransformation {
                invalid_transformations,
            } => {
                m.insert(
                    "invalidTransformations".into(),
                    Value::Array(
                        invalid_transformations
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                );
            }
            Self::ImportCyclicalRelation {
                collections,
                relations,
            } => {
                m.insert(
                    "collections".into(),
                    Value::Array(collections.iter().cloned().map(Value::String).collect()),
                );
                m.insert(
                    "relations".into(),
                    Value::Array(
                        relations
                            .iter()
                            .map(|r| {
                                serde_json::json!({
                                    "collection": r.collection,
                                    "field": r.field,
                                    "related": r.related,
                                })
                            })
                            .collect(),
                    ),
                );
            }
            Self::InvalidForeignKey {
                collection,
                field,
                value,
                constraint,
            } => {
                m.insert("collection".into(), opt_string(collection));
                m.insert("field".into(), opt_string(field));
                m.insert("value".into(), opt_string(value));
                m.insert("constraint".into(), opt_string(constraint));
            }
            Self::InvalidPayload { reason } => {
                m.insert("reason".into(), reason.clone().into());
            }
            Self::FailedValidation(ext) => {
                // The fork's extension insertion order: field, path, then the
                // rule type, then the comparison value it carries
                // (`joiValidationErrorItemToErrorExtensions`); `code` stays
                // last (the `errorHandler` spread).
                m.insert("field".into(), ext.field.clone().into());
                m.insert("path".into(), Value::Array(ext.path.clone()));
                m.insert("type".into(), ext.r#type.clone().into());
                if let Some(valid) = &ext.valid {
                    m.insert("valid".into(), valid.clone());
                }
                if let Some(invalid) = &ext.invalid {
                    m.insert("invalid".into(), invalid.clone());
                }
                if let Some(substring) = &ext.substring {
                    m.insert("substring".into(), substring.clone().into());
                }
            }
            Self::InvalidPathParameter { reason } => {
                m.insert("reason".into(), reason.clone().into());
            }
            Self::InvalidProviderConfig { provider, reason } => {
                m.insert("provider".into(), provider.clone().into());
                if let Some(reason) = reason {
                    m.insert("reason".into(), reason.clone().into());
                }
            }
            Self::InvalidQuery { reason } => {
                m.insert("reason".into(), reason.clone().into());
            }
            Self::LicenseInvalid { failure, reason } => {
                m.insert("failure".into(), failure.as_wire().into());
                m.insert("reason".into(), reason.clone().into());
            }
            Self::LimitExceeded { category } => {
                m.insert("category".into(), category.clone().into());
            }
            Self::MethodNotAllowed { allowed, current } => {
                m.insert(
                    "allowed".into(),
                    Value::Array(allowed.iter().cloned().map(Value::String).collect()),
                );
                m.insert("current".into(), current.clone().into());
            }
            Self::NotNullViolation { collection, field } => {
                m.insert("collection".into(), opt_string(collection));
                m.insert("field".into(), opt_string(field));
            }
            Self::RangeNotSatisfiable { start, end } => {
                m.insert(
                    "range".into(),
                    serde_json::json!({
                        "start": start,
                        "end": end,
                    }),
                );
            }
            Self::RecordNotUnique {
                collection,
                field,
                value,
                primary_key,
            } => {
                m.insert("collection".into(), opt_string(collection));
                m.insert("field".into(), opt_string(field));
                m.insert("value".into(), opt_string(value));
                if let Some(primary_key) = primary_key {
                    m.insert("primaryKey".into(), (*primary_key as u8 as u64).into());
                }
            }
            Self::ResourceRestricted { category } => {
                m.insert("category".into(), category.clone().into());
            }
            Self::RouteNotFound { path } => {
                m.insert("path".into(), path.clone().into());
            }
            Self::ServiceUnavailable { service, reason } => {
                m.insert("service".into(), service.clone().into());
                m.insert("reason".into(), reason.clone().into());
            }
            Self::Timeout {
                category,
                duration_ms,
            } => {
                m.insert("category".into(), category.clone().into());
                m.insert("duration".into(), (*duration_ms as u64).into());
            }
            Self::UnprocessableContent { reason } => {
                m.insert("reason".into(), reason.clone().into());
            }
            Self::UnsupportedMediaType { media_type, where_ } => {
                m.insert("mediaType".into(), media_type.clone().into());
                m.insert("where".into(), where_.clone().into());
            }
            Self::ValueOutOfRange {
                collection,
                field,
                value,
            }
            | Self::ValueTooLong {
                collection,
                field,
                value,
            } => {
                m.insert("collection".into(), opt_string(collection));
                m.insert("field".into(), opt_string(field));
                m.insert("value".into(), opt_string(value));
            }
            _ => {}
        }
        m
    }

    /// Migration-valve check used by the router: is this error the marker that
    /// means "no native implementation — fall through to the next rung"?
    pub fn is_not_implemented(&self) -> bool {
        matches!(self, Self::NotImplemented)
    }

    /// Status selection for a batch of errors over the wire, mirroring
    /// `api/src/middleware/errors/error-handler.ts` (fork commit `68857f7`):
    /// the first error's status wins; if a later error disagrees, the whole
    /// response falls back to 500 (`FALLBACK_ERROR.status`). An empty batch
    /// (which the middleware assumes cannot happen) also falls back to 500.
    pub fn response_status(errors: &[Self]) -> u16 {
        let mut status = 500;
        for (index, error) in errors.iter().enumerate() {
            if index == 0 {
                status = error.status();
            } else if status != error.status() {
                return 500;
            }
        }
        status
    }
}

impl fmt::Display for DirectusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for DirectusError {}

fn opt_string(value: &Option<String>) -> Value {
    match value {
        Some(value) => Value::String(value.clone()),
        None => Value::Null,
    }
}

/// The FailedValidation `valid`/`invalid` rendering — the fork's
/// `"${val}"` piece template (`messageConstructor`); strings keep the inner
/// quote pair, numbers/bools render bare.
fn quote_valid(value: &Value) -> String {
    match value {
        Value::String(text) => format!("\"{text}\""),
        other => other.to_string(),
    }
}

/// The `in`/`nin` list rendering — the fork's `toArray(valid).map((val) =>
/// `"${val}"`).join(', ')`.
fn quote_list(value: &Value) -> String {
    let pieces: Vec<String> = match value {
        Value::Array(items) => items.iter().map(quote_valid).collect(),
        single => vec![quote_valid(single)],
    };

    pieces.join(", ")
}

/// Upstream pattern: `'Value ' (+ `"${value}" ` / `for field "${field}" ` /
/// `in collection "${collection}" `) + tail`. Used by NotNullViolation,
/// RecordNotUnique, ValueOutOfRange, ValueTooLong.
fn value_message(
    value: Option<&str>,
    field: Option<&str>,
    collection: Option<&str>,
    tail: &str,
    numeric: bool,
) -> String {
    let mut m = String::from(if numeric { "Numeric value " } else { "Value " });
    if let Some(value) = value {
        m.push_str(&format!("\"{value}\" "));
    }
    if let Some(field) = field {
        m.push_str(&format!("for field \"{field}\" "));
    }
    if let Some(collection) = collection {
        m.push_str(&format!("in collection \"{collection}\" "));
    }
    m.push_str(tail);
    m
}

fn unix_millis_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

/// Short human form of the `ms` library (`ms(msDuration)`): rounds to the
/// largest unit whose size the duration (in absolute value) reaches.
/// Verified shapes: `42999` → `43s`, `90_000` → `2m`, `1_500` → `2s`, `5` → `5ms`.
pub(crate) fn fmt_ms_short(ms: i64) -> String {
    const DAY: i64 = 86_400_000;
    const HOUR: i64 = 3_600_000;
    const MINUTE: i64 = 60_000;
    const SECOND: i64 = 1_000;
    let abs = ms.unsigned_abs() as i64;
    if abs >= DAY {
        signed_unit(ms, DAY, "d")
    } else if abs >= HOUR {
        signed_unit(ms, HOUR, "h")
    } else if abs >= MINUTE {
        signed_unit(ms, MINUTE, "m")
    } else if abs >= SECOND {
        signed_unit(ms, SECOND, "s")
    } else {
        format!("{ms}ms")
    }
}

/// Long human form of the `ms` library (`ms(msDuration, { long: true })`):
/// `90_000` → `2 minutes`, `3_600_000` → `1 hour`, `5` → `5 milliseconds`.
pub(crate) fn fmt_ms_long(ms: i64) -> String {
    const DAY: i64 = 86_400_000;
    const HOUR: i64 = 3_600_000;
    const MINUTE: i64 = 60_000;
    const SECOND: i64 = 1_000;
    let abs = ms.unsigned_abs() as i64;
    let (div, unit) = if abs >= DAY {
        (DAY, "day")
    } else if abs >= HOUR {
        (HOUR, "hour")
    } else if abs >= MINUTE {
        (MINUTE, "minute")
    } else if abs >= SECOND {
        (SECOND, "second")
    } else {
        let plural = if abs == 1 { "" } else { "s" };
        return format!("{ms} millisecond{plural}");
    };
    let rounded = (ms as f64 / div as f64).round();
    let plural = if rounded == 1.0 { "" } else { "s" };
    let value = if rounded == 0.0 {
        "0".to_string()
    } else {
        format!("{}", rounded as i64)
    };
    format!("{value} {unit}{plural}")
}

fn signed_unit(ms: i64, div: i64, unit: &str) -> String {
    let rounded = (ms as f64 / div as f64).round();
    if rounded == 0.0 {
        return format!("0{unit}");
    }
    format!("{}{unit}", rounded as i64)
}

/// ISO-8601 / `Date.toJSON` rendering of a unix-epoch millisecond stamp, UTC.
/// Used for the `reset` extension of [`DirectusError::HitRateLimit`], which
/// upstream serializes as `reset: "<ISO string>"` when the error goes through
/// `JSON.stringify`.
pub(crate) fn iso8601_from_unix_ms(unix_ms: i64) -> String {
    let secs = unix_ms.div_euclid(1_000);
    let millis = unix_ms.rem_euclid(1_000) as u32;
    let days = secs.div_euclid(86_400);
    let seconds_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (
        (seconds_of_day / 3_600) as u32,
        ((seconds_of_day % 3_600) / 60) as u32,
        (seconds_of_day % 60) as u32,
    );
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Days-since-epoch → civil (year, month, day). Howard Hinnant's algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (year + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Every variant, with its fork-verified wire code and HTTP status.
    /// Source of truth: `packages/errors/src` of the reference fork.
    #[test]
    fn taxonomy_matches_fork() {
        let cases: Vec<(DirectusError, &str, u16)> = vec![
            (DirectusError::AddonNotAvailable, "ADDON_NOT_AVAILABLE", 409),
            (DirectusError::AddonNotFound, "ADDON_NOT_FOUND", 404),
            (
                DirectusError::AddonQuantityOutOfRange,
                "ADDON_QUANTITY_OUT_OF_RANGE",
                422,
            ),
            (
                DirectusError::CollectionInactive {
                    collection: "c".into(),
                },
                "COLLECTION_INACTIVE",
                403,
            ),
            (
                DirectusError::ContainsNullValues {
                    collection: "c".into(),
                    field: "f".into(),
                },
                "CONTAINS_NULL_VALUES",
                400,
            ),
            (DirectusError::ContentTooLarge, "CONTENT_TOO_LARGE", 413),
            (
                DirectusError::EmailLimitExceeded {
                    points: Some(10),
                    duration_secs: Some(60),
                    message: None,
                },
                "EMAIL_LIMIT_EXCEEDED",
                429,
            ),
            (
                DirectusError::FailedValidation(Box::new(FailedValidationExt::required("name"))),
                "FAILED_VALIDATION",
                400,
            ),
            (DirectusError::Forbidden { reason: None }, "FORBIDDEN", 403),
            (
                DirectusError::HitRateLimit {
                    limit: 10,
                    reset_unix_ms: 0,
                    retry_after_ms: 43_000,
                },
                "REQUESTS_EXCEEDED",
                429,
            ),
            (
                DirectusError::IllegalAssetTransformation {
                    invalid_transformations: vec!["blur".into()],
                },
                "ILLEGAL_ASSET_TRANSFORMATION",
                400,
            ),
            (
                DirectusError::ImportCyclicalRelation {
                    collections: vec!["a".into()],
                    relations: vec![],
                },
                "IMPORT_CYCLICAL_RELATION",
                422,
            ),
            (DirectusError::Internal, "INTERNAL_SERVER_ERROR", 500),
            (
                DirectusError::InvalidCredentials,
                "INVALID_CREDENTIALS",
                401,
            ),
            (
                DirectusError::InvalidForeignKey {
                    collection: None,
                    field: None,
                    value: None,
                    constraint: None,
                },
                "INVALID_FOREIGN_KEY",
                400,
            ),
            (DirectusError::InvalidInvite, "INVALID_INVITE", 400),
            (DirectusError::InvalidIp, "INVALID_IP", 401),
            (DirectusError::InvalidOtp, "INVALID_OTP", 401),
            (
                DirectusError::InvalidPayload { reason: "x".into() },
                "INVALID_PAYLOAD",
                400,
            ),
            (
                DirectusError::InvalidPathParameter { reason: "x".into() },
                "INVALID_PATH_PARAMETER",
                400,
            ),
            (
                DirectusError::InvalidProviderConfig {
                    provider: "p".into(),
                    reason: None,
                },
                "INVALID_PROVIDER_CONFIG",
                503,
            ),
            (DirectusError::InvalidProvider, "INVALID_PROVIDER", 403),
            (
                DirectusError::InvalidQuery { reason: "x".into() },
                "INVALID_QUERY",
                400,
            ),
            (DirectusError::InvalidToken, "INVALID_TOKEN", 403),
            (
                DirectusError::LicenseInvalid {
                    failure: LicenseInvalidFailure::Expired,
                    reason: "r".into(),
                },
                "LICENSE_INVALID",
                400,
            ),
            (
                DirectusError::LimitExceeded {
                    category: "file".into(),
                },
                "LIMIT_EXCEEDED",
                403,
            ),
            (
                DirectusError::MethodNotAllowed {
                    allowed: vec!["GET".into(), "POST".into()],
                    current: "DELETE".into(),
                },
                "METHOD_NOT_ALLOWED",
                405,
            ),
            (
                DirectusError::NotNullViolation {
                    collection: None,
                    field: None,
                },
                "NOT_NULL_VIOLATION",
                400,
            ),
            (DirectusError::NotImplemented, "NOT_IMPLEMENTED", 501),
            (DirectusError::OutOfDate, "OUT_OF_DATE", 503),
            (
                DirectusError::RangeNotSatisfiable {
                    start: Some(0),
                    end: Some(9),
                },
                "RANGE_NOT_SATISFIABLE",
                416,
            ),
            (
                DirectusError::RecordNotUnique {
                    collection: Some("c".into()),
                    field: Some("f".into()),
                    value: Some("v".into()),
                    primary_key: None,
                },
                "RECORD_NOT_UNIQUE",
                400,
            ),
            (
                DirectusError::ResourceRestricted {
                    category: "assets".into(),
                },
                "RESOURCE_RESTRICTED",
                403,
            ),
            (
                DirectusError::RouteNotFound {
                    path: "/nope".into(),
                },
                "ROUTE_NOT_FOUND",
                404,
            ),
            (
                DirectusError::ServiceUnavailable {
                    service: "cache".into(),
                    reason: "warming".into(),
                },
                "SERVICE_UNAVAILABLE",
                503,
            ),
            (
                DirectusError::Timeout {
                    category: "query".into(),
                    duration_ms: 1_800_000,
                },
                "OUT_OF_TIME",
                408,
            ),
            (DirectusError::TokenExpired, "TOKEN_EXPIRED", 401),
            (
                DirectusError::UnexpectedResponse,
                "UNEXPECTED_RESPONSE",
                503,
            ),
            (
                DirectusError::UnprocessableContent { reason: "x".into() },
                "UNPROCESSABLE_CONTENT",
                422,
            ),
            (
                DirectusError::UnsupportedMediaType {
                    media_type: "text/csv".into(),
                    where_: "body".into(),
                },
                "UNSUPPORTED_MEDIA_TYPE",
                415,
            ),
            (DirectusError::UserSuspended, "USER_SUSPENDED", 401),
            (
                DirectusError::ValueOutOfRange {
                    collection: Some("c".into()),
                    field: None,
                    value: None,
                },
                "VALUE_OUT_OF_RANGE",
                400,
            ),
            (
                DirectusError::ValueTooLong {
                    collection: None,
                    field: Some("f".into()),
                    value: None,
                },
                "VALUE_TOO_LONG",
                400,
            ),
            (
                DirectusError::VersionHashMismatch,
                "VERSION_HASH_MISMATCH",
                422,
            ),
        ];

        for (error, code, status) in &cases {
            assert_eq!(&error.code(), code, "code mismatch for {error:?}");
            assert_eq!(&error.status(), status, "status mismatch for {error:?}");
        }
    }

    /// The standard wire failure body, byte-exact: message first, then the
    /// extensions object with `code` inserted last.
    #[test]
    fn credentials_wire_shape() {
        let entry = crate::envelope::ErrorEntry::from_directus(&DirectusError::InvalidCredentials);
        let serialized = serde_json::to_string(&crate::envelope::ErrorEnvelope {
            errors: vec![entry],
        })
        .unwrap();
        assert_eq!(
            serialized,
            r#"{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}"#
        );
    }

    /// Extension fields precede `code` and appear at their upstream insertion
    /// position; `None` reasons are omitted from the wire (void-constructed
    /// upstream class). With a reason given, the upstream message constructor
    /// renders the reason as the message too.
    #[test]
    fn forbidden_wire_shape_keeps_insertion_order() {
        let error = DirectusError::Forbidden {
            reason: Some("not allowed here".into()),
        };
        assert_eq!(error.message(), "not allowed here");
        let entry = crate::envelope::ErrorEntry::from_directus(&error);
        let serialized = serde_json::to_value(&entry).unwrap().to_string();
        assert_eq!(
            serialized,
            r#"{"message":"not allowed here","extensions":{"reason":"not allowed here","code":"FORBIDDEN"}}"#
        );
    }

    /// `string | null` upstream extension fields stay on the wire as `null`.
    #[test]
    fn null_keeping_extensions_wire_shape() {
        let error = DirectusError::NotNullViolation {
            collection: Some("articles".into()),
            field: None,
        };
        let entry = crate::envelope::ErrorEntry::from_directus(&error);
        let extensions = serde_json::to_value(&entry).unwrap()["extensions"].clone();
        assert_eq!(
            extensions,
            json!({ "collection": "articles", "field": null, "code": "NOT_NULL_VIOLATION" })
        );
    }

    /// The `_submitted`/`_nnull` required-field family — the fork's
    /// `failed-validation.ts messageConstructor` bytes, live-replayed on the
    /// private probe boot (`apply-path-fork-replay.json` row 13):
    /// `Validation failed for field "name". Value is required.` with the
    /// field/path/type extensions before `code`.
    #[test]
    fn failed_validation_required_wire_shape() {
        let error =
            DirectusError::FailedValidation(Box::new(FailedValidationExt::required("name")));
        assert_eq!(
            error.message(),
            "Validation failed for field \"name\". Value is required."
        );
        let entry = crate::envelope::ErrorEntry::from_directus(&error);
        let serialized = serde_json::to_string(&entry).expect("entry serializes");
        assert_eq!(
            serialized,
            r#"{"message":"Validation failed for field \"name\". Value is required.","extensions":{"field":"name","path":[],"type":"required","code":"FAILED_VALIDATION"}}"#
        );
    }

    /// The `_nnull` family's message suffix (fork `nnull` switch arm).
    #[test]
    fn failed_validation_nnull_message() {
        let error = DirectusError::FailedValidation(Box::new(FailedValidationExt::nnull("policy")));
        assert_eq!(
            error.message(),
            "Validation failed for field \"policy\". Value can't be null."
        );
    }

    /// Nested paths render ` at "a.b"` and the `eq` family quotes the value
    /// (fork `atPath` + `valid` arms).
    #[test]
    fn failed_validation_nested_eq_message() {
        let error = DirectusError::FailedValidation(Box::new(FailedValidationExt {
            field: "field-a".into(),
            path: vec![Value::String("meta".into())],
            r#type: "eq".into(),
            valid: Some(Value::Number(1.into())),
            invalid: None,
            substring: None,
        }));
        assert_eq!(
            error.message(),
            "Validation failed for field \"field-a\" at \"meta\". Value has to be 1."
        );
    }

    #[test]
    fn not_implemented_is_the_valve() {
        let error = DirectusError::NotImplemented;
        assert!(error.is_not_implemented());
        assert_eq!(error.code(), "NOT_IMPLEMENTED");
        assert_eq!(error.status(), 501);
    }

    /// Mixed statuses collapse to the 500 fallback, single/matching statuses win.
    #[test]
    fn response_status_follows_fork_logic() {
        let single = [DirectusError::InvalidCredentials];
        let matching = [
            DirectusError::InvalidCredentials,
            DirectusError::TokenExpired,
        ];
        let mixed = [
            DirectusError::InvalidCredentials,
            DirectusError::TokenExpired,
            DirectusError::Forbidden { reason: None },
        ];

        assert_eq!(DirectusError::response_status(&[]), 500);
        assert_eq!(DirectusError::response_status(&single), 401);
        assert_eq!(DirectusError::response_status(&matching), 401);
        assert_eq!(DirectusError::response_status(&mixed), 500);
    }

    #[test]
    fn ms_formatting_matches_library_shapes() {
        assert_eq!(fmt_ms_short(42_999), "43s");
        assert_eq!(fmt_ms_short(90_000), "2m");
        assert_eq!(fmt_ms_short(1_500), "2s");
        assert_eq!(fmt_ms_short(5), "5ms");
        assert_eq!(fmt_ms_long(90_000), "2 minutes");
        assert_eq!(fmt_ms_long(3_600_000), "1 hour");
        assert_eq!(fmt_ms_long(1), "1 millisecond");
        assert_eq!(fmt_ms_long(3_600_000 * 23), "23 hours");
    }

    /// `Date.toJSON` parity: UTC, zero-padded, milliseconds included.
    #[test]
    fn iso_rendering_is_epoch_safe() {
        assert_eq!(iso8601_from_unix_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso8601_from_unix_ms(86_400_000), "1970-01-02T00:00:00.000Z");
        // 789 days after epoch = 1972-02-29 (leap day, before the 400-y drift).
        assert_eq!(
            iso8601_from_unix_ms(789 * 86_400_000),
            "1972-02-29T00:00:00.000Z"
        );
    }

    /// Hit-rate-limit message is fixed at construction; `reset` renders as an
    /// ISO string on the wire.
    #[test]
    fn hit_rate_limit_message_and_ext() {
        let reset = 789 * 86_400_000 + 500;
        let error = DirectusError::hit_rate_limit(4, reset);
        assert!(
            error
                .message()
                .starts_with("Too many requests, retry after")
        );
        let extensions = error.extensions();
        assert_eq!(extensions["limit"], json!(4));
        assert_eq!(extensions["reset"], json!("1972-02-29T00:00:00.500Z"));
    }
}
