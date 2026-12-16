//! The `json-web-token` op surface — fork
//! `api/src/operations/json-web-token/index.ts` (sign / verify / decode over
//! the `jsonwebtoken`@9.0.3 the fork's lock pins), as the REGISTRY-NEUTRAL
//! typed seam: the REGISTRY keeps the op id on the loud
//! [`super::ValveOperation`] valve this wave (orchestrator directive — this
//! wave un-valves ONLY the item ops), constructible standalone for the
//! engine-free chains and the api rung's later registry row.
//!
//! Crypto surface: the ONE workspace HS256 implementation — the login
//! seam's exact primitives (`directus-auth`'s `hmac_sha256` +
//! `b64url_encode`/`b64url_decode`). daf-crypto is the LANES' keyed
//! substrate; the fork's op signs with the SECRET the flow config carries
//! (a per-operation string — never a keyring slot), so no second
//! implementation is minted here.
//!
//! Fork bytes (probe-verified 2026-12-15 over `jsonwebtoken@9.0.3` — the
//! lock's pin — plus the fork op source):
//!
//! * option gates: falsy `payload`/`secret`/`token` throw the plain
//!   `Error('Undefined JSON Web Token …')` texts; `options` parses through
//!   `optionToObject` (an invalid JSON-text options string throws the
//!   `SyntaxError` row at the op layer — the shared
//!   [`utils_lite::option_object_throwing`] shape);
//! * the `secret`/`token` options render through `optionToString`
//!   (objects/arrays stringify, absent renders the text `undefined`);
//! * sign: object payloads carry the `{"alg":"HS256","typ":"JWT"}` header +
//!   automatic `iat` (unless `noTimestamp` — which also deletes a
//!   user-supplied `iat`); non-object payloads sign RAW with the bare
//!   `{"alg":"HS256"}` header and NO claim injections; the option claims
//!   merge in the library's order `iat, nbf, exp, aud, iss, sub, jti`
//!   (probe: `sign({}, …, { Audience/issuer/subject/jwtid/notBefore/
//!   expiresIn })`); `expiresIn`/`notBefore` number = seconds, string =
//!   the bounded unit form (`<N>(ms|s|m|h|d|w|M|y)`);
//! * verify: non-3-segment tokens → `invalid token`; the `algorithms`
//!   option gate + the header `alg` gate ride the `JsonWebTokenError`
//!   class rows (`invalid algorithm`, `invalid signature`); `exp`/`nbf`
//!   carry the library's typed rows with the `clockTolerance` /
//!   `ignoreExpiration` / `ignoreNotBefore` knobs; `audience`/`issuer`/
//!   `subject`/`jwtid` mismatches ride the fork's exact texts;
//! * decode: the segment parse stays raw (`complete` →
//!   `{header, payload, signature}` with the signature as TEXT — the
//!   library's probe shape).
//!
//! Ledger: `CONTRACT.toml [jwt.divergences]` (the asymmetric algorithms,
//! the `header` passthrough keys, the `mutatePayload` mutation surface,
//! `clockTolerance` string-exotic units) — never faked by this seam.

use serde_json::{Map, Value as Json};
use std::sync::Arc;

use directus_auth::{b64url_decode, b64url_encode, hmac_sha256};

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use crate::error::OperationError;

use super::fault_rows;
use super::utils;
use super::utils_lite;

// ── the typed fault rows ─────────────────────────────────────────────────────

/// A `jsonwebtoken` failure — the fork's typed error classes carry their
/// own-enumerable fields onto the chain row (the fork's serializeErrors
/// surface: `name`/`message` are own-assigned by those classes;
/// `expiredAt`/`date` are `Date` instances that JSON-stringify as ISO
/// text).
#[derive(Debug, Clone, PartialEq)]
pub enum JwtFault {
    /// `JsonWebTokenError` — malformed token, signature mismatch, the
    /// algorithm gates.
    JsonWebToken(String),
    /// `TokenExpiredError { message: 'jwt expired', expiredAt }`.
    TokenExpired {
        /// The expiry claim, whole seconds (the row renders the ISO text).
        expired_at: i64,
    },
    /// `NotBeforeError { message: 'jwt not active', date }`.
    NotBefore {
        /// The not-before claim, whole seconds (the row renders the ISO).
        date: i64,
    },
    /// A plain `new Error(...)` throw (the op's undefined gates + the
    /// library's option-validation rows) — the ledgered engine-convention
    /// row (`[ops.divergences] plain_error_rows`).
    Plain(String),
}

impl JwtFault {
    /// The chain row the fault rejects with (the fork's instance shape —
    /// the library's own-enumerable fields, ISO `expiredAt`/`date`).
    pub fn to_row(&self) -> Json {
        match self {
            Self::JsonWebToken(message) => {
                let mut row = Map::new();
                row.insert("name".into(), Json::String("JsonWebTokenError".into()));
                row.insert("message".into(), Json::String(message.clone()));
                Json::Object(row)
            }
            Self::TokenExpired { expired_at } => {
                let mut row = Map::new();
                row.insert("name".into(), Json::String("TokenExpiredError".into()));
                row.insert("message".into(), Json::String("jwt expired".into()));
                row.insert("expiredAt".into(), Json::String(iso_stamp(*expired_at)));
                Json::Object(row)
            }
            Self::NotBefore { date } => {
                let mut row = Map::new();
                row.insert("name".into(), Json::String("NotBeforeError".into()));
                row.insert("message".into(), Json::String("jwt not active".into()));
                row.insert("date".into(), Json::String(iso_stamp(*date)));
                Json::Object(row)
            }
            Self::Plain(message) => fault_rows::plain_error_row("Error", message),
        }
    }

    /// The reject the fault surfaces as (message fronts the row).
    pub fn into_operation_error(self) -> OperationError {
        let row = self.to_row();
        let message = row
            .get("message")
            .and_then(Json::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| "jsonwebtoken fault".to_owned());
        let kind = row
            .get("name")
            .and_then(Json::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| "jwt".into());
        OperationError::Fault {
            kind,
            message,
            data: row,
        }
    }
}

// ── the crypto seam ──────────────────────────────────────────────────────────

/// The typed `jsonwebtoken` face the op calls. The shipped implementation
/// is the HS256 core over the login seam's primitives; the full matrix is
/// the ledger's.
#[async_trait::async_trait]
pub trait JwtCrypto: Send + Sync {
    /// `jwt.sign(payloadObject, secretString, optionsObject)`.
    ///
    /// # Errors
    /// [`JwtFault`] — the fork's typed rows.
    async fn sign(
        &self,
        payload: &Json,
        secret: &str,
        options: &Option<Json>,
    ) -> Result<String, JwtFault>;

    /// `jwt.verify(tokenString, secretString, optionsObject)`.
    ///
    /// # Errors
    /// [`JwtFault`] — the fork's typed rows.
    async fn verify(
        &self,
        token: &str,
        secret: &str,
        options: &Option<Json>,
    ) -> Result<Json, JwtFault>;

    /// `jwt.decode(tokenString, optionsObject)`.
    ///
    /// # Errors
    /// [`JwtFault`] — the fork's typed rows.
    async fn decode(&self, token: &str, options: &Option<Json>) -> Result<Json, JwtFault>;
}

/// The HS256 core — HS256 over the login seam's primitives
/// ([`hmac_sha256`] + the unpadded base64url pair).
#[derive(Debug, Default, Clone, Copy)]
pub struct Hs256Crypto;

/// The whole-second unix stamp (the library's claim resolution floor).
fn unix_seconds_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

/// A Date-shaped stamp as the fork's row renders it (ISO-8601 Z text —
/// `JSON.stringify(new Date(ms))`).
fn iso_stamp(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let secs = seconds.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days (the UTC wall clock).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z",
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    )
}

/// The fork's exact options row (jsonwebtoken@9.0.3 sign.js, probed):
/// `"expiresIn" should be a number of seconds or string representing a
/// timespan eg: "1d", "20h", 60`.
fn option_timespan_row() -> JwtFault {
    JwtFault::Plain(
        "\"expiresIn\" should be a number of seconds or string representing a timespan eg: \"1d\", \"20h\", 60"
            .to_owned(),
    )
}

/// The `ms`-style timespan port (the library's `expiresIn`/`notBefore`
/// strings): `<N>` seconds when the text is all digits, else the bounded
/// `<N><unit>` form (`ms`, `s`, `m`, `h`, `d`, `w`, `M`, `y`); anything
/// else surfaces the library's option-validation row.
fn timespan_seconds(value: &Json) -> Result<i64, JwtFault> {
    let Some(text) = value.as_str() else {
        return Err(option_timespan_row());
    };

    let digits_end = text
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at(digits_end);

    let multiplier: i64 = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        "w" => 604_800_000,
        "M" => 2_592_000_000,
        "y" => 31_536_000_000,
        _ => return Err(option_timespan_row()),
    };

    digits
        .parse::<i64>()
        .ok()
        .map(|magnitude| magnitude * multiplier / 1_000)
        .filter(|seconds| *seconds >= 0)
        .ok_or_else(option_timespan_row)
}

/// The option's numeric-or-timespan second value (`expiresIn`/`notBefore`).
fn claim_seconds(value: &Json) -> Result<i64, JwtFault> {
    match value {
        Json::Number(number) => number
            .as_f64()
            .map(|seconds| seconds.floor() as i64)
            .filter(|seconds| *seconds >= 0)
            .ok_or_else(option_timespan_row),
        Json::String(_) => timespan_seconds(value),
        _ => Err(option_timespan_row()),
    }
}

/// The `clockTolerance` option (seconds; the bounded string units).
fn tolerance_seconds(options: Option<&Json>) -> i64 {
    options
        .and_then(|options| options.get("clockTolerance"))
        .and_then(|value| match value {
            Json::Number(number) => number.as_i64(),
            other => timespan_seconds(other).ok(),
        })
        .unwrap_or(0)
}

/// The `aud`/`iss`/`sub`/`jti` claim writes ride the option values verbatim
/// (strings stay strings, arrays stay arrays — the library assigns them
/// through).
fn option_value(options: Option<&Json>, key: &str) -> Option<Json> {
    options.and_then(|options| options.get(key)).cloned()
}

fn option_string(options: Option<&Json>, key: &str) -> Option<String> {
    options
        .and_then(|options| options.get(key))
        .and_then(Json::as_str)
        .map(str::to_owned)
}

/// The `{"alg":"HS256","typ":"JWT"}` head (an object payload's signed
/// header) or the bare `{"alg":"HS256"}` (non-object payloads — probe:
/// `sign(5, …)` carries no `typ`).
fn header_json(object_payload: bool) -> String {
    let mut header = Map::new();
    header.insert("alg".into(), Json::String("HS256".into()));
    if object_payload {
        header.insert("typ".into(), Json::String("JWT".into()));
    }
    Json::Object(header).to_string()
}

/// The unpadded base64url text of a JSON segment.
fn segment(json: &str) -> String {
    b64url_encode(json.as_bytes())
}

/// The `{header, payload, signature-text}` split — the same parse `decode`
/// walks (`None` on any malformed shape the segment parse cannot resolve).
fn split_segments(token: &str) -> Option<(Json, Json, Option<String>)> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }

    let header = bytes_to_json(b64url_decode(parts[0])?)?;
    let payload = bytes_to_json(b64url_decode(parts[1])?)?;
    Some((header, payload, Some(parts[2].to_owned())))
}

/// The JSON-segment value (an unpadded base64url segment → JSON bytes).
fn bytes_to_json(bytes: Vec<u8>) -> Option<Json> {
    serde_json::from_slice::<Json>(&bytes).ok()
}

/// The constant-time signature fold (the login seam's verify discipline).
fn signatures_match(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

#[async_trait::async_trait]
impl JwtCrypto for Hs256Crypto {
    async fn sign(
        &self,
        payload: &Json,
        secret: &str,
        options: &Option<Json>,
    ) -> Result<String, JwtFault> {
        let options = options.as_ref();

        // The algorithm gate: only HS256 is on the seam; any other named
        // algorithm rides the fork's sign.js secret-form row (a string
        // secret with an asymmetric request throws before signing — probe).
        let algorithm = option_string(options, "algorithm").unwrap_or_else(|| "HS256".into());
        if algorithm != "HS256" {
            return Err(JwtFault::Plain(format!(
                "secretOrPrivateKey must be an asymmetric key when using {algorithm}"
            )));
        }

        let Json::Object(claims_map) = payload else {
            // Non-object payload: signed RAW, no claim injections, no typ
            // (the probe's `sign(5, …)` shape).
            let signing_input = format!(
                "{}.{}",
                segment(&header_json(false)),
                segment(&payload.to_string())
            );
            let signature =
                b64url_encode(&hmac_sha256(secret.as_bytes(), signing_input.as_bytes()));
            return Ok(format!("{signing_input}.{signature}"));
        };

        // The claim merge — the fork's observed insertion order: user
        // claims verbatim, then iat, nbf, exp, aud, iss, sub, jti.
        let mut claims: Map<String, Json> = claims_map.clone();

        let no_timestamp = options
            .and_then(|options| options.get("noTimestamp"))
            .is_some_and(utils::is_truthy);
        let now = unix_seconds_now();

        if no_timestamp {
            claims.shift_remove("iat");
        } else if !claims.contains_key("iat") {
            claims.insert("iat".into(), Json::Number(now.into()));
        }

        if let Some(value) = options.and_then(|options| options.get("notBefore")) {
            claims.insert("nbf".into(), Json::Number(claim_seconds(value)?.into()));
        }

        if let Some(value) = options.and_then(|options| options.get("expiresIn")) {
            claims.insert(
                "exp".into(),
                Json::Number((now + claim_seconds(value)?).into()),
            );
        }

        for (option_key, claim) in [
            ("audience", "aud"),
            ("issuer", "iss"),
            ("subject", "sub"),
            ("jwtid", "jti"),
        ] {
            if let Some(value) = option_value(options, option_key)
                && let Json::String(_) | Json::Array(_) = value
            {
                claims.insert(claim.into(), value);
            }
        }

        let signing_input = format!(
            "{}.{}",
            segment(&header_json(true)),
            segment(&Json::Object(claims).to_string())
        );
        let signature = b64url_encode(&hmac_sha256(secret.as_bytes(), signing_input.as_bytes()));
        Ok(format!("{signing_input}.{signature}"))
    }

    async fn verify(
        &self,
        token: &str,
        secret: &str,
        options: &Option<Json>,
    ) -> Result<Json, JwtFault> {
        let options = options.as_ref();
        let (header, payload, signature_text) =
            split_segments(token).ok_or_else(|| JwtFault::JsonWebToken("invalid token".into()))?;

        // The algorithms option gate, then the header `alg` gate — the
        // library's order (`invalid algorithm` on a mismatch; a default
        // list of the symmetric HS family when the option is absent).
        let header_alg = header.get("alg").and_then(Json::as_str).unwrap_or_default();

        let permitted = match options
            .and_then(|options| options.get("algorithms"))
            .and_then(Json::as_array)
            .map(|algorithms| {
                algorithms
                    .iter()
                    .filter_map(Json::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<String>>()
            }) {
            Some(algorithms) => algorithms.iter().any(|algorithm| algorithm == header_alg),
            None => header_alg.starts_with("HS"),
        };

        if !permitted || header_alg != "HS256" {
            return Err(JwtFault::JsonWebToken("invalid algorithm".into()));
        }

        let Some(signature_text) = signature_text else {
            return Err(JwtFault::JsonWebToken("invalid token".into()));
        };

        // Signature over the signing input.
        let signing_input = token
            .rsplit_once('.')
            .map(|(head, _)| head.to_owned())
            .unwrap_or_default();
        let expected = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
        let parsed = b64url_decode(&signature_text)
            .ok_or_else(|| JwtFault::JsonWebToken("invalid signature".into()))?;
        if !signatures_match(&parsed, &expected) {
            return Err(JwtFault::JsonWebToken("invalid signature".into()));
        }

        // The timed checks — the library's order (nbf, then exp), the
        // `clockTolerance` shift, the `ignore*` knobs.
        let tolerance = tolerance_seconds(options);
        let now = unix_seconds_now();
        let claims = payload.as_object();

        if let Some(nbf) = claims
            .and_then(|claims| claims.get("nbf"))
            .and_then(Json::as_f64)
        {
            let ignore_not_before = options
                .and_then(|options| options.get("ignoreNotBefore"))
                .is_some_and(utils::is_truthy);
            if !ignore_not_before && (now - tolerance) < nbf as i64 {
                return Err(JwtFault::NotBefore { date: nbf as i64 });
            }
        }

        if let Some(exp) = claims
            .and_then(|claims| claims.get("exp"))
            .and_then(Json::as_f64)
        {
            let ignore_expiration = options
                .and_then(|options| options.get("ignoreExpiration"))
                .is_some_and(utils::is_truthy);
            if !ignore_expiration && (now - tolerance) >= exp as i64 {
                return Err(JwtFault::TokenExpired {
                    expired_at: exp as i64,
                });
            }

            // The `maxAge` check rides the `iat` (the library's shape: the
            // token expired RELATIVE to the issued-at stamp).
            let max_age_deadline = options
                .and_then(|options| options.get("maxAge"))
                .and_then(Json::as_i64)
                .and_then(|max_age| {
                    claims
                        .and_then(|claims| claims.get("iat"))
                        .and_then(Json::as_f64)
                        .map(|iat| iat as i64 + max_age)
                });

            if let Some(deadline) = max_age_deadline
                && now - tolerance > deadline
            {
                return Err(JwtFault::TokenExpired {
                    expired_at: deadline,
                });
            }
        }

        let claims = payload.as_object();

        // The aud claim check — BOTH sides normalize to a value list (the
        // library's scalar→list fold), the match is an intersection; the
        // row interpolates `String(expected)` (a bare string, an array its
        // comma join).
        if let Some(expected) = option_value(options, "audience")
            .filter(|value| matches!(value, Json::String(_) | Json::Array(_)))
        {
            let aud_values = |value: &Json| -> Vec<String> {
                match value {
                    Json::Array(items) => items.iter().map(utils::js_string).collect(),
                    other => vec![utils::js_string(other)],
                }
            };

            let matched = claims
                .and_then(|claims| claims.get("aud"))
                .map(|aud| {
                    let carried = aud_values(aud);
                    aud_values(&expected)
                        .iter()
                        .any(|entry| carried.contains(entry))
                })
                .unwrap_or(false);

            if !matched {
                return Err(JwtFault::JsonWebToken(format!(
                    "jwt audience invalid. expected: {}",
                    match &expected {
                        Json::String(text) => text.clone(),
                        other => other.to_string(),
                    }
                )));
            }
        }

        if let Some(expected_iss) = option_string(options, "issuer")
            && claims
                .and_then(|claims| claims.get("iss"))
                .and_then(Json::as_str)
                != Some(expected_iss.as_str())
        {
            return Err(JwtFault::JsonWebToken(format!(
                "jwt issuer invalid. expected: {expected_iss}"
            )));
        }

        if let Some(expected_sub) = option_string(options, "subject")
            && claims
                .and_then(|claims| claims.get("sub"))
                .and_then(Json::as_str)
                != Some(expected_sub.as_str())
        {
            return Err(JwtFault::JsonWebToken(format!(
                "jwt subject invalid. expected: {expected_sub}"
            )));
        }

        if let Some(expected_jid) = option_string(options, "jwtid")
            && claims
                .and_then(|claims| claims.get("jti"))
                .and_then(Json::as_str)
                != Some(expected_jid.as_str())
        {
            return Err(JwtFault::JsonWebToken(format!(
                "jwt jwtid invalid. expected: {expected_jid}"
            )));
        }

        // The `complete` option returns the {header, payload, signature}
        // envelope (the signature TEXT); the plain result is the payload.
        if options
            .and_then(|options| options.get("complete"))
            .is_some_and(utils::is_truthy)
        {
            return Ok(serde_json::json!({
                "header": header,
                "payload": payload,
                "signature": signature_text,
            }));
        }

        Ok(payload)
    }

    async fn decode(&self, token: &str, options: &Option<Json>) -> Result<Json, JwtFault> {
        let (header, payload, signature_text) =
            split_segments(token).ok_or_else(|| JwtFault::JsonWebToken("invalid token".into()))?;

        if options
            .as_ref()
            .and_then(|options| options.get("complete"))
            .is_some_and(utils::is_truthy)
        {
            return Ok(serde_json::json!({
                "header": header,
                "payload": payload,
                "signature": signature_text,
            }));
        }

        Ok(payload)
    }
}

// ── the op ───────────────────────────────────────────────────────────────────

/// `json-web-token` — fork `api/src/operations/json-web-token/index.ts`.
/// The op surface rides [`JwtCrypto`]; the REGISTRY keeps the id valved —
/// this module is the typed seam landing (module doc).
pub struct JsonWebTokenOperation {
    /// The jwt crypto face (the HS256 core in production).
    pub crypto: Arc<dyn JwtCrypto>,
}

impl JsonWebTokenOperation {
    /// Builds the op over its crypto seam.
    pub fn new(crypto: Arc<dyn JwtCrypto>) -> Self {
        Self { crypto }
    }
}

#[async_trait::async_trait]
impl FlowOperation for JsonWebTokenOperation {
    fn op_type(&self) -> &'static str {
        "json-web-token"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        // fork `operation === 'sign'` — the raw option compares as a JS
        // string; a non-string (or absent) option falls through to the
        // trailing `Undefined "Operation"` row.
        let operation = utils::js_string(options.get("operation").unwrap_or(&Json::Null));

        let result = match operation.as_str() {
            "sign" => {
                if !falsy_gate(options.get("payload")) {
                    return Err(JwtFault::Plain("Undefined JSON Web Token payload".into())
                        .into_operation_error());
                }

                if !falsy_gate(options.get("secret")) {
                    return Err(JwtFault::Plain("Undefined JSON Web Token secret".into())
                        .into_operation_error());
                }

                let payload = fork_object(options.get("payload"))?;
                let secret_text = utils::option_to_string(options.get("secret"));
                let options_object = fork_object_option(options.get("options"))?;

                self.crypto
                    .sign(&payload, &secret_text, &options_object)
                    .await
                    .map(Json::String)
            }
            "verify" => {
                if !falsy_gate(options.get("token")) {
                    return Err(JwtFault::Plain("Undefined JSON Web Token token".into())
                        .into_operation_error());
                }

                if !falsy_gate(options.get("secret")) {
                    return Err(JwtFault::Plain("Undefined JSON Web Token secret".into())
                        .into_operation_error());
                }

                let token_text = utils::option_to_string(options.get("token"));
                let secret_text = utils::option_to_string(options.get("secret"));
                let options_object = fork_object_option(options.get("options"))?;

                self.crypto
                    .verify(&token_text, &secret_text, &options_object)
                    .await
            }
            "decode" => {
                if !falsy_gate(options.get("token")) {
                    return Err(JwtFault::Plain("Undefined JSON Web Token token".into())
                        .into_operation_error());
                }

                let token_text = utils::option_to_string(options.get("token"));
                let options_object = fork_object_option(options.get("options"))?;

                self.crypto.decode(&token_text, &options_object).await
            }
            _ => {
                return Err(
                    JwtFault::Plain("Undefined \"Operation\" for JSON Web Token".into())
                        .into_operation_error(),
                );
            }
        };

        result.map_err(JwtFault::into_operation_error)
    }
}

/// The fork's falsiness gate (`!payload` over the RAW option).
fn falsy_gate(value: Option<&Json>) -> bool {
    value.map(utils::is_truthy).unwrap_or(false)
}

/// The fork's `optionToObject(payload)` at the op layer — the throwing
/// shape (an unparseable JSON string IS the reject; the falsy gate already
/// handled the absent option riding `?? null`).
fn fork_object(value: Option<&Json>) -> Result<Json, OperationError> {
    utils_lite::option_object_throwing(value).map_err(op_syntax_fault)
}

/// The fork's `optionToObject(options)` — an ABSENT options option rides
/// NONE (the fork passes `undefined` into the library there).
fn fork_object_option(value: Option<&Json>) -> Result<Option<Json>, OperationError> {
    if value.is_none() {
        return Ok(None);
    }
    utils_lite::option_object_throwing(value)
        .map(Some)
        .map_err(op_syntax_fault)
}

fn op_syntax_fault(fault: utils_lite::OperationFault) -> OperationError {
    let utils_lite::OperationFault::Syntax(message) = fault;
    OperationError::Fault {
        kind: "syntax".into(),
        message: message.clone(),
        data: crate::error::error_row("SyntaxError", &message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn crypto() -> Hs256Crypto {
        Hs256Crypto
    }

    /// Probe-pinned (jsonwebtoken@9.0.3): header shape + claim order.
    #[tokio::test]
    async fn sign_object_payload_carries_typ_iat_and_exp() {
        let token = crypto()
            .sign(
                &json!({"role": "r"}),
                "secret",
                &Some(json!({"expiresIn": "2h"})),
            )
            .await
            .expect("signs");
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(
            serde_json::from_str::<Json>(
                &String::from_utf8(b64url_decode(parts[0]).expect("header b64")).expect("header")
            )
            .expect("header json"),
            json!({"alg": "HS256", "typ": "JWT"}),
            "the probe header: {{alg,typ}}"
        );

        let claims = serde_json::from_str::<Json>(
            &String::from_utf8(b64url_decode(parts[1]).expect("payload b64")).expect("payload"),
        )
        .expect("payload json");
        let now = unix_seconds_now();
        assert_eq!(claims["role"], json!("r"));
        let iat = claims["iat"].as_i64().expect("iat");
        let exp = claims["exp"].as_i64().expect("exp");
        assert!(
            (iat - now).abs() < 5,
            "iat is the whole-second stamp: {iat} vs {now}"
        );
        assert_eq!(exp - iat, 7_200, "the '2h' unit port");
    }

    /// Probe: non-object payloads sign RAW (no typ, no claims).
    #[tokio::test]
    async fn sign_scalar_payload_is_raw() {
        let token = crypto().sign(&json!(5), "s", &None).await.expect("signs");
        let parts: Vec<&str> = token.split('.').collect();
        let header = String::from_utf8(b64url_decode(parts[0]).expect("b64")).expect("text");
        assert_eq!(header, r#"{"alg":"HS256"}"#);
        let payload = String::from_utf8(b64url_decode(parts[1]).expect("b64")).expect("text");
        assert_eq!(payload, "5");
    }

    /// Probe: `noTimestamp` deletes even a user-supplied `iat`.
    #[tokio::test]
    async fn no_timestamp_strips_iat() {
        let token = crypto()
            .sign(&json!({"iat": 7}), "s", &Some(json!({"noTimestamp": true})))
            .await
            .expect("signs");
        let parts: Vec<&str> = token.split('.').collect();
        let claims: Json =
            serde_json::from_slice(&b64url_decode(parts[1]).expect("b64")).expect("claims");
        assert!(claims.get("iat").is_none());
    }

    /// Probe: `expiresIn` string forms carry the option-validation row.
    #[tokio::test]
    async fn invalid_timespan_rides_the_option_row() {
        let fault = crypto()
            .sign(&json!({"a": 1}), "s", &Some(json!({"expiresIn": "bogus"})))
            .await
            .expect_err("rejects");

        assert_eq!(
            fault.to_row(),
            fault_rows::plain_error_row(
                "Error",
                "\"expiresIn\" should be a number of seconds or string representing a timespan eg: \"1d\", \"20h\", 60"
            )
        );
    }

    /// Probe: a non-HS256 algorithm request rides the sign.js secret row.
    #[tokio::test]
    async fn asymmetric_algorithm_requests_ride_the_secret_row() {
        let fault = crypto()
            .sign(&json!({"a": 1}), "s", &Some(json!({"algorithm": "RS256"})))
            .await
            .expect_err("rejects");
        let row = fault.to_row();
        assert_eq!(
            row["message"],
            json!("secretOrPrivateKey must be an asymmetric key when using RS256")
        );
    }

    /// Probe rows: wrong secret → `invalid signature`; malformed token →
    /// `invalid token`; the algorithms gate → `invalid algorithm`.
    #[tokio::test]
    async fn verify_fault_rows() {
        let token = crypto()
            .sign(&json!({"a": 1}), "s", &None)
            .await
            .expect("signs");

        let fault = crypto()
            .verify(&token, "wrong", &None)
            .await
            .expect_err("rejects");
        let row = fault.to_row();
        assert_eq!(row["name"], json!("JsonWebTokenError"));
        assert_eq!(row["message"], json!("invalid signature"));

        let fault = crypto()
            .verify("a.b.c", "s", &None)
            .await
            .expect_err("rejects");
        let row = fault.to_row();
        assert_eq!(row["message"], json!("invalid token"));

        let fault = crypto()
            .verify(&token, "s", &Some(json!({"algorithms": ["RS256"]})))
            .await
            .expect_err("rejects");
        let row = fault.to_row();
        assert_eq!(row["message"], json!("invalid algorithm"));
    }

    /// Probe: the audience check + its row text.
    #[tokio::test]
    async fn audience_check_rows_and_matches() {
        let token = crypto()
            .sign(&json!({"aud": "you"}), "s", &None)
            .await
            .expect("signs");

        let fault = crypto()
            .verify(&token, "s", &Some(json!({"audience": "other"})))
            .await
            .expect_err("rejects");
        let row = fault.to_row();
        assert_eq!(
            row["message"],
            json!("jwt audience invalid. expected: other")
        );

        crypto()
            .verify(&token, "s", &Some(json!({"audience": "you"})))
            .await
            .expect("audience matches");

        // The list form intersects (the library's value normalization).
        let list_token = crypto()
            .sign(&json!({"aud": ["x", "y"]}), "s", &None)
            .await
            .expect("signs");
        crypto()
            .verify(&list_token, "s", &Some(json!({"audience": ["y", "z"]})))
            .await
            .expect("array audience intersects");
    }

    /// Probe: decode + the complete envelope (the signature TEXT).
    #[tokio::test]
    async fn decode_rides_the_segment_shape() {
        let token = crypto()
            .sign(&json!({"role": "r"}), "s", &None)
            .await
            .expect("signs");

        let payload = crypto().decode(&token, &None).await.expect("decodes");
        assert_eq!(payload["role"], json!("r"));

        let parts: Vec<&str> = token.split('.').collect();
        let complete = crypto()
            .decode(&token, &Some(json!({"complete": true})))
            .await
            .expect("decodes");
        assert_eq!(
            complete,
            serde_json::json!({
                "header": {"alg": "HS256", "typ": "JWT"},
                "payload": payload,
                "signature": parts[2],
            })
        );
    }

    /// The op layer: the fork's undefined gates + the trailing operation row.
    #[tokio::test]
    async fn op_gates_ride_the_fork_texts() {
        let operation = JsonWebTokenOperation::new(Arc::new(Hs256Crypto));

        let fault = operation
            .execute(
                json!({"operation": "sign", "payload": null}),
                &Map::new(),
                &crate::engine::OperationContext::default(),
            )
            .await
            .expect_err("rejects");
        let OperationError::Fault { data, .. } = fault else {
            panic!("a fault");
        };
        assert_eq!(
            data,
            fault_rows::plain_error_row("Error", "Undefined JSON Web Token payload")
        );

        let fault = operation
            .execute(
                json!({"operation": "sign", "payload": {"a": 1}, "secret": ""}),
                &Map::new(),
                &crate::engine::OperationContext::default(),
            )
            .await
            .expect_err("rejects");
        let OperationError::Fault { data, .. } = fault else {
            panic!("a fault");
        };
        assert_eq!(
            data,
            fault_rows::plain_error_row("Error", "Undefined JSON Web Token secret")
        );

        let fault = operation
            .execute(
                json!({"operation": "verify", "token": null, "secret": "s"}),
                &Map::new(),
                &crate::engine::OperationContext::default(),
            )
            .await
            .expect_err("rejects");
        let OperationError::Fault { data, .. } = fault else {
            panic!("a fault");
        };
        assert_eq!(
            data,
            fault_rows::plain_error_row("Error", "Undefined JSON Web Token token")
        );

        let fault = operation
            .execute(
                json!({"operation": 5}),
                &Map::new(),
                &crate::engine::OperationContext::default(),
            )
            .await
            .expect_err("rejects");
        let OperationError::Fault { data, .. } = fault else {
            panic!("a fault");
        };
        assert_eq!(
            data,
            fault_rows::plain_error_row("Error", "Undefined \"Operation\" for JSON Web Token")
        );
    }

    /// The op's optionToString secrets (an object secret stringifies, an
    /// absent one renders the `undefined` text) and the sign round-trip.
    #[tokio::test]
    async fn option_to_string_secrets_and_round_trip() {
        let operation = JsonWebTokenOperation::new(Arc::new(Hs256Crypto));

        let token = operation
            .execute(
                json!({
                    "operation": "sign",
                    "payload": {"a": 1},
                    "secret": {"derived": "secret"},
                }),
                &Map::new(),
                &crate::engine::OperationContext::default(),
            )
            .await
            .expect("signs");
        let Json::String(token) = token else {
            panic!("a string")
        };

        let verified = operation
            .execute(
                json!({
                    "operation": "verify",
                    "token": token,
                    "secret": {"derived": "secret"},
                }),
                &Map::new(),
                &crate::engine::OperationContext::default(),
            )
            .await
            .expect("verifies");
        assert_eq!(verified["a"], json!(1));
    }
}
