//! The ai-* ops (`ai-text`, `ai-image`) — fork `api/src/operations/ai-*`,
//! with the PROVIDER SEAMS pinned as explicit fail-loud interfaces. No fake
//! providers: the call surface the fork hands to the `ai` SDK
//! (`generateText` / `generateImage`) returns the typed
//! [`AiSeamError::Unconfigured`] here, and the op surfaces OUR ledgered
//! bytes — the fork-side provider parity (real model calls) can't be
//! reached yet.
//!
//! Everything BEFORE the provider call is fork-verified where the fork byte
//! exists:
//!
//! * `assertAIEnabled` — the fork's AI-off bytes are FULLY reachable
//!   parity: a server with AI_ENABLED off (the fork's default posture)
//!   refuses every flow ai op with the exact `ServiceUnavailableError` row
//!   (`ai/flow-operations/utils.ts`);
//! * `parseModelKey` — the `provider:model-id` split with the fork's exact
//!   `InvalidPayloadError` reasons;
//! * `readPrompt` — string prompts pass, null rides the empty prompt,
//!   everything else rides `JSON.stringify`, blank prompts reject with
//!   `"prompt" is required`;
//! * the image count clamp (`ai-image`) — the fork's
//!   min/max/floor/Number-coercion chain (proptest-pinned at the boundary
//!   by `tests/ai_ops.rs`);
//! * the `output: 'object'` schema gate — the fork's pre-provider
//!   rejection rows.
//!
//! The provider-ward surfaces (AI settings reads, reference/file reads,
//! folder persistence, telemetry, the reply schema checker) ride the same
//! fail-loud seam posture — each is a divergence-ledger row in
//! `CONTRACT.toml [ai.divergences]`, never a fake provider.

use serde_json::{Map, Value as Json};
use std::sync::Arc;

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use crate::error::OperationError;

use super::{fault_rows, utils, utils_lite};

/// The provider type set the fork's model keys name — `parseModelKey`'s
/// `isProviderType` gate (the fork's `@directus/ai` provider ids).
pub const PROVIDER_TYPES: [&str; 3] = ["openai", "anthropic", "google"];

/// The image-capable provider set (`isImageProviderType`): the fork's
/// message bytes name all of them
/// (`Image generation supports OpenAI, Google, and OpenRouter models`).
pub const IMAGE_PROVIDER_TYPES: [&str; 3] = ["openai", "google", "openrouter"];

/// The typed provider-seam rejection: no provider is wired in, and the
/// rung ships none by choice — the fork-side parity (a REAL model call)
/// can't be reached yet; the op's surface of this error is OUR ledgered
/// row ([`CONTRACT.toml [ai.divergences] ai_provider_unconfigured`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiSeamError {
    /// The provider face this op needs carries no implementation.
    Unconfigured,
}

impl std::fmt::Display for AiSeamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unconfigured => f.write_str(
                "the AI provider seam carries no implementation (fork-side provider parity unreachable)",
            ),
        }
    }
}

impl std::error::Error for AiSeamError {}

/// The `ai-text` request the resolved options carry to the provider seam
/// (the fork's `generateText` argument projection; files stay the raw
/// option values — the fork reads them through AssetsService inside the
/// flow handler, and that read cannot be faked).
#[derive(Debug, Clone, PartialEq)]
pub struct AiTextRequest {
    /// The provider id (the model key's head).
    pub provider: String,
    /// The model id (the model key's tail).
    pub model: String,
    /// The `model` option verbatim (the fork's reply echoes it).
    pub model_option: String,
    /// The `system` option, when carried.
    pub system: Option<String>,
    /// The `readPrompt` result.
    pub prompt: String,
    /// The output shape: text (the default) or the object output with the
    /// RAW schema option (the fork's schema-normalization layer is its own
    /// divergence row).
    pub output: AiOutput,
    /// The `maxOutputTokens` option when a positive JS integer.
    pub max_output_tokens: Option<f64>,
    /// The `files` option verbatim when truthy.
    pub files: Option<Json>,
}

/// The ai-text output shape.
#[derive(Debug, Clone, PartialEq)]
pub enum AiOutput {
    /// The default text output.
    Text,
    /// `output: 'object'` with the schema option verbatim.
    Object(Json),
}

/// The provider's `generateText` reply (the fork projects
/// `{text, model, usage, finishReason, warnings}`).
#[derive(Debug, Clone, PartialEq)]
pub struct AiTextReply {
    /// The reply text.
    pub text: String,
    /// `usage.inputTokens`.
    pub input_tokens: u64,
    /// `usage.outputTokens`.
    pub output_tokens: u64,
    /// `usage.totalTokens`.
    pub total_tokens: u64,
    /// The finish-reason string (`stop`, `length`, ...).
    pub finish_reason: String,
}

/// The `ai-text` provider seam — the fork's `generateText` face. The only
/// shipped implementation is the unconfigured one: a REAL provider call is
/// the divergence the ledgers record, so the seam rejects typed.
#[async_trait::async_trait]
pub trait AiLanguageProvider: Send + Sync {
    /// The model call.
    ///
    /// # Errors
    /// [`AiSeamError::Unconfigured`] — the fail-loud posture; never mapped
    /// to fork bytes.
    async fn generate_text(&self, request: AiTextRequest) -> Result<AiTextReply, AiSeamError>;
}

/// The unconfigured provider — the fail-loud default.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnconfiguredProviders;

#[async_trait::async_trait]
impl AiLanguageProvider for UnconfiguredProviders {
    async fn generate_text(&self, _request: AiTextRequest) -> Result<AiTextReply, AiSeamError> {
        Err(AiSeamError::Unconfigured)
    }
}

/// The `ai-image` request (the fork's `generateImage` projection,
/// references verbatim behind the seam).
#[derive(Debug, Clone, PartialEq)]
pub struct AiImageRequest {
    /// The provider id (image-capability checked before the seam).
    pub provider: String,
    /// The model id.
    pub model: String,
    /// The `model` option verbatim.
    pub model_option: String,
    /// The prompt text.
    pub prompt: String,
    /// The requested image count (fork clamp [1, 4]).
    pub count: u8,
    /// The `referenceImages` option verbatim when truthy.
    pub reference_images: Option<Json>,
    /// The `aspectRatio` option verbatim when truthy.
    pub aspect_ratio: Option<Json>,
    /// The `quality` option verbatim when truthy.
    pub quality: Option<Json>,
    /// The `transparent` option as a JS truth.
    pub transparent: bool,
}

/// The provider's `generateImage` reply (the fork projects
/// `{files, model, warnings}`).
#[derive(Debug, Clone, PartialEq)]
pub struct AiImageReply {
    /// The persisted file ids (the fork's `filesService.uploadOne` keys).
    pub files: Vec<Json>,
    /// The warnings the call surfaced.
    pub warnings: Vec<Json>,
}

/// The `ai-image` provider seam — the fork's `generateImage` face (the
/// fail-loud posture; no fake providers).
#[async_trait::async_trait]
pub trait AiImageProvider: Send + Sync {
    /// The image call.
    ///
    /// # Errors
    /// [`AiSeamError::Unconfigured`] — the fail-loud posture.
    async fn generate_image(&self, request: AiImageRequest) -> Result<AiImageReply, AiSeamError>;
}

#[async_trait::async_trait]
impl AiImageProvider for UnconfiguredProviders {
    async fn generate_image(&self, _request: AiImageRequest) -> Result<AiImageReply, AiSeamError> {
        Err(AiSeamError::Unconfigured)
    }
}

// ── shared pre-provider validation (fork-exact byte rows) ────────────────────

/// `assertAIEnabled` — the fork's AI-off refusal as the FULLY-reachable
/// parity row (`ServiceUnavailableError {service 'ai', reason 'AI is
/// turned off on this server (AI_ENABLED is false)'}`).
pub fn ai_disabled_row() -> Json {
    fault_rows::service_unavailable_row(
        "ai",
        "AI is turned off on this server (AI_ENABLED is false)",
    )
}

/// `parseModelKey` — the `provider:model-id` split with the fork's exact
/// rejection rows (`"model" must look like "provider:model-id"` / the
/// model-id regex + `'..'` guard).
pub fn parse_model_key(key: Option<&Json>) -> Result<(String, String), OperationError> {
    // fork: `(key ?? '').split(':')` — the REST joins back (model ids may
    // carry colons themselves).
    let text = match key {
        Some(Json::String(text)) => text.clone(),
        Some(other) => utils::js_string(other),
        None => String::new(),
    };

    let mut parts = text.split(':');
    let provider = parts.next().unwrap_or_default().to_owned();
    let model = parts.collect::<Vec<_>>().join(":");

    if !PROVIDER_TYPES.contains(&provider.as_str()) || model.is_empty() {
        return Err(fault_rows::invalid_payload_fault(
            "\"model\" must look like \"provider:model-id\"",
        ));
    }

    if !model_id_valid(&model) || model.contains("..") {
        return Err(fault_rows::invalid_payload_fault(format!(
            "\"{model}\" isn't a valid model id"
        )));
    }

    Ok((provider, model))
}

/// The fork's `MODEL_ID = /^[\w.\-:/@]+$/` (JS `\w` = ASCII word chars) —
/// plus the `'..'`-free guard the op applies.
fn model_id_valid(model: &str) -> bool {
    !model.is_empty()
        && model.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '_' | '.' | '-' | ':' | '/' | '@')
        })
}

/// `readPrompt` — the fork's text resolution: string → itself, null →
/// `''`, else `JSON.stringify(prompt)`; a blank result rejects.
pub fn read_prompt(prompt: Option<&Json>) -> Result<String, OperationError> {
    let text = match prompt {
        Some(Json::String(text)) => text.clone(),
        Some(other @ (Json::Array(_) | Json::Object(_) | Json::Bool(_) | Json::Number(_))) => {
            serde_json::to_string(other).unwrap_or_default()
        }
        _ => String::new(),
    };

    if utils_lite::is_blank(&text) {
        return Err(fault_rows::invalid_payload_fault("\"prompt\" is required"));
    }

    Ok(text)
}

/// The `output: 'object'` schema gate (the fork's `getOutputSchema` typed
/// rejections; the deeper `addAdditionalPropertiesToJsonSchema` +
/// `requireEveryKey` normalization layer is a ledgered seam). The fork
/// catches its own `optionToObject` throw here: an invalid-JSON schema
/// option rides the `"schema" isn't valid JSON` row (probe/source-verified).
pub fn output_schema_gate(options: &Json) -> Result<AiOutput, OperationError> {
    if options.get("output").and_then(Json::as_str) != Some("object") {
        return Ok(AiOutput::Text);
    }

    // fork: `schema = options.schema ? optionToObject(options.schema) : null`
    // inside the try/catch — only a TRUTHY option parses.
    let schema = match options.get("schema") {
        Some(value) if utils::is_truthy(value) => {
            match utils_lite::option_object_throwing(Some(value)) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Err(fault_rows::invalid_payload_fault(
                        "\"schema\" isn't valid JSON",
                    ));
                }
            }
        }
        _ => Json::Null,
    };

    let schema_is_object_type = schema
        .as_object()
        .is_some_and(|fields| fields.get("type").and_then(Json::as_str) == Some("object"));

    if !schema_is_object_type {
        return Err(fault_rows::invalid_payload_fault(
            "\"schema\" must be a JSON Schema for an object",
        ));
    }

    let _ = &schema;

    let properties_empty = schema
        .get("properties")
        .and_then(Json::as_object)
        .is_none_or(|properties| properties.is_empty());

    if properties_empty {
        return Err(fault_rows::invalid_payload_fault(
            "Add at least one output field",
        ));
    }

    if schema_has_proto_output_field(&schema) {
        return Err(fault_rows::invalid_payload_fault(
            "\"__proto__\" can't be an output field name",
        ));
    }

    Ok(AiOutput::Object(schema))
}

/// The `__proto__` output-field refusal — any properties-level key (the
/// fork only inspects the top-level properties map).
fn schema_has_proto_output_field(schema: &Json) -> bool {
    schema
        .get("properties")
        .and_then(Json::as_object)
        .is_some_and(|properties| properties.contains_key("__proto__"))
}

/// JS `Number(value)` over chain JSON — the fork's coercion the count
/// clamp rides (probe-parity subset).
pub fn js_number(value: &Json) -> f64 {
    match value {
        Json::Number(number) => number.as_f64().unwrap_or(f64::NAN),
        Json::Bool(true) => 1.0,
        Json::Bool(false) | Json::Null => 0.0,
        Json::String(text) => string_number(text),
        Json::Array(items) => match items.as_slice() {
            [] => 0.0,
            [single] => string_number(&utils::js_string(single)),
            _ => f64::NAN,
        },
        Json::Object(_) => f64::NAN,
    }
}

/// JS `Number(text)`: trimmed, optional sign, decimal/exponent, hex `0x`
/// prefix, `Infinity` — the shapes an option can carry (`NaN` otherwise).
fn string_number(text: &str) -> f64 {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 0.0;
    }

    let (negate, digits) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };

    let magnitude = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
            .map(|number| number as f64)
            .unwrap_or(f64::NAN)
    } else if digits == "Infinity" {
        f64::INFINITY
    } else {
        digits.parse::<f64>().unwrap_or(f64::NAN)
    };

    if magnitude.is_nan() && !digits.is_empty() {
        return f64::NAN;
    }

    if negate { -magnitude } else { magnitude }
}

/// The ai-image count clamp (fork:
/// `Math.min(Math.max(Math.floor(Number(n)) || 1, 1), MAX_IMAGES)` with
/// MAX_IMAGES 4) — `Number`-coercion parity over the chain JSON, with the
/// `|| 1` catching both ZERO and NaN (both JS-falsy), and the clamp
/// ceiling the fork's `MAX_IMAGES = 4`.
pub fn clamp_image_count(value: Option<&Json>) -> u8 {
    let coerced = value.map(js_number).unwrap_or(f64::NAN);
    let floored = if coerced.is_nan() {
        f64::NEG_INFINITY
    } else {
        coerced.floor()
    };

    // fork `|| 1`: zero and NaN (JS-falsy) ride 1. NaN never survives the
    // coerce above (NEG_INFINITY means "coerced NaN" here).
    let or_one = if floored == 0.0 || floored == f64::NEG_INFINITY {
        1.0
    } else {
        floored
    };

    let floor = if or_one < 1.0 { 1.0 } else { or_one };
    let ceiling = if floor > 4.0 { 4.0 } else { floor };

    if ceiling.is_nan() {
        return 1;
    }

    ceiling as u8
}

// ── the ops ──────────────────────────────────────────────────────────────────

/// `ai-text` — fork `api/src/operations/ai-text/index.ts` up to the
/// provider call; the call itself rides the fail-loud provider seam.
pub struct AiTextOperation {
    /// The language-provider seam.
    pub providers: Arc<dyn AiLanguageProvider>,
    /// The AI_ENABLED reading (the fork's `assertAIEnabled` gate).
    pub ai_enabled: bool,
}

impl AiTextOperation {
    /// Builds the op over the provider seam + the enabled flag.
    pub fn new(providers: Arc<dyn AiLanguageProvider>, ai_enabled: bool) -> Self {
        Self {
            providers,
            ai_enabled,
        }
    }
}

#[async_trait::async_trait]
impl FlowOperation for AiTextOperation {
    fn op_type(&self) -> &'static str {
        "ai-text"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        // fork: assertAIEnabled() runs FIRST.
        if !self.ai_enabled {
            return Err(fault_rows::fault_row("ai_disabled", ai_disabled_row()));
        }

        let (provider, model) = parse_model_key(options.get("model"))?;
        let prompt = read_prompt(options.get("prompt"))?;
        let output = output_schema_gate(&options)?;

        // maxOutputTokens: `Number.isInteger(Number(max))` && > 0 — the
        // fork's integer gate over JS Number.
        let max_output_tokens = options.get("maxOutputTokens").map(js_number);
        let max_output_tokens = max_output_tokens
            .filter(|number| number.is_finite() && number.fract() == 0.0 && *number > 0.0);

        let model_option = utils::js_string(options.get("model").unwrap_or(&Json::Null));
        let request = AiTextRequest {
            provider: provider.clone(),
            model,
            model_option: model_option.clone(),
            system: options
                .get("system")
                .and_then(|value| utils_lite::js_text(Some(value))),
            prompt,
            output,
            max_output_tokens,
            files: options
                .get("files")
                .filter(|files| utils::is_truthy(files))
                .cloned(),
        };

        // The provider call — the fork's generateText face. Unwired → OUR
        // ledgered bytes (the fork would call a REAL provider here).
        match self.providers.generate_text(request).await {
            Ok(reply) => {
                // A blank reply rejects with the fork's byte row (the op's
                // own post-reply gate; reasoning counts against the limit).
                if utils_lite::is_blank(&reply.text) {
                    return Err(fault_rows::invalid_payload_fault(format!(
                        "The model returned an empty reply (finish reason \"{}\")",
                        reply.finish_reason
                    )));
                }

                let mut row = Map::new();
                row.insert("text".to_owned(), Json::String(reply.text.clone()));
                row.insert("model".to_owned(), Json::String(model_option.clone()));
                row.insert(
                    "usage".to_owned(),
                    Json::Object(
                        [
                            (
                                "inputTokens".to_owned(),
                                Json::Number(reply.input_tokens.into()),
                            ),
                            (
                                "outputTokens".to_owned(),
                                Json::Number(reply.output_tokens.into()),
                            ),
                            (
                                "totalTokens".to_owned(),
                                Json::Number(reply.total_tokens.into()),
                            ),
                        ]
                        .into_iter()
                        .collect(),
                    ),
                );
                row.insert(
                    "finishReason".to_owned(),
                    Json::String(reply.finish_reason.clone()),
                );
                row.insert("warnings".to_owned(), Json::Array(Vec::new()));
                Ok(Json::Object(row))
            }
            Err(AiSeamError::Unconfigured) => Err(unconfigured_row()),
        }
    }
}

/// The `Unconfigured` seam rejection's surface — OUR row (never the fork's:
/// a fork with AI_ENABLED on reaches a REAL provider call here). Ledger row
/// `ai_provider_unconfigured`.
fn unconfigured_row() -> OperationError {
    fault_rows::fault_row(
        "ai_seam_unconfigured",
        fault_rows::service_unavailable_row("ai", "No AI provider is wired into this rung"),
    )
}

/// `ai-image` — fork `api/src/operations/ai-image/index.ts` up to the
/// provider call; the call itself rides the fail-loud provider seam.
pub struct AiImageOperation {
    /// The image-provider seam.
    pub providers: Arc<dyn AiImageProvider>,
    /// The AI_ENABLED reading (the fork's `assertAIEnabled` gate).
    pub ai_enabled: bool,
}

impl AiImageOperation {
    /// Builds the op over the provider seam + the enabled flag.
    pub fn new(providers: Arc<dyn AiImageProvider>, ai_enabled: bool) -> Self {
        Self {
            providers,
            ai_enabled,
        }
    }
}

#[async_trait::async_trait]
impl FlowOperation for AiImageOperation {
    fn op_type(&self) -> &'static str {
        "ai-image"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        // fork: assertAIEnabled() runs FIRST.
        if !self.ai_enabled {
            return Err(fault_rows::fault_row("ai_disabled", ai_disabled_row()));
        }

        let (provider, model) = parse_model_key(options.get("model"))?;

        if !IMAGE_PROVIDER_TYPES.contains(&provider.as_str()) {
            return Err(fault_rows::invalid_payload_fault(
                "Image generation supports OpenAI, Google, and OpenRouter models",
            ));
        }

        let prompt = read_prompt(options.get("prompt"))?;

        let model_option = utils::js_string(options.get("model").unwrap_or(&Json::Null));
        let request = AiImageRequest {
            provider,
            model,
            model_option: model_option.clone(),
            prompt,
            count: clamp_image_count(options.get("count")),
            reference_images: options
                .get("referenceImages")
                .filter(|value| utils::is_truthy(value))
                .cloned(),
            aspect_ratio: options
                .get("aspectRatio")
                .filter(|value| utils::is_truthy(value))
                .cloned(),
            quality: options
                .get("quality")
                .filter(|value| utils::is_truthy(value))
                .cloned(),
            transparent: options.get("transparent").is_some_and(utils::is_truthy),
        };

        // The provider call — the fork's generateImage face. Unwired → OUR
        // ledgered bytes.
        match self.providers.generate_image(request).await {
            Ok(reply) => {
                let mut row = Map::new();
                row.insert("files".to_owned(), Json::Array(reply.files));
                row.insert("model".to_owned(), Json::String(model_option.clone()));
                row.insert("warnings".to_owned(), Json::Array(reply.warnings));
                Ok(Json::Object(row))
            }
            Err(AiSeamError::Unconfigured) => Err(unconfigured_row()),
        }
    }
}
