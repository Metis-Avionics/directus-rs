//! The JS ↔ `serde_json` boundary for the exec op.
//!
//! Two directions, both fork-parity:
//!
//! **Into JS** (keyed data → the script's `data` argument): `serde_json::Value`
//! has no functions/undefined, so the fork's `sieveFunctions(serializeErrors(..))`
//! pre-pass is structurally a no-op — errors already cross as `{name, message,
//! extensions}` JSON (the reject classification in [`crate::error`]).
//!
//! **Out of JS** (result → keyed data): the fork runs `JSON.stringify(result)`
//! FIRST as a validation step (api/src/flows.ts:604 — throws on circular refs
//! and BigInt, carrying the engine's own bytes), and THEN deepMaps the original
//! value replacing `undefined` with `null` (flows.ts:608-609). We mirror both
//! steps: the stringify call happens in-context in [`crate::exec`]; this module
//! does the deepMap-shape walk:
//!
//! * `undefined` → `null` (fork deepMap),
//! * function-valued properties → `null` (fork stringify-validation DROPS them
//!   yet deepMap leaves the function in keyedData — a fork quirk; nulling keeps
//!   the chain uniformly JSON, wire bytes identical; ledgered improvement in
//!   CONTRACT [exec.divergences] `stringify_guards`),
//! * NaN/±Infinity → `null` (fork stringify renders them `null`, deepMap keeps
//!   the float; same treatment),
//! * BigInt → typed rejection (backstop: the in-context stringify already
//!   rejects BigInt with native bytes,
//!   CONTRACT [exec.divergences] `bigint_reject`),
//! * depth beyond [`MARSHAL_MAX_DEPTH`] → typed guard
//!   (CONTRACT [exec.divergences] `depth_guard`).

use rquickjs::{Array, Ctx, Filter, Function, Object, Type, Value};
use serde_json::{Map, Number, Value as Json};

/// Nesting cap of the out-of-JS marshal walk: a pure Rust-side backstop —
/// the REAL depth guard is the fork-parity in-context `JSON.stringify`
/// validation, which fails on the quickjs stack first with native bytes
/// (exactly where the fork fails on the V8 stack). The backstop only binds
/// if a structure slips past stringify but still walks too deep. See CONTRACT
/// [exec.divergences] `depth_guard`.
pub const MARSHAL_MAX_DEPTH: usize = 4096;

/// The fork's deepMap-parity walk: JSON-like values map 1:1, engine-only
/// values fold per the ledger rows above.
pub fn js_to_json(ctx: &Ctx<'_>, value: &Value<'_>) -> Result<Json, WalkErr> {
    walk(ctx, value, 0)
}

/// Why the marshal walk can fail (typed, so the exec layer can map it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkErr {
    /// Nesting exceeded [`MARSHAL_MAX_DEPTH`].
    Depth,
    /// The value itself is not JSON surface (BigInt backstop) or a Rust-side
    /// value read failed (quickjs error folded here — never a chain fault).
    NotJson,
}

impl From<rquickjs::Error> for WalkErr {
    fn from(_: rquickjs::Error) -> Self {
        Self::NotJson
    }
}

fn walk(_ctx: &Ctx<'_>, value: &Value<'_>, depth: usize) -> Result<Json, WalkErr> {
    if depth > MARSHAL_MAX_DEPTH {
        return Err(WalkErr::Depth);
    }

    match value.type_of() {
        Type::Undefined | Type::Null | Type::Uninitialized => Ok(Json::Null),
        Type::Bool => Ok(Json::Bool(value.as_bool().expect("type checked"))),
        Type::Int => Ok(Json::Number(Number::from(
            value.as_int().expect("type checked"),
        ))),
        Type::Float => {
            let n = value.as_number().expect("type checked");
            if !n.is_finite() {
                // stringify_guards row: non-finite floats serialize as null.
                Ok(Json::Null)
            } else if n.fract() == 0.0
                && (i64::MIN as f64..=i64::MAX as f64).contains(&n)
                && n as i64 as f64 == n
            {
                // Integral doubles normalize to JSON integers: the fork's
                // stringify prints integral doubles WITHOUT a .0 suffix
                // ('-2147483649'), so the wire byte is the integer form —
                // and serde_json Number variants never cross-compare.
                Ok(Json::Number(Number::from(n as i64)))
            } else {
                Ok(Number::from_f64(n).map(Json::Number).unwrap_or(Json::Null))
            }
        }
        Type::String => {
            let s = value.as_string().expect("type checked").to_string()?;
            Ok(Json::String(s))
        }
        // Functions/symbols fold to null (stringify_guards row).
        Type::Function | Type::Constructor | Type::Symbol => Ok(Json::Null),
        Type::BigInt => Err(WalkErr::NotJson),
        Type::Object | Type::Exception | Type::Proxy | Type::Unknown => {
            // Plain objects walk their enumerable own properties in
            // insertion order (quickjs preserves it; serde_json is
            // workspace-configured with preserve_order to match).
            let obj = Object::from_value(value.clone()).map_err(|_| WalkErr::NotJson)?;
            let mut map = Map::new();
            for prop in obj.own_props::<String, Value>(Filter::default()) {
                // Getters cannot throw here: the in-context stringify
                // validation ran first (fork order); a second-call drift is
                // skipped defensively. CHILD walk errors (depth, non-JSON)
                // propagate — the typed guards must bind.
                let (k, v) = match prop {
                    Ok(kv) => kv,
                    Err(_) => continue,
                };
                map.insert(k, walk(_ctx, &v, depth + 1)?);
            }
            Ok(Json::Object(map))
        }
        Type::Array => {
            let arr = Array::from_value(value.clone()).expect("type checked");
            let mut items = Vec::with_capacity(arr.len());
            for i in 0..arr.len() {
                let v: Value = arr.get(i)?;
                items.push(walk(_ctx, &v, depth + 1)?);
            }
            Ok(Json::Array(items))
        }
        // A promise result value that is still a promise is not JSON surface;
        // the fork's stringify renders `{}` (no enumerable own props) and its
        // deepMap keeps the object — same wire shape via the empty-object walk
        // would need the object form, so fold to `{}` explicitly here.
        Type::Promise | Type::Module => Ok(Json::Object(Map::new())),
    }
}

/// JSON → JS for the keyed-data input. `serde_json::Value` is function-free
/// by construction, so this is the structural no-op of the fork's
/// sieve/serialize pre-pass.
pub fn json_to_js<'js>(ctx: &Ctx<'js>, value: &Json) -> rquickjs::Result<Value<'js>> {
    let res = match value {
        Json::Null => Value::new_null(ctx.clone()),
        Json::Bool(b) => Value::new_bool(ctx.clone(), *b),
        Json::Number(n) => {
            if let Some(i) = n.as_i64().and_then(|i| i32::try_from(i).ok()) {
                Value::new_int(ctx.clone(), i)
            } else {
                Value::new_float(ctx.clone(), n.as_f64().expect("json numbers are finite"))
            }
        }
        Json::String(s) => rquickjs::String::from_str(ctx.clone(), s)?.into_value(),
        Json::Array(items) => {
            let arr = Array::new(ctx.clone())?;
            for (i, item) in items.iter().enumerate() {
                arr.set(i, json_to_js(ctx, item)?)?;
            }
            arr.into_value()
        }
        Json::Object(entries) => {
            let obj = Object::new(ctx.clone())?;
            for (k, v) in entries {
                obj.set(k.as_str(), json_to_js(ctx, v)?)?;
            }
            obj.into_value()
        }
    };
    Ok(res)
}

/// Fork `unpackArgs` mirror: one argument logs bare, several log as an array
/// (api/src/operations/exec/index.ts:19-21).
pub fn unpack_log_args(args: Vec<Json>) -> Json {
    if args.len() == 1 {
        args.into_iter().next().expect("len checked")
    } else {
        Json::Array(args)
    }
}

/// Marshals the `console` callback arguments (rquickjs `Rest<Value>`) to
/// JSON for the log sink. Console calls never reject the script: depth
/// failures collapse to a printable marker (the fork logs whatever the
/// engine hands it).
pub fn console_args_to_json(ctx: &Ctx<'_>, args: &[Value<'_>]) -> Vec<Json> {
    let mut out = Vec::with_capacity(args.len());
    for value in args {
        match walk(ctx, value, 0) {
            Ok(json) => out.push(json),
            Err(_) => out.push(Json::String("<unprintable>".into())),
        }
    }
    out
}

/// The safe callable check: `None` when the export is not a function.
pub fn as_function<'js>(value: &Value<'js>) -> Option<Function<'js>> {
    Function::from_value(value.clone()).ok()
}
