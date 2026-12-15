//! The `notification` op (fork `api/src/operations/notification/index.ts`) —
//! the directus_notifications insert riding the DataAccess SEAM.
//!
//! Fork handler shape (probe/source-verified):
//! * `permissions` picks the effective accountability — `$trigger` (or
//!   absent) keeps the run's accountability; `$full` sets null; `$public`
//!   and role-uuids build the role's accountability via
//!   `getAccountabilityForRole` (the permission-rung surface — those modes
//!   ride the NotImplemented VALVE here until the permissions rung lands,
//!   exactly like the M0 store posture);
//! * `message`/`collection`/`item` render through `optionToString` when
//!   truthy, else null;
//! * `recipient` rides `toArray` (comma-split strings; arrays pass; scalars
//!   wrap) and each recipient becomes one row
//!   `{recipient, sender, subject, message, collection, item}` — the
//!   `sender` is the effective accountability's user;
//! * the rows insert through `NotificationsService.createMany` and the
//!   created keys RETURN — the resolve data is the created-id array.
//!
//! The insert seam ([`NotificationInsert`]) is the M0-honest DataAccess
//! shape: each row persists under a minted record id
//! (`directus_notifications`), NotImplemented rides the VALVE (rung ladder),
//! and any other store error rejects (the fork's service-throw class).
//! The record-id mint is OUR side of the fork's server-generated uuid pks —
//! ledger row `notification_ids`.

use async_trait::async_trait;
use serde_json::{Map, Value as Json};
use std::sync::Arc;

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use directus_core::error::DirectusError;

use crate::error::OperationError;

use super::utils;

/// One notification row (the fork's payload shape).
#[derive(Debug, Clone, PartialEq)]
pub struct NotificationRow {
    /// The recipient user id (a raw JSON value — the fork's row carries the
    /// userId verbatim, `null` when the option was absent).
    pub recipient: Json,
    /// The sender user (effective accountability's user, else null).
    pub sender: Option<String>,
    /// The subject (raw option).
    pub subject: String,
    /// The message text (`optionToString` when truthy, else null).
    pub message: Option<String>,
    /// The collection (same render rule).
    pub collection: Option<String>,
    /// The item (same render rule).
    pub item: Option<String>,
}

impl NotificationRow {
    /// The stored payload (the fork's row shape, key order verbatim).
    pub fn to_json(&self) -> Json {
        let mut map = Map::new();
        map.insert("recipient".into(), self.recipient.clone());
        map.insert(
            "sender".into(),
            self.sender.clone().map(Json::String).unwrap_or(Json::Null),
        );
        map.insert("subject".into(), Json::String(self.subject.clone()));
        map.insert(
            "message".into(),
            self.message.clone().map(Json::String).unwrap_or(Json::Null),
        );
        map.insert(
            "collection".into(),
            self.collection
                .clone()
                .map(Json::String)
                .unwrap_or(Json::Null),
        );
        map.insert(
            "item".into(),
            self.item.clone().map(Json::String).unwrap_or(Json::Null),
        );
        Json::Object(map)
    }
}

/// The notification insert seam — the DataAccess-backed store contract.
#[async_trait]
pub trait NotificationInsert: Send + Sync {
    /// Insert the rows; the created ids return (fork `createMany` keys).
    ///
    /// # Errors
    /// [`DirectusError`] — NotImplemented rides the rung ladder at the
    /// caller; other failures are the store's own.
    async fn create_many(&self, rows: &[NotificationRow]) -> Result<Vec<String>, DirectusError>;
}

/// The DataAccess-backed insert: one minted record id per row,
/// `directus_notifications` records under the caller's accountability.
pub struct DataAccessNotifications {
    access: Arc<dyn directus_store::DataAccess + Send + Sync>,
    caller: directus_store::store_identity::Caller,
}

impl DataAccessNotifications {
    /// Binds the store seam + the caller accountability (the fork rides the
    /// effective accountability into the NotificationsService).
    pub fn new(
        access: Arc<dyn directus_store::DataAccess + Send + Sync>,
        accountability_json: String,
    ) -> Self {
        Self {
            access,
            caller: directus_store::store_identity::Caller {
                accountability_json,
            },
        }
    }
}

#[async_trait]
impl NotificationInsert for DataAccessNotifications {
    async fn create_many(&self, rows: &[NotificationRow]) -> Result<Vec<String>, DirectusError> {
        let mut ids = Vec::with_capacity(rows.len());
        for row in rows {
            let id = uuid::Uuid::new_v4().to_string();
            let payload = row.to_json();
            // The record payload is always JSON-representable (rows come
            // from typed options); an unrepresentable row is an engine fault.
            let Ok(payload_bytes) = serde_json::to_vec(&payload) else {
                return Err(DirectusError::Internal);
            };
            let record = directus_store::RecordRef::new("directus_notifications", &id);
            // DataAccess::persist is the SYNC trait (the store gates behind
            // it); the async seam wraps it for the op surface.
            self.access.persist(&self.caller, &record, &payload_bytes)?;
            ids.push(id);
        }
        Ok(ids)
    }
}

/// The unwired store (the M0 posture): every create rides NotImplemented —
/// the op routes the valve.
pub struct UnwiredNotifications;

#[async_trait]
impl NotificationInsert for UnwiredNotifications {
    async fn create_many(&self, _rows: &[NotificationRow]) -> Result<Vec<String>, DirectusError> {
        Err(DirectusError::NotImplemented)
    }
}

/// The `notification` op over an insert seam.
pub struct NotificationOperation {
    insert: Arc<dyn NotificationInsert>,
}

impl NotificationOperation {
    /// Builds the notification op over the insert seam.
    pub fn new(insert: Arc<dyn NotificationInsert>) -> Self {
        Self { insert }
    }
}

#[async_trait]
impl FlowOperation for NotificationOperation {
    fn op_type(&self) -> &'static str {
        "notification"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        context: &OperationContext,
    ) -> Result<Json, OperationError> {
        let permissions_raw = options.get("permissions");
        let permissions = permissions_raw.map(utils::js_string).unwrap_or_default();
        // The fork's accountability pick: `!permissions || permissions ===
        // '$trigger'` keeps the run's accountability; `$full` nulls it;
        // `$public`/role-uuids need the permission rung.
        let unset = matches!(permissions_raw, None | Some(Json::Null)) || permissions.is_empty();
        let effective_accountability: Option<&Json> = match (unset, permissions.as_str()) {
            (true, _) | (false, "$trigger") => context.accountability.as_ref(),
            (false, "$full") => None,
            (false, _) => {
                // getAccountabilityForRole — the permission-rung surface.
                // Until that rung lands this is the M0 valve posture: the
                // op routes LOUD at dispatch time (not a chain reject).
                return Err(OperationError::Valve(DirectusError::NotImplemented));
            }
        };
        let sender = effective_accountability
            .and_then(Json::as_object)
            .and_then(|fields| fields.get("user"))
            .and_then(Json::as_str)
            .map(str::to_string);
        let render = |key: &str| -> Option<String> {
            options
                .get(key)
                .filter(|value| utils::is_truthy(value))
                .map(|value| utils::option_to_string(Some(value)))
        };
        let subject = options
            .get("subject")
            .map(utils::js_string)
            .unwrap_or_default();
        let Some(recipient) = options.get("recipient") else {
            // fork: toArray(undefined) → [undefined] — the row's recipient
            // IS undefined (our row shape carries the null).
            let row = NotificationRow {
                recipient: Json::Null,
                sender,
                subject,
                message: render("message"),
                collection: render("collection"),
                item: render("item"),
            };
            return dispatch(self, &[row], context).await;
        };
        let rows: Vec<NotificationRow> = utils::to_array(recipient)
            .into_iter()
            .map(|value| NotificationRow {
                recipient: value.clone(),
                sender: sender.clone(),
                subject: subject.clone(),
                message: render("message"),
                collection: render("collection"),
                item: render("item"),
            })
            .collect();
        dispatch(self, &rows, context).await
    }
}

/// The createMany dispatch: NotImplemented → valve; other store failures →
/// the classified reject (fork: the service throw class).
async fn dispatch(
    operation: &NotificationOperation,
    rows: &[NotificationRow],
    _context: &OperationContext,
) -> Result<Json, OperationError> {
    match operation.insert.create_many(rows).await {
        Ok(ids) => Ok(Json::Array(ids.into_iter().map(Json::String).collect())),
        Err(DirectusError::NotImplemented) => {
            Err(OperationError::Valve(DirectusError::NotImplemented))
        }
        Err(other) => {
            let reason = other.to_string();
            Err(OperationError::Fault {
                kind: "store".to_string(),
                message: reason.clone(),
                data: crate::error::error_row("Error", &reason),
            })
        }
    }
}
