//! Webhook signature/token verification shared by both adapters, plus the
//! normalized payload event mapping.
//!
//! Fork surface: `verifyAndParseWebhook(rawBody, headers, webhookSecret)` with
//! a `Record<string, string | string[] | undefined>` header record
//! (`api/src/deployment/deployment.ts:175`). The typed header record exists so
//! duplicate-header behavior is explicit (deviation D4 — the fork's
//! `typeof token !== 'string'` rejects arrays; ours reject multiple values).

use subtle::ConstantTimeEq;

use crate::types::WebhookEventType;

/// A captured header record (`name → values`, order preserved).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookHeaders {
    values: Vec<(String, Vec<String>)>,
}

impl WebhookHeaders {
    /// Build from captured pairs (a repeated name folds into one entry).
    #[must_use]
    pub fn from_pairs(pairs: &[(String, String)]) -> Self {
        let mut values: Vec<(String, Vec<String>)> = Vec::with_capacity(pairs.len());
        for (name, value) in pairs {
            let entry = values
                .iter_mut()
                .find(|(n, _)| n.eq_ignore_ascii_case(name));
            if let Some((_, vs)) = entry {
                vs.push(value.clone());
            } else {
                values.push((name.clone(), vec![value.clone()]));
            }
        }
        Self { values }
    }

    /// Single-valued header lookup (case-insensitive). Returns `None` when the
    /// header is absent OR carries multiple values — the array case the fork
    /// rejects by type (`typeof token !== 'string'`).
    #[must_use]
    pub fn unique(&self, name: &str) -> Option<&str> {
        let (_, values) = self
            .values
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))?;
        if values.len() > 1 {
            return None;
        }
        values.first().map(String::as_str)
    }
}

/// Timing-safe byte compare (fork `timingSafeEqual` — both drivers
/// length-check first, then constant-time compare).
pub(crate) fn safe_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// The four webhook event types both providers register, in the fork's list
/// order ([`WebhookEventType`]).
pub(crate) const WEBHOOK_EVENT_TYPES: [WebhookEventType; 4] = [
    WebhookEventType::Created,
    WebhookEventType::Succeeded,
    WebhookEventType::Error,
    WebhookEventType::Canceled,
];
