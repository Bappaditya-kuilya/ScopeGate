//! Wire models for the gateway's `ApiResponse<T>` envelope and its `body` payloads.
//!
//! These are deliberately loose: the gateway API is an evolving preview surface
//! (`README.md:57`), so optional fields default instead of failing the client.

use serde::Deserialize;

/// `ApiResponse<T>` from `crates/gateway/src/api.rs:64`.
///
/// A body does not mean success: the gateway sends one with some fail-closed
/// 503 replies so operators can see what failed (`/readyz`, `/v1/audit`,
/// `/v1/audit/verify`).
#[derive(Debug, Clone, Deserialize)]
pub struct Envelope<T> {
    #[serde(default)]
    pub status: String,
    pub body: Option<T>,
    #[serde(default)]
    pub fail_closed: bool,
    #[serde(default)]
    pub error: Option<String>,
    /// HTTP status the envelope arrived with. Set by the client, never read from JSON.
    #[serde(skip)]
    pub http_status: Option<u16>,
}

impl<T> Envelope<T> {
    /// Why this reply is not a success, or `None` when it is one.
    ///
    /// Success needs all three signals to agree: `status` is `Ok` or `Accepted`,
    /// `fail_closed` is false, and the HTTP status (when known) is 2xx. A missing
    /// or unknown `status` counts as a failure.
    pub fn failure(&self) -> Option<String> {
        let status_ok = matches!(self.status.as_str(), "Ok" | "Accepted");
        let bad_http = self.http_status.filter(|s| !(200..300).contains(s));
        if status_ok && !self.fail_closed && bad_http.is_none() {
            return None;
        }
        let detail = match (&self.error, bad_http) {
            (Some(error), _) if !error.trim().is_empty() => error.clone(),
            _ if !status_ok && !self.status.is_empty() => {
                format!("gateway returned {}", self.status)
            }
            (_, Some(http)) => format!("gateway returned HTTP {http}"),
            _ if !status_ok => "empty response status from gateway".to_string(),
            _ => "gateway reported a failure".to_string(),
        };
        if self.fail_closed && !detail.contains("fail-closed") {
            Some(format!("{detail} (fail-closed)"))
        } else {
            Some(detail)
        }
    }

    /// Turn a gateway envelope into a body or a human-readable error.
    ///
    /// A failed envelope is an error even when it carries a body.
    pub fn into_result(self) -> Result<T, String> {
        match self.into_report()? {
            (body, None) => Ok(body),
            (_, Some(failure)) => Err(failure),
        }
    }

    /// Like [`into_result`](Self::into_result), but keep the body of a failed
    /// envelope next to the failure, for commands that print it as diagnostics.
    /// Callers must not report success when the failure is set.
    pub fn into_report(self) -> Result<(T, Option<String>), String> {
        let failure = self.failure();
        match self.body {
            Some(body) => Ok((body, failure)),
            None => Err(failure.unwrap_or_else(|| "empty response".to_string())),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Health {
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Ready {
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Metrics {
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct VerifyReport {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub checked_events: u64,
    #[serde(default)]
    pub first_bad_seq: Option<i64>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AuditEventView {
    #[serde(default)]
    pub seq: i64,
    #[serde(default)]
    pub ts: String,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub decision: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AuditQueryView {
    #[serde(default)]
    pub events: Vec<AuditEventView>,
    #[serde(default)]
    pub chain_verified: bool,
    #[serde(default)]
    pub verification: Option<VerifyReport>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ApprovalRecordView {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub task_id: String,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ApprovalListView {
    #[serde(default)]
    pub approvals: Vec<ApprovalRecordView>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ApprovalView {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub task_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TaskRecordView {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub token_id: String,
    #[serde(default)]
    pub budget: i64,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TaskListView {
    #[serde(default)]
    pub tasks: Vec<TaskRecordView>,
    #[serde(default)]
    pub offset: u32,
    /// Absent on older gateways, which read as `false`.
    #[serde(default)]
    pub has_more: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PolicyView {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
}
