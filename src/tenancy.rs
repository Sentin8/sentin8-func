// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Func
// SPDX-License-Identifier: Apache-2.0

//! Tenant resolution and cross-env authorization (isolation-design; storage
//! admin DESIGN "cross-env access is validated at the authorization layer").
//!
//! The env a request operates on is a SECURITY input, not a convenience
//! filter: `func.modules` is env-scoped, so the resolved env decides which
//! rows exist. Three rules, matching the platform-wide contract:
//!
//! 1. **No `target_env_id`** → the caller's own env. The m2m lanes
//!    (`AuthContext::from_workload`) and same-env user sessions take this
//!    path and can never cross.
//! 2. **`target_env_id` == own env** → same as 1 (explicit, harmless).
//! 3. **`target_env_id` != own env** → the caller must be authorized for
//!    that env: a platform/org/env admin scope (the storage resolve_env_id
//!    contract), OR an m2m workload holding a `sentin8:func:*` grant (the
//!    enrolled-service lane: the ledger's `ledger` cert resolves product
//!    rows in a tenant env and must execute the module in THAT env).
//!    Everyone else - including every user session without an admin scope -
//!    gets 403, whether or not the env exists.
//!
//! The env must also EXIST (`sys.environments`). A well-formed but
//! non-existent env is a 404, not a 200 with an empty list: without the
//! existence check RLS would happily admit writes into a phantom tenant
//! (the policy only echoes `app.env_id` back, so it authorizes nothing on
//! its own - the handler-level check is the actual gate).
//!
//! Defense-in-depth, not the only gate: the store functions add explicit
//! `WHERE env_id = $n` terms, and `store::set_rls` stamps the full caller
//! context so the RLS policies (`sentin8_context_initialized()` arm) can
//! do real work.

use axum::http::StatusCode;
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::AuthContext;

/// Query param every env-scoped route accepts: `?target_env_id=<uuid>`.
///
/// Absent = the caller's own env (the normal lane - the token/hostname
/// resolved it, not the caller). Present and cross-env = the caller must
/// satisfy [`resolve_env`]'s authorization. `Option<String>` (not
/// `Option<Uuid>`) deliberately: a malformed id must produce the
/// traceable `invalid target_env_id: …` 400 from [`parse_target_env`],
/// not axum's generic "Failed to deserialize query string" rejection
/// firing before the handler runs.
#[derive(Debug, Default, Deserialize, utoipa::IntoParams, utoipa::ToSchema)]
pub struct TargetEnvQuery {
    /// Target env (RLS context); omitted = the caller's own env.
    #[serde(default)]
    pub target_env_id: Option<String>,
}

/// Parse `?target_env_id` (absent → `None`; malformed → 400 naming the
/// field, never a generic axum rejection - callers see one traceable
/// message for every bad input).
pub fn parse_target_env(
    target_env_id: Option<&str>,
) -> Result<Option<Uuid>, (StatusCode, String)> {
    match target_env_id {
        None => Ok(None),
        Some(s) => Uuid::parse_str(s).map(Some).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("invalid target_env_id: {e}"),
            )
        }),
    }
}

/// Does this caller hold a `sentin8:func:*` grant? Only the m2m lane:
/// app registrations in this vertical carry no func scope, so a user
/// session can never satisfy this arm (scope-only, per the platform's
/// permission-based admin model).
fn holds_func_grant(a: &AuthContext) -> bool {
    let Some(w) = &a.workload else {
        return false;
    };
    // The enrolled-workload scopes are the authorization record (auth
    // DESIGN §4.3f) - `has_scope` consults them on this lane.
    w.scopes.iter().any(|s| {
        s.starts_with("sentin8:func:") && (s.ends_with(":write") || s.ends_with(":execute"))
    })
}

/// Resolve and AUTHORIZE the env for a request. `target_env_id` is the
/// caller-supplied override; the resolved env is the caller's own env when
/// it is absent or equal to it, and must be justified otherwise.
///
/// # Errors
/// 400 for a malformed id, 403 for an unauthorized cross-env call, 404
/// for an authorized-looking id that names no env in `sys.environments`.
pub async fn resolve_env(
    pool: &sqlx::PgPool,
    a: &AuthContext,
    target_env_id: Option<&str>,
) -> Result<Uuid, (StatusCode, String)> {
    let own = a.env_id();
    let requested = parse_target_env(target_env_id)?;
    let env = match requested {
        // Own env - explicit or omitted, same thing.
        None => own,
        Some(e) if e == own => own,
        Some(e) => {
            // Cross-env authority (hardening §3.23.4): an enrolled
            // certificate workload (the func-granted m2m lane) or the
            // shared rule (own env / platform admin / delegated token
            // minted for the target). A plain user token from another env
            // is refused - scopes are global strings, not env-bound.
            if holds_func_grant(a) {
                e
            } else {
                a.authorize_target_env(e).map_err(|_| {
                    (
                        StatusCode::FORBIDDEN,
                        "caller has no role in the target environment".into(),
                    )
                })?;
                e
            }
        }
    };
    // The env must exist and be active. Checked for EVERY request (own env
    // included). `sys.environments` is RLS-guarded and its select policy
    // requires a tenant context (`sentin8_context_initialized()`), so the
    // lookup rides its OWN transaction stamped with the SYSTEM env - the
    // policy's platform-plane clause admits every row then, which is
    // precisely the existence question being asked. The authorization
    // decision above already came from the caller's scopes; this is only
    // "does the tenant exist". The context is transaction-local and
    // evaporates at commit.
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("env lookup tx: {e}")))?;
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(sentin8::config::SYSTEM_ENV_ID)
        .execute(&mut *tx)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("env lookup ctx: {e}")))?;
    let exists: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM sys.environments WHERE id = $1 AND status = 'active'",
    )
    .bind(env)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("env lookup: {e}")))?
    .flatten();
    let _ = tx.commit().await;
    match exists {
        Some(e) => Ok(e),
        None => Err((
            StatusCode::NOT_FOUND,
            format!("target environment {env} not found"),
        )),
    }
}
