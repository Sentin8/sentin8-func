// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Func
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Sentin8:Func.
//!
//! Output via `--print-registration` flag. The CLI runs the binary with this
//! flag and consumes the JSON to register the service in the platform DB.
//! See the service design docs.

use sentin8::registration::{
    AdminScope, AdminUi, AdminUiPage, CrossSchemaGrant, PgRole, PolicySetDecl, Registration,
    RelationDecl, SqlMigration,
};
const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "sentin8:func:read,sentin8:func:write",
    role: "sentin8_func_service",
    bypass_rls: false,
    database: "sentin8",
    // Declared cross-schema reads (architecture-principles §6.6a): the
    // `func.wasm` feature gate reads the platform service registry
    // (`sys.services.enabled`) inside a tenant transaction. SELECT-only.
    cross_schema_grants: &[CrossSchemaGrant {
        schema: "sys",
        table: "services",
        privilege: "SELECT",
    }],
}];

const ADMIN_UI_PAGES: &[AdminUiPage] = &[
    AdminUiPage {
        route: "overview",
        label: "Overview",
        ui_endpoint: "/v1/admin/ui/overview",
        data_endpoint: "/v1/admin/overview",
        icon: "0xe1b1",
    },
    AdminUiPage {
        route: "versions",
        label: "Versions",
        ui_endpoint: "/v1/admin/ui/versions",
        data_endpoint: "/v1/admin/versions",
        icon: "0xe314",
    },
    AdminUiPage {
        route: "policy-sets",
        label: "Policy Sets",
        ui_endpoint: "/v1/admin/ui/policy-sets",
        data_endpoint: "/v1/admin/policy-sets",
        icon: "0xe8b8",
    },
    AdminUiPage {
        route: "policy-decisions",
        label: "Policy Decisions",
        ui_endpoint: "/v1/admin/ui/policy-decisions",
        data_endpoint: "/v1/admin/policy-decisions",
        icon: "0xf070",
    },
];

const SQL_1_INIT: &str = include_str!("../sql/init.sql");

/// v2: modules RLS policies gain the context_initialized() arm and the
/// documented cross-env contract. Applies on top of v1 regardless of
/// which version created the tables.
const SQL_2_RLS_HARDENING: &str = r#"
-- Modules RLS hardening (isolation-design; the storage resolve_env_id
-- contract): the context_initialized() arm requires a tenant context on
-- the connection, and the handler (tenancy.rs) authorizes the crossing
-- BEFORE the context is stamped. The policy is defense-in-depth.
DROP POLICY IF EXISTS func_modules_select ON func.modules;
CREATE POLICY func_modules_select ON func.modules
    FOR SELECT USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS func_modules_insert ON func.modules;
CREATE POLICY func_modules_insert ON func.modules
    FOR INSERT WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS func_modules_update ON func.modules;
CREATE POLICY func_modules_update ON func.modules
    FOR UPDATE USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS func_modules_delete ON func.modules;
CREATE POLICY func_modules_delete ON func.modules
    FOR DELETE USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
"#;

/// Serialize the utoipa OpenAPI spec (used for the `all` and `openapi` sections).

/// Default declarative policy sets (Sentin8:Policy design /):
/// action-granular scope permits over the LIVE effective scope set. Seeded
/// `origin='platform'`, `mode='enforced'` ( - step 5 is
/// the only gate; shadow is the emergency one-UPDATE rollback lever only).
const POLICIES: &[PolicySetDecl] = &[
    PolicySetDecl {
        policy_set_name: "scope-mirror",
        description: "Action-granular scope permits for sentin8:func over the LIVE effective scope set. Enforced - step 5 is the only gate.",
        policies: "permit(principal, action == Action::\"sentin8:func:write\", resource) when { principal.scopes.contains(\"sentin8:func:write\") };\npermit(principal, action == Action::\"sentin8:func:execute\", resource) when { principal.scopes.contains(\"sentin8:func:execute\") };\npermit(principal, action == Action::\"sentin8:func:execute\", resource) when { principal.scopes.contains(\"sentin8:func:write\") };",
        schema: None,
        mode: "enforced",
        default_enabled: true,
    },
];

/// Default ReBAC relation tuples - none declared by this
/// service today; env admins author their own graph via the admin API.
const RELATIONS: &[RelationDecl] = &[];

/// Print the registration JSON to stdout.
///
/// With no `--section` argument, outputs the full registration object.
/// With `--section=<name>`, outputs only that section as a standalone JSON value.
/// M2M DCR workload grants (self-registration ): this
/// service's own `certless:<workload>` rows, upserted by `vertical enroll`.
/// The static auth seed is retired - this declaration is the ONLY
/// provisioning path ( "DCR is dynamic").
/// Cover BOTH the full-identity `-policy` spelling (policy_bus_client) and
/// the bare `{short}-policy` spelling (stat_emit); the gate's superset
/// check admits any requested subset.
const M2M_GRANTS: &[sentin8::registration::M2mGrant] = &[
    sentin8::registration::M2mGrant {
        workload: "func-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    sentin8::registration::M2mGrant {
        workload: "sentin8:func",
        scopes: &[
            "sentin8:bus:produce",
            "sentin8:storage:env:read",
            "sentin8:storage:env:write",
            // `ai_infer` (func DESIGN.md §2): inference-only, narrower than
            // `chat:write` - the module's AI authority is Func's own.
            "sentin8:ai:infer:write",
        ],
    },
    sentin8::registration::M2mGrant {
        workload: "func-storage",
        scopes: &["sentin8:storage:env:read", "sentin8:storage:env:write"],
    },
    sentin8::registration::M2mGrant {
        workload: "sentin8:func-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    sentin8::registration::M2mGrant {
        workload: "func-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    // (design/sentin8-vertical-data-plane-contract.md §VDC.7): the database-free HostContextResolver’s resolve workload - cache miss calls Sys `GET /v1/resolve/hostname`.
    sentin8::registration::M2mGrant {
        workload: "sentin8-func-tls",
        scopes: &["sentin8:sys:instances:read"],
    },
];

/// Handle print.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
        // The utoipa dump lives OUTSIDE this file (OPENAPI_DUMP static in
    // main.rs/lib.rs): test harnesses embedding this file via #[path] carry
    // neither the static nor the openapi module and never print a spec.
    #[cfg(not(test))]
    let dump: fn() -> serde_json::Value = crate::OPENAPI_DUMP;
    #[cfg(test)]
    let dump: fn() -> serde_json::Value = || serde_json::Value::Null;

    let reg = Registration {
        service_type: "sentin8:func",
        subdomain: "func",
        health_path: "/v1/health",
        exposure: "",
        admin_scopes: &[
            // Granular vocabulary: handlers gate
            // mutations on `sentin8:func:write` and execution on `sentin8:func:execute`.
            AdminScope::Tuple("sentin8:func:admin", "sentin8:func:admin"),
            AdminScope::Tuple("sentin8:func:admin", "sentin8:func:write"),
            AdminScope::Tuple("sentin8:func:admin", "sentin8:func:execute"),
            // Policy-admin surface (policy design ; per-service scope).
            AdminScope::Tuple("sentin8:func:admin", "sentin8:func:policy:read"),
            AdminScope::Tuple("sentin8:func:admin", "sentin8:func:policy:write"),
        ],
        error_codes: &[],
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(AdminUi {
            label: "Func",
            icon: "0xe3db",
            service_flag: "func",
            pages: ADMIN_UI_PAGES,
        }),
        sql_migrations: vec![
            SqlMigration {
                version: 1,
                name: "init",
                sql: SQL_1_INIT,
            },
            // v2: modules RLS hardening - the context_initialized() arm (a
            // bare pool connection sees nothing) and the handler-level
            // cross-env authorization contract (tenancy.rs). Idempotent.
            SqlMigration {
                version: 2,
                name: "modules_rls_hardening",
                sql: SQL_2_RLS_HARDENING,
            },
        ],
        pg_roles: PG_ROLES,
        policies: POLICIES,
        relations: RELATIONS,
        event_triggers: &[],
        schedules: &[],
        audit_findings: None,
        service_actions: None,
        m2m_grants: Some(M2M_GRANTS),
        openapi_url: "/openapi.json",
        openapi: dump,
    };
    sentin8::registration::print_registration(section, &reg, dump)
}
