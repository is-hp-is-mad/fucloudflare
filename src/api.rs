//! Management REST API, wire-compatible with the Cloudflare v4 API for the
//! zone and DNS record endpoints (same paths, envelope and field names), so
//! existing tooling (curl scripts, Terraform-style clients) can be pointed here.

use crate::edge::cache::Cache;
use crate::edge::waf::Waf;
use crate::sync::SyncProvider;
use crate::items::{
    CacheRule, Certificate, CertificatePack, EmailRule, FirewallRule, Item, OriginRule, RateLimit, RedirectRule, SpectrumApp,
    TransformRule, WorkerRoute, WorkerScript,
};
use crate::auth::{Accounts, Assertion, AuthError, Client, Login, Principal, Proof, Registration, Role, TokenSpec, Via};
use crate::tenancy::Reach;
use crate::store::{proxiable, Record, RecordInput, RecordOrigin, Store, StoreError, Zone};
use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub(crate) mod access_rules;

pub struct ApiState {
    pub store: Arc<Store>,
    pub token: String,
    pub cache: Arc<Cache>,
    pub waf: Arc<Waf>,
    pub stats: Arc<crate::edge::stats::Stats>,
    pub cname_base: Option<String>,
    pub panel_host: Option<String>,
    pub health: Arc<crate::geo::Health>,
    pub fleet: Arc<crate::fleet::Fleet>,
    /// The reports of the nodes, taken here and kept for the peers.
    pub reports: Arc<crate::reports::Reports>,
    pub limits: Arc<crate::limits::Limits>,
    /// This node's public addresses and, if given, its name.
    pub edge_ips: Vec<std::net::IpAddr>,
    pub node_name: Option<String>,
    pub started_at: String,
    /// The binaries this node runs and, on the primary, their roll-out.
    pub releases: Arc<crate::release::Releases>,
    /// Rolling updates from GitHub releases (crate::autoupdate).
    pub auto_update: Arc<crate::autoupdate::AutoUpdater>,
    /// The people who may use the panel.
    pub accounts: Arc<Accounts>,
    /// This node, as it describes itself.
    pub info: Arc<crate::node::NodeInfo>,
    /// Checking a password is expensive on purpose: only so many at a time.
    pub password_checks: tokio::sync::Semaphore,
    /// This node's SMTP side, when e-mail routing is switched on here.
    pub mail: Option<Arc<crate::mail::Mail>>,
    /// How this node sends mail out (crate::mail_out): every full node has one.
    pub outbound: Option<Arc<crate::mail_out::Outbound>>,
    /// Node role (`peer` or `accelerate`).
    pub role: crate::sync::NodeRole,
    /// Optional peer-to-peer sync coordinator.
    pub sync: Option<Arc<crate::sync::PeerSync>>,
    /// Replicated storage besides the configuration (Workers KV, D1): served
    /// to and merged from peers whether or not this node pulls from any itself.
    pub providers: Vec<Arc<dyn crate::sync::SyncProvider>>,
    /// Edge runtime (for Workers KV / D1 / scheduled execution).
    pub edge: Arc<crate::edge::Edge>,
    /// What was gathered from the fleet lately for somebody who looked
    /// (crate::fleetview): the same question is not asked of every node twice
    /// within seconds.
    pub views: crate::fleetview::Memo,
    /// Looks at who the parents of the zones' domains name (crate::zonecheck).
    pub zone_check: Arc<crate::zonecheck::ZoneCheck>,
}

impl ApiState {
    /// What peers sync with this node beyond the configuration and the accounts.
    fn synced(&self) -> Vec<Arc<dyn crate::sync::SyncProvider>> {
        let reports = (!self.role.is_accelerate()).then(|| self.reports.clone() as Arc<dyn crate::sync::SyncProvider>);
        self.providers.iter().cloned().chain(reports).collect()
    }

    /// How this node sends mail: its SMTP side's, else its own (crate::mail_out).
    fn sending(&self) -> Option<Arc<crate::mail_out::Outbound>> {
        self.mail.as_ref().map(|m| m.out.clone()).or_else(|| self.outbound.clone())
    }

    /// The name of the node this process runs on.
    fn node(&self) -> String {
        crate::fleet::self_name(&self.store, &self.edge_ips, self.node_name.as_deref())
    }
}

type St = State<Arc<ApiState>>;
type Params = Query<HashMap<String, String>>;
type Who = axum::Extension<Principal>;
type Caller = axum::Extension<Client>;

pub fn router(state: Arc<ApiState>) -> Router {
    // signing in: open to anybody who can reach the panel
    let open = Router::new()
        .route("/auth/status", get(auth_status))
        .route("/auth/setup", post(auth_setup))
        .route("/auth/login", post(auth_login))
        .route("/auth/second_step", post(auth_second_step))
        .route("/auth/passkey/begin", post(auth_passkey_begin))
        .route("/auth/passkey/finish", post(auth_passkey_finish))
        .route("/auth/oauth/login", get(oauth_login))
        .route("/auth/oauth/callback", get(oauth_callback))
        .route("/auth/oauth/handoff", post(oauth_handoff))
        // an agent's first connection (crate::mcp_auth): it registers, its owner signs in afresh on
        // the authorize page and allows it, and it trades the code for its grant
        .route("/mcp/register", post(crate::mcp_auth::register))
        .route("/mcp/authorize", get(crate::mcp_auth::authorize_page))
        .route("/mcp/authorize.js", get(crate::mcp_auth::authorize_js))
        .route("/mcp/token", post(crate::mcp_auth::token))
        // the panel's live channel (crate::panel_live): it says who it is in its first message
        .route("/panel/live", get(crate::panel_live::live))
        // the link in the mail that verifies a forwarding destination (crate::mail_addresses)
        .route("/email/verify", get(email_verify_page).post(email_verify))
        .layer(middleware::from_fn(client_of));
    let v4 = Router::new()
        .route("/account", get(account))
        .route("/account/logout", post(account_logout))
        .route("/account/password", post(account_password))
        .route("/account/totp/begin", post(totp_begin))
        .route("/account/totp/enable", post(totp_enable))
        .route("/account/two_factor/disable", post(two_factor_disable))
        .route("/account/backup_codes", post(backup_codes))
        .route("/account/passkeys/begin", post(passkey_begin))
        .route("/account/passkeys", post(passkey_add))
        .route("/account/passkeys/{id}", axum::routing::delete(passkey_delete))
        .route("/account/sessions/{id}", axum::routing::delete(session_delete))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", axum::routing::patch(update_user).delete(delete_user))
        .route("/oauth/config", get(get_oauth_config).put(put_oauth_config))
        .route("/audit", get(audit))
        .route("/fleet", get(fleet_overview))
        .route("/fleet/{node}/actions", post(fleet_action))
        .route("/fleet/{node}/detect/apply", post(fleet_detect_apply))
        .route("/fleet/airports", get(fleet_airports))
        .route("/fleet/locate", post(fleet_locate))
        .route("/fleet/security", get(get_fleet_security).put(put_fleet_security).patch(put_fleet_security))
        .route("/fleet/updates", get(get_auto_update).put(put_auto_update).patch(put_auto_update))
        .route("/fleet/updates/check", post(check_auto_update))
        .route("/fleet/updates/retry", post(retry_auto_update))
        .route("/user", get(user_details))
        .route("/user/tokens", get(list_tokens).post(create_token))
        .route("/user/tokens/verify", get(verify_token))
        .route("/user/tokens/permission_groups", get(permission_groups))
        .route("/user/tokens/{token_id}", get(get_token).put(update_token).delete(delete_token))
        .route("/user/tokens/{token_id}/value", axum::routing::put(roll_token))
        .route("/account/api_key", post(roll_api_key))
        .route("/accounts", get(list_accounts))
        .route("/accounts/{account_id}", get(get_account))
        // for agents: the routes as data (crate::catalogue), and MCP (crate::mcp)
        .route("/api_catalogue", get(api_catalogue))
        .route("/mcp/authorize/approve", post(crate::mcp_auth::approve))
        .route(
            "/mcp",
            post(crate::mcp::post)
                .get(crate::mcp::not_allowed)
                .delete(crate::mcp::not_allowed)
                .layer(axum::extract::DefaultBodyLimit::max(crate::mcp::MAX_BODY)),
        )
        .route("/system", get(system))
        .route("/system/settings", get(get_system_settings).patch(patch_system_settings).put(patch_system_settings))
        .route("/system/settings/apply_name_servers", post(apply_system_name_servers))
        .route("/backup", get(get_backup))
        .route("/replication/state", get(replication_state))
        .route("/replication/whoami", get(replication_whoami))
        .route("/replication/reqlog", get(replication_reqlog))
        .route("/replication/view", get(replication_view).post(replication_view).layer(axum::extract::DefaultBodyLimit::max(crate::workers::analytics_engine::MAX_SQL_BYTES + 1024)))
        .route("/replication/mail", post(replication_mail).layer(axum::extract::DefaultBodyLimit::max(crate::mail_out::MAX_HANDED)))
        .route("/replication/report", post(replication_report).layer(axum::extract::DefaultBodyLimit::max(32 << 20)))
        .route("/replication/storage", post(replication_storage).layer(axum::extract::DefaultBodyLimit::max(48 << 20)))
        .route(
            "/replication/sync",
            get(replication_sync)
                .post(replication_sync_push)
                .layer(axum::extract::DefaultBodyLimit::max(32 << 20)),
        )
        .route("/analytics", get(analytics_summary))
        .route("/releases", get(release_status))
        .route(
            "/releases/{sha256}",
            axum::routing::put(submit_release).delete(withdraw_release).layer(axum::extract::DefaultBodyLimit::max(256 << 20)),
        )
        .route("/releases/{sha256}/binary", get(release_binary))
        .route("/warp/purge_cache", post(purge_warp_cache))
        .route("/warp/purge_cache/{purge_id}", get(warp_purge_status))
        .route("/nodes", get(list_nodes).post(create_node))
        .route("/nodes/{node_id}", get(get_node).put(update_node).patch(update_node).delete(delete_node))
        .route("/steering", get(list_steering).post(create_steering))
        .route("/steering/test", get(test_steering))
        .route("/steering/measured", get(measured_steering))
        .route("/steering/{rule_id}", axum::routing::put(update_steering).patch(update_steering).delete(delete_steering))
        .route("/proxy/rules", get(list_proxy_rules).post(create_proxy_rule))
        .route("/proxy/rules/caddy_import", post(caddy_import))
        .route(
            "/proxy/rules/{rule_id}",
            get(get_proxy_rule)
                .put(update_proxy_rule)
                .patch(update_proxy_rule)
                .delete(delete_proxy_rule),
        )
        .route("/email/status", get(email_status))
        .route("/email/test", post(email_test))
        .route("/zones", get(list_zones).post(create_zone))
        .route("/zones/{zone_id}", get(get_zone).patch(patch_zone).delete(delete_zone))
        .route("/zones/{zone_id}/activation_check", get(get_activation).put(check_activation))
        .route("/zones/{zone_id}/dns_records", get(list_records).post(create_record))
        .route("/zones/{zone_id}/dns_records/batch", post(batch_records))
        .route("/zones/{zone_id}/dns_records/export", get(export_records))
        .route(
            "/zones/{zone_id}/dns_records/import",
            post(import_records).layer(axum::extract::DefaultBodyLimit::max(4 << 20)),
        )
        .route("/zones/{zone_id}/dnssec", get(get_dnssec).patch(patch_dnssec))
        .route(
            "/zones/{zone_id}/dns_records/{record_id}",
            get(get_record).put(put_record).patch(patch_record).delete(delete_record),
        )
        .route("/zones/{zone_id}/settings", get(get_settings))
        .route("/zones/{zone_id}/settings/{name}", get(get_setting).patch(patch_setting))
        .route("/zones/{zone_id}/cache/cache_reserve", get(get_cache_reserve).patch(patch_cache_reserve))
        .route("/zones/{zone_id}/purge_cache", post(purge_cache))
        .route("/zones/{zone_id}/purge_cache/{purge_id}", get(purge_status))
        .route("/zones/{zone_id}/security/events", get(security_events))
        .route("/zones/{zone_id}/security/events/search", get(search_security_events))
        .route("/zones/{zone_id}/security/bans", get(security_bans))
        .route("/zones/{zone_id}/security/scraping", get(scraping))
        .route("/zones/{zone_id}/firewall/waf/score", post(waf_score))
        .route("/zones/{zone_id}/ssl/certificate_packs", get(list_packs).post(create_pack))
        .route(
            "/zones/{zone_id}/ssl/certificate_packs/{pack_id}",
            get(get_pack).patch(retry_pack).delete(delete_item::<CertificatePack>),
        )
        .route("/workers/scripts", get(list_workers))
        // the account's CPU limits and quotas (crate::workers::quota)
        .route("/workers/limits", get(get_worker_limits).patch(patch_worker_limits).put(patch_worker_limits))
        .route(
            "/workers/scripts/{name}",
            get(get_worker)
                .put(put_worker)
                .delete(delete_worker)
                .layer(axum::extract::DefaultBodyLimit::max(crate::workers::upload::MAX_UPLOAD)),
        )
        .route("/workers/scripts/{name}/settings", get(get_worker_settings).patch(patch_worker_settings))
        .route("/workers/scripts/{name}/scheduled", post(trigger_worker_scheduled))
        // what wrangler deploy asks around the upload (crate::workers::services)
        .route("/workers/services/{name}", get(get_worker_service))
        .route("/workers/workers/{name}", get(get_worker_view))
        .route("/workers/subdomain", get(get_workers_subdomain))
        .route("/workers/scripts/{name}/subdomain", get(get_worker_subdomain).post(post_worker_subdomain))
        .route("/workers/scripts/{name}/secrets", get(list_worker_secrets))
        .route("/workers/scripts/{name}/schedules", get(get_worker_schedules).put(put_worker_schedules))
        .route("/workers/scripts/{name}/routes", axum::routing::put(put_worker_routes))
        .route("/workers/scripts/{name}/deployments", get(list_worker_deployments).post(worker_versions_refused))
        .route("/workers/scripts/{name}/versions", post(worker_versions_refused))
        // custom domains (crate::workers::domains)
        .route("/workers/domains", get(list_worker_domains).put(put_worker_domain))
        .route("/workers/domains/records", get(list_worker_domains))
        .route("/workers/domains/records/{domain_id}", get(get_worker_domain))
        .route("/workers/domains/{domain_id}", get(get_worker_domain).delete(delete_worker_domain))
        .route("/workers/scripts/{name}/domains/changeset", post(worker_domains_changeset))
        .route("/workers/scripts/{name}/domains/records", axum::routing::put(put_worker_domain_records))
        // durable multi-step tasks (crate::workers::workflows)
        .route("/workflows", get(list_workflows))
        .route("/workflows/{name}", get(get_workflow).put(put_workflow).delete(delete_workflow))
        .route("/workflows/{name}/instances", get(list_workflow_instances).post(create_workflow_instance))
        .route("/workflows/{name}/instances/{id}", get(get_workflow_instance))
        .route("/workflows/{name}/instances/{id}/status", axum::routing::patch(patch_workflow_instance_status))
        .route("/kv/namespaces", get(kv_list_namespaces).post(kv_create_namespace))
        .route("/kv/namespaces/{ns_id}", get(kv_get_namespace).patch(kv_rename_namespace).delete(kv_delete_namespace))
        .route("/kv/namespaces/{ns_id}/primary", get(kv_get_primary).put(kv_put_primary))
        .route("/kv/namespaces/{ns_id}/keys", get(kv_list_keys))
        .route("/kv/namespaces/{ns_id}/values/{key}", get(kv_get_value).put(kv_put_value).delete(kv_delete_value))
        .route("/d1/database", get(d1_list_databases).post(d1_create_database))
        .route("/d1/database/{db_id}", get(d1_get_database).delete(d1_delete_database))
        .route("/d1/database/{db_id}/primary", get(d1_get_primary).put(d1_put_primary))
        .route("/d1/database/{db_id}/query", post(d1_query))
        .route("/d1/database/{db_id}/raw", post(d1_raw))
        .merge(crud::<FirewallRule>("/zones/{zone_id}/firewall/rules"))
        .merge(crud::<RateLimit>("/zones/{zone_id}/rate_limits"))
        .merge(crud::<OriginRule>("/zones/{zone_id}/origin_rules"))
        .merge(crud::<Certificate>("/zones/{zone_id}/custom_certificates"))
        .merge(crud::<SpectrumApp>("/zones/{zone_id}/spectrum/apps"))
        .merge(crud::<WorkerRoute>("/zones/{zone_id}/workers/routes"))
        .merge(crud::<RedirectRule>("/zones/{zone_id}/redirect_rules"))
        .merge(crud::<TransformRule>("/zones/{zone_id}/transform_rules"))
        .merge(crud::<CacheRule>("/zones/{zone_id}/cache_rules"))
        .route("/zones/{zone_id}/email", get(email_zone).patch(patch_email))
        .route("/zones/{zone_id}/origin_ca", get(get_origin_ca).post(create_origin_ca).delete(delete_origin_ca))
        .route("/zones/{zone_id}/origin_ca/sign", post(sign_origin_ca))
        .route("/zones/{zone_id}/signed_urls", get(get_signed_urls).patch(patch_signed_urls))
        .route("/zones/{zone_id}/signed_urls/keys", get(list_signing_keys).post(create_signing_key))
        .route("/zones/{zone_id}/signed_urls/keys/{key_id}", get(get_signing_key).patch(patch_signing_key).delete(delete_signing_key))
        .route("/zones/{zone_id}/email/rules", get(list_items::<EmailRule>).post(create_email_rule))
        .route(
            "/zones/{zone_id}/email/rules/{item_id}",
            get(get_item::<EmailRule>).put(put_email_rule).patch(patch_email_rule).delete(delete_item::<EmailRule>),
        )
        .route("/email/routing/addresses", get(list_email_addresses).post(create_email_address))
        .route("/email/routing/addresses/{id}", get(get_email_address).patch(patch_email_address).delete(delete_email_address))
        .route("/zones/{zone_id}/rulesets", get(list_rulesets).post(create_ruleset))
        .route("/zones/{zone_id}/rulesets/phases/{phase}/entrypoint", get(get_entrypoint).put(put_entrypoint))
        .route("/zones/{zone_id}/rulesets/{ruleset_id}", get(get_ruleset).put(put_ruleset).delete(delete_ruleset))
        .route("/zones/{zone_id}/rulesets/{ruleset_id}/rules", post(add_ruleset_rule))
        .route("/zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule_id}", axum::routing::patch(patch_ruleset_rule).delete(delete_ruleset_rule))
        .route("/rules/lists", get(list_ip_lists).post(create_ip_list))
        .route("/rules/lists/bulk_operations/{operation_id}", get(ip_list_operation))
        .route("/rules/lists/{list_id}", get(get_ip_list).put(update_ip_list).patch(update_ip_list).delete(delete_ip_list))
        .route(
            "/rules/lists/{list_id}/items",
            get(list_ip_list_items)
                .post(append_ip_list_items)
                .put(replace_ip_list_items)
                .delete(delete_ip_list_items)
                .layer(axum::extract::DefaultBodyLimit::max(4 << 20)),
        )
        .route("/rules/lists/{list_id}/items/{item_id}", get(get_ip_list_item))
        .route("/alerts/channels", get(list_alert_channels).post(create_alert_channel))
        .route("/alerts/channels/{channel_id}", get(get_alert_channel).put(update_alert_channel).patch(update_alert_channel).delete(delete_alert_channel))
        .route("/alerts/channels/{channel_id}/test", post(test_alert_channel))
        .route("/alerts/active", get(active_alerts))
        .route("/challenges/widgets", get(list_challenge_widgets).post(create_challenge_widget))
        .route("/challenges/widgets/{sitekey}", get(get_challenge_widget).put(update_challenge_widget).patch(update_challenge_widget).delete(delete_challenge_widget))
        .route("/challenges/widgets/{sitekey}/rotate_secret", post(rotate_challenge_widget_secret))
        .route("/zones/{zone_id}/logs/requests", get(request_log))
        .merge(crud::<crate::edge::reqlog::LogJob>("/zones/{zone_id}/logpush/jobs"))
        .merge(crud::<crate::edge::waiting::WaitingRoom>("/zones/{zone_id}/waiting_rooms"))
        .merge(crud::<crate::workers::snippets::Snippet>("/zones/{zone_id}/snippets"))
        .merge(custom_hostname_routes())
        .merge(api_gateway_routes())
        .merge(hyperdrive_routes())
        .merge(auth_service_routes())
        .merge(access_routes())
        .merge(access_rules::routes())
        .merge(tunnel_routes())
        .merge(analytics_engine_routes())
        .merge(vuln_patch_routes())
        .route("/zones/{zone_id}/origins/health", get(origin_health))
        .route("/zones/{zone_id}/cache/analysis", get(cache_analysis))
        .route("/zones/{zone_id}/cache/prefetch", post(cache_prefetch))
        .route("/zones/{zone_id}/dns_analytics", get(dns_analytics))
        .route("/zones/{zone_id}/page_shield", get(get_page_shield).patch(patch_page_shield).put(patch_page_shield))
        .route("/zones/{zone_id}/page_shield/scripts", get(list_page_shield_scripts))
        .route("/zones/{zone_id}/page_shield/scripts/{script_id}", get(get_page_shield_script))
        .route("/zones/{zone_id}/web_analytics", get(get_web_analytics).patch(patch_web_analytics).put(patch_web_analytics))
        .route("/zones/{zone_id}/web_analytics/summary", get(web_analytics_summary))
        .route("/zones/{zone_id}/leaked-credential-checks", get(get_leaked_credential_checks).post(set_leaked_credential_checks).patch(set_leaked_credential_checks))
        .route("/zones/{zone_id}/managed_headers", get(get_managed_headers).patch(patch_managed_headers).delete(delete_managed_headers))
        .route("/zones/{zone_id}/bot_management", get(get_bot_management).put(set_bot_management).patch(set_bot_management))
        .route("/zones/{zone_id}/bot_management/ai_crawlers", get(list_ai_crawlers))
        .route("/zones/{zone_id}/analytics", get(analytics))
        .layer(middleware::from_fn_with_state(state.clone(), auth))
        .layer(middleware::from_fn_with_state(state.clone(), durable));
    let app: Router = Router::new()
        .route("/", get(panel_html))
        .route("/fonts/{name}", get(font))
        // where an MCP client learns how to ask for a grant (crate::mcp_auth)
        .route("/.well-known/oauth-protected-resource", get(crate::mcp_auth::protected_resource))
        .route("/.well-known/oauth-protected-resource/client/v4/mcp", get(crate::mcp_auth::protected_resource))
        .route("/.well-known/oauth-authorization-server", get(crate::mcp_auth::authorization_server))
        .route("/.well-known/oauth-authorization-server/client/v4/mcp", get(crate::mcp_auth::authorization_server))
        .nest("/client/v4", open.merge(v4))
        .fallback(|| async { ApiError(StatusCode::NOT_FOUND, 7000, "No route for that URI".into()) })
        .layer(middleware::from_fn(security_headers))
        .with_state(state);
    // Cloudflare's account-level paths (`/accounts/{id}/workers/...`, `.../storage/kv/...`,
    // `.../d1/...`, `.../tokens`, `.../rules/lists`, `.../challenges/widgets`, `.../email/routing/addresses`) are the same as the ones here without the account
    let inner = app.clone();
    let by_account = axum::routing::any(move |req: Request| {
        let mut inner = inner.clone();
        async move {
            match account_path(req) {
                Ok(req) => tower_service::Service::call(&mut inner, req).await.unwrap_or_else(|never| match never {}),
                Err(e) => e.into_response(),
            }
        }
    });
    let routes = Router::new().route("/client/v4/accounts/{account_id}/{*rest}", by_account).merge(app);
    // (a router's own layers run after it has picked the route: what changes
    // the path has to stand in front of it, as this fallback-only router does)
    Router::new().fallback(move |req: Request| {
        let mut routes = routes.clone();
        let mut req = without_trailing_slash(req);
        if req.uri().path() == "/client/v4/mcp" {
            req.extensions_mut().insert(Dispatch(routes.clone()));
        }
        async move { tower_service::Service::call(&mut routes, req).await.unwrap_or_else(|never| match never {}) }
    })
}

/// The API's routes, as the MCP endpoint (crate::mcp) sends each tool call
/// through them: a request of the caller's own, with the caller's
/// credentials, checked and answered exactly as if it came from outside.
/// Only a request to the MCP endpoint is given one, so a tool call that
/// names the MCP endpoint itself finds none.
#[derive(Clone)]
pub(crate) struct Dispatch(Router);

impl Dispatch {
    /// Answer `req` (a path below `/client/v4/`) as the API would.
    pub(crate) async fn call(&self, req: Request) -> Response {
        let mut routes = self.0.clone();
        tower_service::Service::call(&mut routes, without_trailing_slash(req)).await.unwrap_or_else(|never| match never {})
    }
}

/// `GET /api_catalogue`: every route of the API with what it needs
/// (crate::catalogue); `?method=` and `?search=` (words found in the path,
/// summary or section) narrow it down.
async fn api_catalogue(Query(q): Params) -> ApiResult {
    paginated(crate::catalogue::find(q.get("method").map(String::as_str), q.get("search").map(String::as_str)), &q, 5000)
}

/// An API path with trailing slashes as the same path without them: some
/// clients write list paths that way (`GET /zones/?name=example.com`), and
/// no route here ends in a slash. It is done before routing, so the `auth`
/// middleware (the token's grant, the tenancy check) sees the very path
/// the handler answers. A Workers KV key is part of its path and may itself
/// end in a slash, so paths with a `values` segment are left alone.
fn without_trailing_slash(mut req: Request) -> Request {
    let path = req.uri().path();
    let Some(rest) = path.strip_prefix("/client/v4/") else { return req };
    let trimmed = rest.trim_end_matches('/');
    if trimmed.len() == rest.len() || trimmed.is_empty() || trimmed.split('/').any(|seg| seg == "values") {
        return req;
    }
    let query = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    let mut parts = req.uri().clone().into_parts();
    let Ok(path_and_query) = format!("/client/v4/{trimmed}{query}").parse() else { return req };
    parts.path_and_query = Some(path_and_query);
    if let Ok(uri) = axum::http::Uri::from_parts(parts) {
        *req.uri_mut() = uri;
    }
    req
}

/// `/client/v4/accounts/{account}/{rest}` as the path it stands for here.
pub(crate) fn account_path(mut req: Request) -> Result<Request, ApiError> {
    let path = req.uri().path().to_string();
    let rest = path.strip_prefix("/client/v4/accounts/").unwrap_or_default();
    let (account, rest) = rest.split_once('/').unwrap_or((rest, ""));
    if account != crate::tokens::account_id() {
        return Err(ApiError(StatusCode::NOT_FOUND, 7003, "Could not route to this account: perhaps the identifier is wrong".into()));
    }
    let under = |prefix: &str| rest == prefix || rest.strip_prefix(prefix).is_some_and(|r| r.starts_with('/'));
    let mapped = if under("workers") {
        format!("/{rest}")
    } else if under("storage/kv/namespaces") {
        format!("/kv/{}", &rest["storage/kv/".len()..])
    } else if under("d1/database") {
        format!("/{rest}")
    } else if under("tokens") {
        format!("/user/{rest}")
    } else if under("audit_logs") {
        "/audit".to_string()
    } else if under("rules/lists") {
        format!("/{rest}")
    } else if under("challenges/widgets") {
        format!("/{rest}")
    } else if under("hyperdrive/configs") {
        format!("/{rest}")
    } else if under("workflows") {
        format!("/{rest}")
    } else if under("analytics_engine") {
        format!("/{rest}")
    } else if under("cfd_tunnel") {
        format!("/{rest}")
    } else if under("email/routing/addresses") {
        format!("/{rest}")
    } else {
        return Err(ApiError(StatusCode::NOT_FOUND, 7000, "No route for that URI".into()));
    };
    let query = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    *req.uri_mut() = format!("/client/v4{mapped}{query}").parse().map_err(|_| bad("bad path"))?;
    // The outer route's own path parameters (account id, rest) ride in the
    // extensions, and the inner router adds its parameters to them instead
    // of starting afresh: a handler taking one (`/rules/lists/{list_id}`)
    // would be handed three. Nothing else here needs them: the client is
    // read from headers and the connection, and no API route upgrades the
    // connection (hyper's upgrade handle goes with the rest).
    // (all but the mark of a tool call, which an agent's grant needs: crate::mcp::McpCall,
    // and who connected, which says whether the headers name the client)
    let tool_call = req.extensions().get::<crate::mcp::McpCall>().copied();
    let peer = req.extensions().get::<axum::extract::ConnectInfo<Peer>>().copied();
    *req.extensions_mut() = axum::http::Extensions::new();
    if let Some(mark) = tool_call {
        req.extensions_mut().insert(mark);
    }
    if let Some(peer) = peer {
        req.extensions_mut().insert(peer);
    }
    Ok(req)
}

/// The panel page as it goes out: compressed once (brotli 11, gzip 9) instead
/// of on every load, and with a validator, so that a browser that already has
/// this build's page gets a 304 and nothing more.
/// The panel page's source (its stylesheet is shared with the agent authorize page).
pub(crate) const PANEL_PAGE: &str = panel_page::PAGE;

mod panel_page {
    use bytes::Bytes;
    use std::io::Write;
    use std::sync::{Once, OnceLock};

    pub const PAGE: &str = include_str!("panel.html");

    pub struct Packed {
        pub br: Bytes,
        pub gzip: Bytes,
    }

    static ETAG: OnceLock<String> = OnceLock::new();
    static PACKED: OnceLock<Packed> = OnceLock::new();
    static START: Once = Once::new();

    /// Weak: the same page goes out in three codings.
    pub fn etag() -> &'static str {
        ETAG.get_or_init(|| {
            let d = ring::digest::digest(&ring::digest::SHA256, PAGE.as_bytes());
            let hex: String = d.as_ref()[..12].iter().map(|b| format!("{b:02x}")).collect();
            format!("W/\"{hex}\"")
        })
    }

    pub fn pack() -> Packed {
        let mut br = Vec::with_capacity(PAGE.len() / 4);
        {
            let mut w = brotli::CompressorWriter::new(&mut br, 4096, 11, 22);
            let _ = w.write_all(PAGE.as_bytes());
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::with_capacity(PAGE.len() / 3), flate2::Compression::best());
        let _ = gz.write_all(PAGE.as_bytes());
        Packed { br: br.into(), gzip: gz.finish().unwrap_or_default().into() }
    }

    /// The packed page once it is ready; the first call starts packing it off
    /// the request path (about half a second), and until then the page goes
    /// out as before.
    pub fn packed() -> Option<&'static Packed> {
        START.call_once(|| {
            let _ = std::thread::Builder::new().name("panel-pack".into()).spawn(|| {
                let _ = PACKED.set(pack());
            });
        });
        PACKED.get()
    }

    /// Whether `If-None-Match` names this page (weak comparison, RFC 9110 13.1.2).
    pub fn matches(if_none_match: &str) -> bool {
        let ours = etag().trim_start_matches("W/");
        if_none_match.split(',').map(str::trim).any(|t| t == "*" || t.trim_start_matches("W/") == ours)
    }
}

#[cfg(test)]
pub(crate) fn panel_page_for_test() -> (usize, usize) {
    let p = panel_page::pack();
    (p.br.len(), p.gzip.len())
}

async fn panel_html(headers: axum::http::HeaderMap) -> Response {
    let text = |name| headers.get(name).and_then(|v: &header::HeaderValue| v.to_str().ok()).unwrap_or("");
    let fresh = panel_page::matches(text(header::IF_NONE_MATCH));
    let accept = text(header::ACCEPT_ENCODING);
    let packed = panel_page::packed();
    let (body, coding) = match packed {
        _ if fresh => (Bytes::new(), None),
        Some(p) if crate::edge::compress::accepts(accept, "br") => (p.br.clone(), Some("br")),
        Some(p) if crate::edge::compress::accepts(accept, "gzip") => (p.gzip.clone(), Some("gzip")),
        _ => (Bytes::from_static(panel_page::PAGE.as_bytes()), None),
    };
    let mut resp = body.into_response();
    if fresh {
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
    }
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, header::HeaderValue::from_static("text/html; charset=utf-8"));
    if let Some(c) = coding {
        h.insert(header::CONTENT_ENCODING, header::HeaderValue::from_static(c));
    }
    if let Ok(v) = header::HeaderValue::from_str(panel_page::etag()) {
        h.insert(header::ETAG, v);
    }
    // kept, but asked about again on every load: a new build is picked up at once
    h.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-cache"));
    h.insert(header::VARY, header::HeaderValue::from_static("accept-encoding"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(
            "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    resp
}

/// The panel's typefaces (see `src/fonts/README.md`).
async fn font(Path(name): Path<String>) -> Response {
    let bytes: &'static [u8] = match name.as_str() {
        "inter-latin-wght.woff2" => include_bytes!("fonts/inter-latin-wght.woff2"),
        "source-serif-4-latin-wght.woff2" => include_bytes!("fonts/source-serif-4-latin-wght.woff2"),
        _ => return ApiError(StatusCode::NOT_FOUND, 7000, "No route for that URI".into()).into_response(),
    };
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, header::HeaderValue::from_static("font/woff2"));
    h.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("public, max-age=31536000, immutable"));
    resp
}

async fn security_headers(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/client/v4/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, header::HeaderValue::from_static("DENY"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, header::HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, header::HeaderValue::from_static("no-referrer"));
    if is_api {
        h.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    }
    resp
}

// ------------------------------------------------------------ envelope ----

pub struct ApiError(StatusCode, u32, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "success": false,
            "errors": [{ "code": self.1, "message": self.2 }],
            "messages": [],
            "result": null,
        });
        (self.0, Json(body)).into_response()
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::ZoneNotFound => ApiError(StatusCode::NOT_FOUND, 1001, "Zone not found".into()),
            StoreError::RecordNotFound => ApiError(StatusCode::NOT_FOUND, 81044, "Record does not exist".into()),
            StoreError::NotFound => ApiError(StatusCode::NOT_FOUND, 1002, "Resource not found".into()),
            StoreError::ReadOnly => ApiError(
                StatusCode::CONFLICT,
                1003,
                "this node is in accelerate mode; make changes on a peer node".into(),
            ),
            StoreError::Conflict(m) => ApiError(StatusCode::CONFLICT, 81057, m),
            StoreError::Invalid(m) => bad(m),
            StoreError::Io(m) => {
                tracing::error!("state persistence failed: {m}");
                ApiError(StatusCode::INTERNAL_SERVER_ERROR, 1000, "failed to persist state".into())
            }
        }
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

fn ok(result: Value) -> ApiResult {
    // the result is moved in: json! would copy the whole tree first
    let mut m = serde_json::Map::new();
    m.insert("success".into(), Value::Bool(true));
    m.insert("errors".into(), Value::Array(Vec::new()));
    m.insert("messages".into(), Value::Array(Vec::new()));
    m.insert("result".into(), result);
    Ok(Json(Value::Object(m)))
}

/// A success envelope written straight to bytes from a typed result, for the
/// large answers (replication) where building a Value tree first costs more
/// than the answer itself.
fn typed_bytes<T: serde::Serialize>(result: &T) -> Result<Vec<u8>, ApiError> {
    #[derive(serde::Serialize)]
    struct Envelope<'a, T> {
        success: bool,
        errors: [(); 0],
        messages: [(); 0],
        result: &'a T,
    }
    serde_json::to_vec(&Envelope { success: true, errors: [], messages: [], result })
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, 1000, e.to_string()))
}

fn bad(msg: impl Into<String>) -> ApiError {
    let msg = msg.into();
    // a quota of a user's account (crate::workers::quota), from whichever
    // store refused: its own code, so clients can tell it from a bad request
    let code = crate::workers::quota::Quota::from_message(&msg).map_or(1004, |q| q.code());
    ApiError(StatusCode::BAD_REQUEST, code, msg)
}

fn body<T: DeserializeOwned>(bytes: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(bytes).map_err(|e| bad(format!("invalid request body: {e}")))
}

fn paginated(items: Vec<Value>, q: &HashMap<String, String>, default_per_page: usize) -> ApiResult {
    let int = |k: &str, d: usize| q.get(k).and_then(|v| v.parse().ok()).unwrap_or(d);
    let page = int("page", 1).max(1);
    let per_page = int("per_page", default_per_page).clamp(1, 5000);
    let total = items.len();
    let slice: Vec<Value> = items.into_iter().skip((page - 1).saturating_mul(per_page)).take(per_page).collect();
    Ok(Json(json!({
        "success": true, "errors": [], "messages": [],
        "result_info": {
            "page": page, "per_page": per_page, "count": slice.len(),
            "total_count": total, "total_pages": total.div_ceil(per_page),
        },
        "result": slice,
    })))
}

// ---------------------------------------------------------------- auth ----

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The two ends of a connection to the API: the server (crate::main) is
/// made with it, so that a request knows who connected.
#[derive(Debug, Clone, Copy)]
pub struct Peer {
    pub remote: std::net::SocketAddr,
    pub local: std::net::SocketAddr,
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, tokio::net::TcpListener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        let remote = *stream.remote_addr();
        Peer { remote, local: stream.io().local_addr().unwrap_or(remote) }
    }
}

/// Set by this node's edge, and by nothing else, on what it passes on to the
/// API of its own process: [`own_edge`].
pub const OWN_EDGE: &str = "fucf-own-edge";

/// What [`OWN_EDGE`] holds: made anew by each process, and never sent anywhere else.
pub fn own_edge() -> &'static HeaderValue {
    static PROOF: std::sync::OnceLock<HeaderValue> = std::sync::OnceLock::new();
    PROOF.get_or_init(|| {
        let mut v = HeaderValue::from_str(&crate::auth::hex(&crate::auth::random(32))).expect("hexadecimal digits are a header's value");
        v.set_sensitive(true);
        v
    })
}

impl Peer {
    /// Is it the edge of this node, which names the visitor in
    /// `X-Forwarded-For`, rather than somebody who reached an API that
    /// listens on another address directly and could name anybody? A
    /// connection from this host's own address is not enough there: a
    /// Worker's `fetch()` to that address comes from it too, with the
    /// headers the Worker likes.
    fn own_edge(&self, headers: &header::HeaderMap) -> bool {
        let ip = |a: std::net::SocketAddr| match a.ip() {
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
            v4 => v4,
        };
        let proven = || headers.get(OWN_EDGE).is_some_and(|v| crate::auth::ct_eq(v.as_bytes(), own_edge().as_bytes()));
        ip(self.remote).is_loopback() || (ip(self.remote) == ip(self.local) && proven())
    }
}

/// Where a request comes from. The API listens on loopback; what reaches it
/// from outside came through the edge, which names the visitor. Where it
/// listens on another address too, `X-Forwarded-For` is taken only from
/// this node's edge: anybody else is who connected. (A request with no connection
/// behind it, an MCP tool call, goes by the header, which the MCP endpoint
/// sets to the address its own caller was taken to have: crate::mcp.)
fn client(headers: &header::HeaderMap, peer: Option<Peer>) -> Client {
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let ip = match peer.filter(|p| !p.own_edge(headers)) {
        Some(p) => p.remote.ip().to_canonical().to_string(),
        None => {
            let forwarded = text("x-forwarded-for");
            forwarded.rsplit(',').next().map(str::trim).filter(|ip| !ip.is_empty()).unwrap_or("local").to_string()
        }
    };
    Client { ip, agent: text("user-agent") }
}

fn client_of_request(req: &Request) -> Client {
    client(req.headers(), req.extensions().get::<axum::extract::ConnectInfo<Peer>>().map(|c| c.0))
}

async fn client_of(mut req: Request, next: Next) -> Response {
    let from = client_of_request(&req);
    if req.method() == axum::http::Method::POST {
        static AUTH_RATE: std::sync::LazyLock<std::sync::Mutex<HashMap<String, (std::time::Instant, u32)>>> =
            std::sync::LazyLock::new(Default::default);
        let now = std::time::Instant::now();
        let window = std::time::Duration::from_secs(60);
        let limited = {
            let mut map = AUTH_RATE.lock().unwrap();
            if map.len() > 10_000 {
                map.retain(|_, (at, _)| now.duration_since(*at) < window);
                if map.len() > 10_000 {
                    // keep the addresses that are being turned away: a flood
                    // of fresh addresses must not lift the limit on the ones
                    // already over it
                    map.retain(|_, (_, count)| *count > 60);
                }
                if map.len() > 10_000 {
                    map.clear();
                }
            }
            // (an IPv6 address with its /64, as where wrong sign-ins are counted:
            // whoever has one address of it has them all)
            let whose = crate::auth::address_key(&from.ip).unwrap_or_else(|| from.ip.clone());
            let entry = map.entry(whose).or_insert((now, 0));
            if now.duration_since(entry.0) >= window {
                *entry = (now, 0);
            }
            entry.1 += 1;
            entry.1 > 60
        };
        if limited {
            return ApiError(StatusCode::TOO_MANY_REQUESTS, 2002, "too many authentication attempts: try again later".into()).into_response();
        }
    }
    req.extensions_mut().insert(from);
    next.run(req).await
}

/// May somebody with this role make this request? Everybody may look after
/// their own account; viewers only read; users, the audit trail, releases,
/// nodes, spectrum listeners, what nodes are told to do and where alerts go
/// are the administrators', and so are changes to the human-check widgets.
pub(crate) fn permitted(role: Role, method: &axum::http::Method, path: &str) -> bool {
    let under = |prefix: &str| path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'));
    let reads = method == axum::http::Method::GET || method == axum::http::Method::HEAD;
    // the route list, and the MCP endpoint: a POST for everybody, since each
    // tool call it makes is a request of its own, checked here as that request
    let own = under("/account") || under("/user") || path == "/api_catalogue" || under("/mcp");
    let admins = under("/users")
        || under("/oauth")
        || under("/audit")
        || under("/replication")
        || under("/backup")
        // every tenant's recent mail: who sent what to whom
        || under("/email/status")
        // a test message goes to any address the administrator names
        || under("/email/test")
        || path.starts_with("/releases/")
        || (!reads && (under("/releases") || under("/fleet") || under("/nodes") || under("/alerts") || path.contains("/spectrum/apps")))
        // a log job sends visitor addresses off this fleet
        || (!reads && path.contains("/logpush/jobs"))
        // a widget's secret is shown to whoever creates or rotates it
        || (!reads && under("/challenges"))
        // a Hyperdrive config names a database and logs in to it
        || under("/hyperdrive")
        // the account's sign-in for Access: its provider, client secret and signing keys
        || under("/access")
        // what Workers wrote to Analytics Engine, whatever it holds about visitors
        || under("/analytics_engine")
        // the fleet's own identity provider: its sign-in secrets, its users' data and its host
        || under("/auth_service")
        // the limits every account's Workers keep to (crate::workers::quota);
        // everybody reads them with their own usage
        || (!reads && path == "/workers/limits");
    // Workers, workflows, KV and D1 are open to editors and viewers: each
    // object belongs to an account, and the handlers show and change only
    // the caller's own (crate::tenancy::Reach), so the administrators'
    // scripts, vars and storage (the identity provider's sessions and
    // signing key among them) answer 404 to everybody else.
    match role {
        Role::Admin => true,
        Role::Editor => own || !admins,
        Role::Viewer => own || (reads && !admins),
    }
}

/// What an accelerate node calls on its peers (crate::sync::PeerSync), and so
/// all that its credential opens: its sync, the address its peers see, the
/// binary of a release, (`--auto-register`) its own node record, and the
/// writes of its Workers to KV and D1. The handlers keep it to its own name
/// and to those writes.
fn accelerate_may(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    let one_segment = |prefix: &str| path.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty() && !rest.contains('/'));
    match *method {
        Method::GET => {
            path == "/replication/sync"
                || path == "/replication/whoami"
                // only an accelerate node's own log, asked with its own name (the handler checks)
                || path == "/replication/reqlog"
                // and what else an accelerate node keeps for itself, asked the same way
                || path == "/replication/view"
                || path.strip_prefix("/releases/").and_then(|rest| rest.strip_suffix("/binary")).is_some_and(|sha| !sha.is_empty() && !sha.contains('/'))
        }
        // its Workers' KV and D1 writes, sent on to their primaries
        // (crate::sync::storage; the handler keeps it to those)
        // and URLs to fetch into its own cache (`/replication/view`, kind cache_prefetch:
        // the handler takes that one alone, from its own name)
        // and mail for an accelerate node that sends the fleet's, from its own name too
        Method::POST => path == "/replication/sync" || path == "/replication/storage" || path == "/replication/view" || path == "/replication/mail" || path == "/nodes",
        Method::PATCH => one_segment("/nodes/"),
        _ => false,
    }
}

/// A panel session token that was not taken: the answer says why
/// (`fucf-session`: `unknown`, `no_accounts`, `expired`, `idle` or `user`)
/// and which node said so (`fucf-session-node`). The panel signs out on it
/// and shows both, so that a session this node never heard of (its copy of
/// the accounts behind or apart from the others') is told from one that ran out.
fn session_ended(st: &ApiState, token: &str, headers: &mut axum::http::HeaderMap) {
    let why = if st.role.is_accelerate() { crate::auth::SessionMiss::NoAccounts } else { st.accounts.session_miss(token) };
    headers.insert("fucf-session", axum::http::HeaderValue::from_static(why.as_str()));
    if let Ok(v) = axum::http::HeaderValue::from_str(&st.node()) {
        headers.insert("fucf-session-node", v);
    }
}

/// Who is asking: the API token (the fleet's own tooling), or somebody
/// signed in to the panel.
/// A change made through the API is answered once another node holds it
/// too (crate::sync::Durability), so that losing this node for good right
/// after loses nothing; `fucf-copies` tells on how many nodes it is.
async fn durable(State(st): St, req: Request, next: Next) -> Response {
    let changes = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let path = req.uri().path();
    // what nodes send each other, and release binaries, are not such changes
    let between_nodes = ["/replication", "/releases", "/backup"].iter().any(|p| path == *p || path.starts_with(&format!("{p}/")));
    let mut resp = next.run(req).await;
    let Some(sync) = st.sync.clone().filter(|s| changes && !between_nodes && s.waits_for_copies()) else {
        return resp;
    };
    if !resp.status().is_success() {
        return resp;
    }
    let (copies, held) = match sync.replicated().await {
        Ok(n) => (n + 1, true),
        Err(n) => (n + 1, false),
    };
    if !held && sync.durability().strict {
        resp = ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            1099,
            "the change was made on this node, but no other node holds it yet; it is sent to them once one answers".into(),
        )
        .into_response();
    }
    if let Ok(v) = HeaderValue::from_str(&copies.to_string()) {
        resp.headers_mut().insert("fucf-copies", v);
    }
    resp
}

async fn auth(State(st): St, mut req: Request, next: Next) -> Response {
    let from = client_of_request(&req);
    // (in a block: nothing borrowed from the request may live across the await below)
    let (who, session_token) = {
        let headers = req.headers();
        let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim).filter(|v| !v.is_empty());
        let presented = text(header::AUTHORIZATION.as_str()).and_then(|v| v.strip_prefix("Bearer ")).map(str::trim);
        let session_token = presented.filter(|t| t.starts_with("fucf_s_")).map(str::to_string);
        let who = match presented {
            Some(t) if ct_eq(t.as_bytes(), st.token.as_bytes()) => Ok(Some(Principal::system())),
            // an accelerate node's credential (crate::fleetkey), unless its name was revoked
            Some(t) if t.starts_with(crate::fleetkey::PREFIX) => Ok(crate::fleetkey::verify(&st.token, t)
                .filter(|node| !st.store.snapshot().fleet_security.is_revoked(node))
                .map(Principal::accelerate)),
            Some(t) if t.starts_with("fucf_s_") => Ok(st.accounts.session(t)),
            // a user's API token, Cloudflare style
            Some(t) => st.accounts.token(t, from.ip.parse().ok()).transpose(),
            // or the Global API Key
            None => match (text("x-auth-email"), text("x-auth-key")) {
                (Some(email), Some(key)) => Ok(st.accounts.api_key(email, key)),
                _ => Ok(None),
            },
        };
        (who, session_token)
    };
    let path = req.uri().path().to_string();
    let path = path.as_str();
    // the MCP endpoint takes only an agent's grant, which its owner gives by
    // signing in afresh (crate::mcp_auth); without one the agent is told where to ask
    if path == "/mcp" && !matches!(who, Ok(Some(Principal { via: Via::Agent, .. }))) {
        return crate::mcp_auth::unauthorized(req.headers(), st.panel_host.as_deref());
    }
    let who = match who {
        // one that came through single sign-on is under the sign-in rules at every
        // request; how it is told is as for a session that ended, with why
        Ok(Some(who)) if who.via == Via::Session && path != "/account/logout" && access_rules::stops(&st, &who, &from.ip) => {
            let mut resp = ApiError(StatusCode::UNAUTHORIZED, 10000, "Authentication error".into()).into_response();
            resp.headers_mut().insert("fucf-session", HeaderValue::from_static("rule"));
            return resp;
        }
        Ok(Some(who)) => who,
        Ok(None) => {
            let mut resp = ApiError(StatusCode::UNAUTHORIZED, 10000, "Authentication error".into()).into_response();
            if let Some(t) = session_token {
                session_ended(&st, &t, resp.headers_mut());
            }
            return resp;
        }
        Err(e) => return ApiError::from(e).into_response(),
    };
    if who.must_change_password
        && !matches!((req.method().as_str(), path), ("GET", "/account") | ("POST", "/account/password") | ("POST", "/account/logout"))
    {
        return ApiError(StatusCode::FORBIDDEN, 2016, "you must change your password before continuing".into()).into_response();
    }
    if !permitted(who.role, req.method(), path) {
        return ApiError(StatusCode::FORBIDDEN, 2010, "your role does not allow this".into()).into_response();
    }
    let token_allows = match who.via {
        Via::Token => who.grant.as_ref().is_some_and(|g| g.allows(req.method().as_str(), path, who.user_id.as_deref().unwrap_or_default())),
        // the key opens what its owner may do, but not the owner's credentials
        Via::ApiKey => !(path == "/account" || path.starts_with("/account/") || path.starts_with("/replication")),
        Via::Session | Via::System => true,
        // an accelerate node: what it calls of its peers, and nothing else
        Via::Accelerate => accelerate_may(req.method(), path),
        // an agent's grant: the MCP endpoint and the requests its tool calls
        // make, as its owner, but never the owner's sign-in, credentials or users
        Via::Agent => {
            let narrowed = !who.scoped() || who.grant.as_ref().is_some_and(|g| g.allows(req.method().as_str(), path, who.user_id.as_deref().unwrap_or_default()));
            let under = |prefix: &str| path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'));
            (path == "/mcp" || path == "/user/tokens/verify" || req.extensions().get::<crate::mcp::McpCall>().is_some())
                && !(under("/account") || under("/users") || under("/oauth") || under("/replication") || under("/backup"))
                && !(under("/user/tokens") && path != "/user/tokens/verify")
                && !(under("/auth_service") && !under("/auth_service/clients"))
                && (narrowed || path == "/mcp" || path == "/user/tokens/verify")
        }
    };
    if !token_allows {
        return ApiError(StatusCode::FORBIDDEN, 9109, "Unauthorized to access requested resource".into()).into_response();
    }
    // the built-in auth service's own KV namespace and D1 database hold its
    // live sessions, codes and signing key: like `/auth_service` itself they
    // are never an API token's, whatever KV or D1 rights it was given
    // (nor does one change a Worker that is bound to it, whose code reads it)
    let reads = req.method() == axum::http::Method::GET || req.method() == axum::http::Method::HEAD;
    if matches!(who.via, Via::Token | Via::Agent) {
        let private = st.store.with_data(|d| {
            reserved_storage(path).is_some_and(|id| crate::workers::auth_service::is_private(d, &id))
                || (!reads && script_of(path).is_some_and(|name| crate::workers::auth_service::reads_private(d, &name)))
        });
        if private {
            return ApiError(StatusCode::FORBIDDEN, 9109, "Unauthorized to access requested resource".into()).into_response();
        }
    }
    // zones are their owners' (crate::tenancy), for every path under /zones/{zone_id}
    match crate::tenancy::check(&who, reads, path, &st.store) {
        Ok(()) => {}
        Err(crate::tenancy::Denied::Zone) => return ApiError::from(StoreError::ZoneNotFound).into_response(),
        Err(crate::tenancy::Denied::Account) => {
            return ApiError(StatusCode::FORBIDDEN, 2010, "only administrators change account-level objects".into()).into_response();
        }
    }
    // a user's routes and e-mail rules hand requests and mail only to that user's own Workers
    // (crate::tenancy::may_reference), and a new route counts against the account's quota
    if who.role != Role::Admin && !reads && crate::tenancy::names_worker(path) {
        let (parts, body) = req.into_parts();
        let Ok(bytes) = axum::body::to_bytes(body, 64 << 10).await else {
            return ApiError(StatusCode::PAYLOAD_TOO_LARGE, 1000, "a route or an e-mail rule is at most 64 KiB".into()).into_response();
        };
        for name in crate::tenancy::workers_named(&bytes) {
            let me = who.user_id.as_deref();
            let mine = me.is_some() && st.store.snapshot().workers.get(&name).is_some_and(|w| w.owner.as_deref() == me);
            if !mine {
                return ApiError(StatusCode::NOT_FOUND, 10007, format!("workers.api.error.script_not_found: there is no Worker script named '{name}'")).into_response();
            }
        }
        let new_route = parts.method == axum::http::Method::POST && path.ends_with("/workers/routes");
        let mut quota = None;
        if let (true, Some(me)) = (new_route, who.user_id.as_deref()) {
            if let Err(e) = st.store.with_data(|d| crate::workers::quota::check_routes(d, me, 1)) {
                return ApiError::from(e).into_response();
            }
            quota = Some(RouteQuota(me.to_string()));
        }
        req = Request::from_parts(parts, axum::body::Body::from(bytes));
        // checked again in the write itself (create_item), so that routes made at the same time cannot all pass
        if let Some(quota) = quota {
            req.extensions_mut().insert(quota);
        }
    }
    req.extensions_mut().insert(who);
    req.extensions_mut().insert(from);
    next.run(req).await
}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        ApiError(StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST), e.code, e.message)
    }
}

// ------------------------------------------------------------- accounts ----

/// Run something that checks or makes a password hash, off the async
/// threads and not too many at once.
async fn hashing<T: Send + 'static>(st: &Arc<ApiState>, work: impl FnOnce(&Accounts) -> Result<T, AuthError> + Send + 'static) -> Result<T, ApiError> {
    let _permit = tokio::time::timeout(std::time::Duration::from_secs(2), st.password_checks.acquire())
        .await
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, 2002, "too many password checks in flight: try again in a moment".into()))?
        .map_err(|_| bad("shutting down"))?;
    let accounts = st.accounts.clone();
    let done = tokio::task::spawn_blocking(move || work(&accounts)).await.map_err(|e| bad(e.to_string()))?;
    Ok(done?)
}

async fn accounts_blocking<T: Send + 'static>(
    st: &Arc<ApiState>,
    work: impl FnOnce(&Accounts) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    let accounts = st.accounts.clone();
    tokio::task::spawn_blocking(move || work(&accounts)).await.map_err(|e| bad(e.to_string()))?
}

async fn push_auth_critical(st: &Arc<ApiState>) {
    if let Some(sync) = &st.sync {
        sync.push_now_bounded(std::time::Duration::from_millis(400)).await;
    }
}

fn signed_in((token, user): (String, Value)) -> ApiResult {
    ok(json!({ "token": token, "user": user }))
}

/// What the panel needs to know before anybody is signed in.
async fn auth_status(State(st): St) -> ApiResult {
    ok(json!({
        "initialized": st.accounts.initialized(),
        "role": st.role.as_str(),
        "writable": !st.role.is_accelerate(),
        "replica": st.role.is_accelerate(),
        "panel_host": st.panel_host,
        // shown on the sign-in page before anybody signs in: the deployment's
        // name, and the single sign-on button only when there is one to use
        "brand": st.store.deployment().brand(),
        "oauth": oauth_sign_in(&st.accounts.oauth_config()),
        // a password takes the human check first, under the panel's own name (crate::edge::signin)
        "sign_in_check": sign_in_check(&st),
    }))
}

/// Whether the edge asks for the human check before a password is tried at the panel.
fn sign_in_check(st: &ApiState) -> bool {
    let snap = st.store.snapshot();
    !snap.deployment.sign_in_check_off && st.panel_host.as_deref().is_some_and(|host| snap.host_zone(host).is_some_and(|z| !z.zone.paused))
}

/// The OAuth sign-in the page offers: whether there is one, and the host
/// name of its issuer (no path, credentials or port).
pub(crate) fn oauth_sign_in(cfg: &crate::auth::OAuthConfig) -> Value {
    let ready = cfg.enabled && !cfg.issuer_url.is_empty() && !cfg.client_id.is_empty();
    let rest = cfg.issuer_url.trim().split_once("://").map_or("", |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if host_port.starts_with('[') { host_port.split(']').next().map(|h| format!("{h}]")).unwrap_or_default() } else { host_port.split(':').next().unwrap_or("").to_string() };
    json!({ "enabled": ready, "host": if ready { host } else { String::new() } })
}

#[derive(Deserialize)]
struct SetupBody {
    /// The API token: proof that whoever sets the panel up runs the node.
    token: String,
    email: String,
    password: String,
}

/// The first account: an administrator, by e-mail address. Only while
/// there is none, and only with the API token.
async fn auth_setup(State(st): St, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let b: SetupBody = body(&bytes)?;
    if st.accounts.initialized() {
        return Err(ApiError(StatusCode::CONFLICT, 2013, "this panel is set up already: sign in".into()));
    }
    if !ct_eq(b.token.trim().as_bytes(), st.token.as_bytes()) {
        return Err(ApiError(StatusCode::FORBIDDEN, 2015, "that is not this node's API token".into()));
    }
    let (email, password) = (b.email.clone(), b.password.clone());
    let who = from.clone();
    hashing(&st, move |accounts| accounts.create_user(&email, Role::Admin, Some(&password), &email.trim().to_ascii_lowercase(), &who)).await?;
    let res = match hashing(&st, move |accounts| accounts.login(&b.email, &b.password, &from)).await? {
        Login::Session(token, user) => signed_in((token, user)),
        Login::SecondStep { .. } => Err(bad("sign in")),
    };
    push_auth_critical(&st).await;
    res
}

#[derive(Deserialize)]
struct LoginBody {
    email: String,
    password: String,
}

async fn auth_login(State(st): St, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    let b: LoginBody = body(&bytes)?;
    match hashing(&st, move |accounts| accounts.login(&b.email, &b.password, &from)).await? {
        Login::Session(token, user) => {
            push_auth_critical(&st).await;
            signed_in((token, user))
        }
        Login::SecondStep { ticket, methods } => ok(json!({ "second_step": { "ticket": ticket, "methods": methods } })),
    }
}

#[derive(Deserialize)]
struct SecondStepBody {
    ticket: String,
    code: Option<String>,
    backup_code: Option<String>,
    passkey: Option<Assertion>,
}

async fn auth_second_step(State(st): St, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    let b: SecondStepBody = body(&bytes)?;
    let proof = match (b.code, b.backup_code, b.passkey) {
        (Some(code), _, _) => Proof::Totp(code),
        (_, Some(code), _) => Proof::BackupCode(code),
        (_, _, Some(assertion)) => Proof::Passkey(assertion),
        _ => return Err(bad("one of 'code', 'backup_code' and 'passkey' is required")),
    };
    let ticket = b.ticket;
    let res = accounts_blocking(&st, move |accounts| Ok(accounts.second_step(&ticket, proof, &from)?)).await?;
    push_auth_critical(&st).await;
    signed_in(res)
}

async fn auth_passkey_begin(State(st): St) -> ApiResult {
    ok(json!({ "challenge": st.accounts.passkey_login_begin() }))
}

async fn auth_passkey_finish(State(st): St, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    let assertion = body::<Assertion>(&bytes)?;
    let res = accounts_blocking(&st, move |accounts| Ok(accounts.passkey_login(&assertion, &from)?)).await?;
    push_auth_critical(&st).await;
    signed_in(res)
}

fn oauth_redirect_response(location: &str, cookies: &[String]) -> Response {
    let mut resp = (StatusCode::FOUND, [(header::LOCATION, location.to_string())]).into_response();
    for c in cookies {
        if let Ok(v) = axum::http::HeaderValue::from_str(c) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp
}

fn oauth_error_redirect(msg: &str, clear_cookie: bool) -> Response {
    let enc = percent_encoding::utf8_percent_encode(msg, percent_encoding::NON_ALPHANUMERIC).to_string();
    let cookies = if clear_cookie {
        vec!["fucf_oauth=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".to_string()]
    } else {
        Vec::new()
    };
    oauth_redirect_response(&format!("/#/?oauth_error={enc}"), &cookies)
}

fn oauth_redirect_uri(cfg: &crate::auth::OAuthConfig, headers: &axum::http::HeaderMap, panel_host: Option<&str>) -> (String, bool) {
    if !cfg.redirect_base_url.is_empty() {
        let base = cfg.redirect_base_url.trim_end_matches('/');
        let secure = base.starts_with("https://");
        return (format!("{base}/client/v4/auth/oauth/callback"), secure);
    }
    if let Some(ph) = panel_host.map(str::trim).filter(|s| !s.is_empty()) {
        return (format!("https://{ph}/client/v4/auth/oauth/callback"), true);
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("localhost");
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| {
            if host.starts_with("127.0.0.1") || host.starts_with("localhost") || host.starts_with("[::1]") {
                "http".into()
            } else {
                "https".into()
            }
        });
    (format!("{proto}://{host}/client/v4/auth/oauth/callback"), proto == "https")
}

/// `len` random bytes in base64url, or `None` if the system has no randomness:
/// a sign-in never starts with values that could be known.
fn oauth_random_b64url(len: usize) -> Option<String> {
    use base64::Engine;
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = vec![0u8; len];
    SystemRandom::new().fill(&mut buf).ok()?;
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf))
}

fn extract_cookie(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    crate::edge::cookie_values(headers, name).next().map(str::to_string)
}

/// Where single sign-on started from the page that allows an agent in (crate::mcp_auth) goes back to.
const THEN_COOKIE: &str = "fucf_oauth_then";

/// A `then` the sign-on may go back to: the agent authorize page of this node, and nothing else.
fn sign_on_then(then: &str) -> Option<&str> {
    let ok = then.len() <= 4000
        && then.starts_with("/client/v4/mcp/authorize?")
        && then.bytes().all(|b| b.is_ascii_graphic())
        && !then.contains("//")
        && !then.contains('\\');
    ok.then_some(then)
}

async fn oauth_login(State(st): St, headers: axum::http::HeaderMap, Query(q): Params) -> Response {
    let cfg = st.accounts.oauth_config();
    if !cfg.enabled || cfg.issuer_url.is_empty() || cfg.client_id.is_empty() {
        return oauth_error_redirect("oauth_not_configured", false);
    }
    let (Some(code_verifier), Some(state), Some(nonce)) = (oauth_random_b64url(32), oauth_random_b64url(16), oauth_random_b64url(16)) else {
        return oauth_error_redirect("oauth_state_seal_failed", false);
    };
    let challenge = {
        use base64::Engine;
        let d = ring::digest::digest(&ring::digest::SHA256, code_verifier.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d.as_ref())
    };
    let sealed = match st.accounts.seal_oauth_state(&code_verifier, &state, &nonce) {
        Ok(s) => s,
        Err(_) => return oauth_error_redirect("oauth_state_seal_failed", false),
    };
    let (redirect_uri, secure) = oauth_redirect_uri(&cfg, &headers, st.panel_host.as_deref());
    let scopes = if cfg.scopes.is_empty() { "openid profile email" } else { cfg.scopes.as_str() };
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    let then = q.get("then").and_then(|t| sign_on_then(t));
    let mut auth_url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        crate::oauth::endpoint(&cfg.issuer_url, "authorize"),
        enc(&cfg.client_id),
        enc(&redirect_uri),
        enc(scopes),
        enc(&state),
        enc(&nonce),
        enc(&challenge),
    );
    // allowing an agent in takes a fresh sign-in at the provider too
    if then.is_some() {
        auth_url.push_str("&prompt=login&max_age=0");
    }
    let flags = if secure { "; Secure" } else { "" };
    let cookie = format!("fucf_oauth={sealed}; Path=/; HttpOnly; SameSite=Lax; Max-Age=600{flags}");
    let then_cookie = match then {
        Some(t) => format!("{THEN_COOKIE}={}; Path=/client/v4/auth/oauth/callback; HttpOnly; SameSite=Lax; Max-Age=600{flags}", enc(t)),
        None => format!("{THEN_COOKIE}=; Path=/client/v4/auth/oauth/callback; HttpOnly; SameSite=Lax; Max-Age=0"),
    };
    oauth_redirect_response(&auth_url, &[cookie, then_cookie])
}

async fn oauth_callback(
    State(st): St,
    axum::Extension(from): Caller,
    headers: axum::http::HeaderMap,
    Query(q): Params,
) -> Response {
    if let Some(err) = q.get("error").filter(|s| !s.is_empty()) {
        // the provider's own OAuth error code, if it is a plain word (access_denied, login_required, ...)
        let word = crate::oauth::plain_word(err).unwrap_or_else(|| "provider_error".into());
        tracing::warn!("oauth: the issuer sent the browser back with the error {word}");
        return oauth_error_redirect(&format!("provider:{word}"), true);
    }
    let Some(code) = q.get("code").filter(|s| !s.is_empty()) else {
        return oauth_error_redirect("missing_code", true);
    };
    let Some(state) = q.get("state").filter(|s| !s.is_empty()) else {
        return oauth_error_redirect("missing_state", true);
    };
    let Some(cookie_val) = extract_cookie(&headers, "fucf_oauth") else {
        return oauth_error_redirect("missing_oauth_cookie", true);
    };
    let Ok((code_verifier, nonce)) = st.accounts.verify_oauth_state(&cookie_val, state) else {
        return oauth_error_redirect("invalid_or_expired_state", true);
    };

    let cfg = st.accounts.oauth_config();
    if !cfg.enabled || cfg.issuer_url.is_empty() || cfg.client_id.is_empty() {
        return oauth_error_redirect("oauth_not_configured", true);
    }
    let (redirect_uri, secure) = oauth_redirect_uri(&cfg, &headers, st.panel_host.as_deref());
    let exchange = crate::oauth::Exchange {
        issuer: &cfg.issuer_url,
        client_id: &cfg.client_id,
        client_secret: &cfg.client_secret,
        code,
        redirect_uri: &redirect_uri,
        code_verifier: &code_verifier,
    };
    let tok_json = match crate::oauth::exchange(&st.edge, &exchange, &crate::oauth::NOT_YET_VISIBLE_RETRIES_MS).await {
        Ok(v) => v,
        Err(why) => return oauth_error_redirect(&why, true),
    };

    let mut email = None;
    if let Some(access_token) = tok_json["access_token"].as_str().filter(|t| !t.is_empty()) {
        email = crate::oauth::userinfo_email(&st.edge, &cfg.issuer_url, access_token, cfg.trust_email).await;
    }
    if email.is_none() {
        email = tok_json["id_token"].as_str().and_then(|t| crate::oauth::id_token_email(t, &nonce, cfg.trust_email));
    }
    let Some(email) = email else {
        return oauth_error_redirect("userinfo_missing_email", true);
    };
    // our own auth service says how they signed in, for the rules (crate::edge::access::rules)
    let ours = st.store.snapshot().auth_issuer.as_deref() == Some(cfg.issuer_url.trim().trim_end_matches('/'));
    let on = tok_json["id_token"].as_str().filter(|_| ours).and_then(|t| crate::oauth::id_token_claims(t, &nonce)).and_then(|c| {
        Some(crate::auth::SignOn { sub: c["sub"].as_str().filter(|s| !s.is_empty())?.to_string(), sign: serde_json::from_value(c["fucf"].clone()).ok() })
    });

    let handoff = match accounts_blocking(&st, move |accounts| Ok(accounts.oauth_handoff(&email, on, &from)?)).await {
        Ok(code) => code,
        Err(e) => {
            let why = match e.1 {
                2005 if e.2.contains("no panel account") => "no_panel_account",
                2005 => "account_disabled",
                _ => "account_error",
            };
            tracing::warn!("oauth: the issuer vouched for an address that may not sign in here ({why})");
            return oauth_error_redirect(why, true);
        }
    };
    // a newly made account reaches the other nodes before the panel redeems the code there
    push_auth_critical(&st).await;
    let clear_oauth = "fucf_oauth=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".to_string();
    // The code goes in a cookie that only the browser which started this sign-in holds, that page
    // scripts cannot read and that only the handoff endpoint gets: never in an address (history,
    // Referer), and a link that names a handoff cannot sign somebody else in to the sender's account.
    let mut cookie = format!("{HANDOFF_COOKIE}={handoff}; Path={HANDOFF_PATH}; HttpOnly; SameSite=Lax; Max-Age={}", crate::auth::OAUTH_HANDOFF_SECS);
    if secure {
        cookie.push_str("; Secure");
    }
    let then = extract_cookie(&headers, THEN_COOKIE)
        .and_then(|t| percent_encoding::percent_decode_str(&t).decode_utf8().ok().map(|t| t.into_owned()))
        .filter(|t| sign_on_then(t).is_some());
    let clear_then = format!("{THEN_COOKIE}=; Path=/client/v4/auth/oauth/callback; HttpOnly; SameSite=Lax; Max-Age=0");
    match then {
        Some(then) => oauth_redirect_response(&format!("{then}&sso=1"), &[clear_oauth, clear_then, cookie]),
        None => oauth_redirect_response("/#/?oauth_handoff=1", &[clear_oauth, clear_then, cookie]),
    }
}

/// The cookie that carries an OAuth sign-in from the callback to the panel, and where it is sent.
const HANDOFF_COOKIE: &str = "fucf_handoff";
const HANDOFF_PATH: &str = "/client/v4/auth/oauth/handoff";

/// The panel trades the code the OAuth callback left in its cookie for the session. The cookie
/// is cleared whatever the outcome: a code is good for one try.
async fn oauth_handoff(State(st): St, axum::Extension(from): Caller, headers: axum::http::HeaderMap) -> Response {
    let code = extract_cookie(&headers, HANDOFF_COOKIE).unwrap_or_default();
    let mut res = match accounts_blocking(&st, move |accounts| Ok(accounts.oauth_redeem(&code, &from)?)).await {
        Ok(Login::Session(token, user)) => {
            push_auth_critical(&st).await;
            signed_in((token, user)).into_response()
        }
        // two-step verification is on for this user: the same second step as after a password
        Ok(Login::SecondStep { ticket, methods }) => {
            push_auth_critical(&st).await;
            ok(json!({ "second_step": { "ticket": ticket, "methods": methods } })).into_response()
        }
        Err(e) => e.into_response(),
    };
    if let Ok(v) = axum::http::HeaderValue::from_str(&format!("{HANDOFF_COOKIE}=; Path={HANDOFF_PATH}; HttpOnly; SameSite=Lax; Max-Age=0")) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    res
}

async fn get_oauth_config(State(st): St) -> ApiResult {
    let mut cfg = st.accounts.oauth_config();
    let has_secret = !cfg.client_secret.is_empty();
    if has_secret {
        cfg.client_secret = "***".into();
    }
    let mut val = serde_json::to_value(&cfg).unwrap_or_default();
    if let Some(o) = val.as_object_mut() {
        o.remove("sync");
        o.insert("has_client_secret".into(), json!(has_secret));
    }
    ok(val)
}

async fn put_oauth_config(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    let cfg: crate::auth::OAuthConfig = body(&bytes)?;
    let actor = who.email.clone();
    let mut updated = accounts_blocking(&st, move |accounts| Ok(accounts.set_oauth_config(cfg, &actor, &from)?)).await?;
    push_auth_critical(&st).await;
    let has_secret = !updated.client_secret.is_empty();
    if has_secret {
        updated.client_secret = "***".into();
    }
    let mut val = serde_json::to_value(&updated).unwrap_or_default();
    if let Some(o) = val.as_object_mut() {
        o.remove("sync");
        o.insert("has_client_secret".into(), json!(has_secret));
    }
    ok(val)
}

/// Who is signed in, and what protects the account.
async fn account(State(st): St, axum::Extension(who): Who) -> ApiResult {
    match &who.user_id {
        Some(id) => ok(st.accounts.me(id, who.session_id.as_deref()).ok_or(StoreError::NotFound)?),
        None => ok(json!({ "email": who.email, "role": who.role, "api_token": true, "initialized": st.accounts.initialized() })),
    }
}

async fn account_logout(State(st): St, axum::Extension(who): Who) -> ApiResult {
    if let Some(session) = who.session_id {
        accounts_blocking(&st, move |accounts| {
            accounts.logout(&session);
            Ok(())
        })
        .await?;
        push_auth_critical(&st).await;
    }
    ok(json!({}))
}

#[derive(Deserialize)]
struct PasswordBody {
    #[serde(default)]
    current: String,
    #[serde(default)]
    new: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    keep_tokens: bool,
}

async fn account_password(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let b: PasswordBody = body(&bytes)?;
    let revoked = hashing(&st, move |accounts| accounts.change_password(&who, &b.current, &b.new, b.keep_tokens, &from)).await?;
    push_auth_critical(&st).await;
    ok(json!({ "revoked_tokens": revoked }))
}

/// Start setting up an authenticator app: the secret, as text and as a QR code.
async fn totp_begin(State(st): St, axum::Extension(who): Who) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let issuer = st.store.deployment().brand().to_string();
    let (secret, uri) = accounts_blocking(&st, move |accounts| Ok(accounts.totp_begin_as(&who, &issuer)?)).await?;
    let uri_qr = uri.clone();
    let svg = tokio::task::spawn_blocking(move || -> Result<String, ApiError> {
        let qr = qrcode::QrCode::new(uri_qr.as_bytes()).map_err(|e| bad(e.to_string()))?;
        Ok(qr.render::<qrcode::render::svg::Color>().min_dimensions(200, 200).quiet_zone(true).build())
    })
    .await
    .map_err(|e| bad(e.to_string()))??;
    ok(json!({ "secret": secret, "uri": uri, "qr_svg": svg }))
}

async fn totp_enable(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let b: PasswordBody = body(&bytes)?;
    let codes = accounts_blocking(&st, move |accounts| Ok(accounts.totp_enable(&who, &b.code, &from)?)).await?;
    push_auth_critical(&st).await;
    ok(json!({ "backup_codes": codes }))
}

async fn two_factor_disable(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let b: PasswordBody = body(&bytes)?;
    hashing(&st, move |accounts| accounts.two_factor_disable(&who, &b.password, &from)).await?;
    push_auth_critical(&st).await;
    ok(json!({}))
}

/// Ten new backup codes; the ones before stop working.
async fn backup_codes(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let b: PasswordBody = body(&bytes)?;
    let codes = hashing(&st, move |accounts| accounts.backup_codes_regenerate(&who, &b.password, &from)).await?;
    push_auth_critical(&st).await;
    ok(json!({ "backup_codes": codes }))
}

async fn passkey_begin(State(st): St, axum::Extension(who): Who) -> ApiResult {
    ok(accounts_blocking(&st, move |accounts| Ok(accounts.passkey_register_begin(&who)?)).await?)
}

async fn passkey_add(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let reg = body::<Registration>(&bytes)?;
    let res = accounts_blocking(&st, move |accounts| Ok(accounts.passkey_register(&who, &reg, &from)?)).await?;
    push_auth_critical(&st).await;
    ok(res)
}

async fn passkey_delete(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, Path(id): Path<String>) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let del_id = id.clone();
    accounts_blocking(&st, move |accounts| Ok(accounts.passkey_delete(&who, &del_id, &from)?)).await?;
    push_auth_critical(&st).await;
    ok(json!({ "id": id }))
}

async fn session_delete(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let del_id = id.clone();
    accounts_blocking(&st, move |accounts| Ok(accounts.revoke_session(&who, &del_id)?)).await?;
    push_auth_critical(&st).await;
    ok(json!({ "id": id }))
}

async fn list_users(State(st): St) -> ApiResult {
    ok(Value::Array(st.accounts.users()))
}

#[derive(Deserialize)]
struct UserBody {
    email: Option<String>,
    role: Option<Role>,
    /// Left out: one is made up, and returned this once.
    password: Option<String>,
    disabled: Option<bool>,
    #[serde(default)]
    reset_password: bool,
    #[serde(default)]
    reset_two_factor: bool,
}

async fn create_user(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let b: UserBody = body(&bytes)?;
    let email = b.email.ok_or_else(|| bad("'email' is required"))?;
    let role = b.role.unwrap_or(Role::Viewer);
    let (user, generated) = hashing(&st, move |accounts| accounts.create_user(&email, role, b.password.as_deref(), &who.email, &from)).await?;
    push_auth_critical(&st).await;
    ok(json!({ "user": user, "password": generated }))
}

async fn update_user(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let b: UserBody = body(&bytes)?;
    let (user, generated) =
        hashing(&st, move |accounts| accounts.update_user(&id, b.role, b.disabled, b.reset_password, b.reset_two_factor, &who, &from)).await?;
    push_auth_critical(&st).await;
    // a new role: the zones of that user may or may not have private origins now
    restrict_origins(&st).await;
    ok(json!({ "user": user, "password": generated }))
}

/// The ids of the users who are administrators.
fn admin_ids(st: &ApiState) -> std::collections::HashSet<String> {
    st.accounts.users().iter().filter(|u| u["role"] == "admin").filter_map(|u| u["id"].as_str().map(str::to_string)).collect()
}

/// Bring the zones' `restricted_origins` in line with the accounts (see
/// `Store::restrict_origins_async`); on a node that does not hold the
/// accounts, nothing.
pub async fn restrict_origins(st: &ApiState) {
    if st.role.is_accelerate() || st.accounts.users().is_empty() {
        return;
    }
    match st.store.restrict_origins_async(admin_ids(st)).await {
        Ok(0) | Err(StoreError::ReadOnly) => {}
        Ok(n) => tracing::info!("{n} zone(s) changed whether their origins may be private (their owners' roles)"),
        Err(e) => tracing::warn!("could not update which zones may have private origins: {e:?}"),
    }
}

async fn delete_user(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, Path(id): Path<String>) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let del_id = id.clone();
    accounts_blocking(&st, move |accounts| Ok(accounts.delete_user(&del_id, &who, &from)?)).await?;
    push_auth_critical(&st).await;
    restrict_origins(&st).await;
    ok(json!({ "id": id }))
}

async fn audit(State(st): St) -> ApiResult {
    ok(Value::Array(st.accounts.audit()))
}

// ---------------------------------------------------------------- fleet ----

/// Every node of the fleet in detail: what it runs, how it is doing, where
/// it stands with the configuration and the release.
async fn fleet_overview(State(st): St) -> ApiResult {
    let (me, version, accel) = (st.node(), st.store.version(), st.role.is_accelerate());
    let target = st.releases.target();
    let configured = st.store.list_nodes();
    let mut names: Vec<String> = configured.iter().map(|n| n.name.clone()).collect();
    for known in std::iter::once(me.clone()).chain(st.fleet.all(&version).as_object().into_iter().flat_map(|peers| peers.keys().cloned())) {
        if !names.contains(&known) {
            names.push(known);
        }
    }
    let nodes: Vec<Value> = names
        .iter()
        .map(|name| {
            let own = *name == me;
            let peer = if own { None } else { st.fleet.status(name, &version) };
            let status = if own { st.info.status() } else { peer.as_ref().map(|p| p["status"].clone()).unwrap_or(Value::Null) };
            let exe = if own { st.info.updater.own().to_string() } else { peer.as_ref().and_then(|p| p["exe"].as_str()).unwrap_or_default().to_string() };
            let usage = if own { Some(st.limits.usage()) } else { st.fleet.usage(name) };
            let node_role = if own { st.role.as_str().to_string() } else { st.fleet.role(name) };
            json!({
                "name": name,
                "self": own,
                "role": node_role,
                "configured": configured.iter().find(|n| n.name == *name),
                "healthy": configured.iter().find(|n| n.name == *name).map_or_else(|| st.health.is_up(name), |n| st.health.is_up_node(n)),
                "online": own || peer.as_ref().is_some_and(|p| p["online"] == true),
                "in_sync": own || peer.as_ref().is_some_and(|p| p["in_sync"] == true),
                "config_version": if own { json!(version) } else { peer.as_ref().map(|p| p["version"].clone()).unwrap_or(Value::Null) },
                "last_seen": peer.as_ref().map(|p| p["last_seen"].clone()),
                "build": if own { json!(env!("CARGO_PKG_VERSION")) } else { peer.as_ref().map(|p| p["build"].clone()).unwrap_or(Value::Null) },
                "exe": exe,
                "takes_releases": if own { st.info.updater.enabled() } else { !exe.is_empty() },
                "on_release": target.as_ref().is_some_and(|(_, sha)| *sha == exe),
                "traffic": usage,
                "detected": crate::detect::summary(&status),
                "status": status,
            })
        })
        .collect();
    let peers = match &target {
        _ if accel => Vec::new(),
        Some((submission, sha256)) => st.fleet.rollout_views(&version, submission, sha256),
        None => st.fleet.rollout_views(&version, "", ""),
    };
    let acme_leader = crate::sync::acme_lease::preferred_leader(&me, &st.fleet.online_peers());
    ok(json!({
        "node": me,
        "role": st.role.as_str(),
        "writable": !accel,
        "config_version": version,
        "sync_rev": st.store.current_rev(),
        "acme_leader": acme_leader,
        "nodes": nodes,
        "actions": crate::node::ACTIONS,
        "release": st.releases.status(&me, &peers),
    }))
}

#[derive(Deserialize)]
struct ActionBody {
    action: String,
}

/// Tell a node to do something: this one at once, a peer when it next
/// gets in touch (within seconds).
async fn fleet_action(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, Path(node): Path<String>, bytes: Bytes) -> ApiResult {
    let b: ActionBody = body(&bytes)?;
    if !crate::node::ACTIONS.contains(&b.action.as_str()) {
        return Err(bad(format!("'{}' is not something a node can be told to do ({})", b.action, crate::node::ACTIONS.join(", "))));
    }
    let said = if node == st.node() {
        st.info.run(&b.action).await.map_err(bad)?
    } else {
        if st.role.is_accelerate() {
            return Err(StoreError::ReadOnly.into());
        }
        if !st.fleet.status(&node, &st.store.version()).is_some_and(|p| p["online"] == true) {
            return Err(ApiError(StatusCode::CONFLICT, 1006, format!("{node} is not in touch with this node right now")));
        }
        st.fleet.command(&node, &b.action);
        format!("{node} is told when it next gets in touch (within half a minute)")
    };
    let note_text = format!("{node}: {}", b.action);
    let _ = accounts_blocking(&st, move |accounts| {
        accounts.note(&who, "node.action", note_text, &from);
        Ok(())
    })
    .await;
    ok(json!({ "node": node, "action": b.action, "message": said }))
}

#[derive(Deserialize)]
struct DetectApplyBody {
    fields: Vec<String>,
}

/// What `POST /fleet/{node}/detect/apply` may copy from a node's detection.
const DETECT_FIELDS: [&str; 5] = ["colo", "ipv4", "ipv6", "continents", "dc"];

/// Overwrite the chosen fields of a node's record with what the node last
/// detected about itself (see crate::detect): the administrator's explicit
/// choice, field by field.
async fn fleet_detect_apply(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, Path(node): Path<String>, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let b: DetectApplyBody = body(&bytes)?;
    if b.fields.is_empty() || b.fields.len() > DETECT_FIELDS.len() {
        return Err(bad(format!("fields: name one or more of {}", DETECT_FIELDS.join(", "))));
    }
    if let Some(f) = b.fields.iter().find(|f| !DETECT_FIELDS.contains(&f.as_str())) {
        return Err(bad(format!("'{f}' cannot be taken from the detection (use {})", DETECT_FIELDS.join(", "))));
    }
    let nodes = st.store.list_nodes();
    let record = nodes.iter().find(|n| n.name == node).ok_or(StoreError::NotFound)?;
    let status = if node == st.node() {
        st.info.status_async().await
    } else {
        st.fleet.status(&node, &st.store.version()).map(|p| p["status"].clone()).unwrap_or(Value::Null)
    };
    // what a node says of itself is checked as anything else that comes from outside
    let det = serde_json::from_value::<crate::detect::Detection>(status["detected"].clone()).ok().filter(|_| status["detected"].is_object());
    let Some(det) = det else {
        return Err(ApiError(StatusCode::CONFLICT, 1006, format!("{node} has not reported what it detected (yet)")));
    };
    let missing = |field: &str| ApiError(StatusCode::CONFLICT, 1006, format!("{node} detected no usable {field}"));
    let taken_by_other = |ip: std::net::IpAddr| nodes.iter().find(|n| n.id != record.id && (n.ipv4.map(Into::into) == Some(ip) || n.ipv6.map(Into::into) == Some(ip)));
    let mut patch = serde_json::Map::new();
    for field in &b.fields {
        let value = match field.as_str() {
            "colo" => json!(det.colo.as_deref().and_then(crate::detect::airports::by_code).ok_or_else(|| missing("colo"))?.iata),
            "ipv4" | "ipv6" => {
                let ip = if field == "ipv4" { det.ipv4.map(std::net::IpAddr::V4) } else { det.ipv6.map(std::net::IpAddr::V6) };
                let ip = ip.filter(|ip| crate::detect::is_public(*ip)).ok_or_else(|| missing(field))?;
                if let Some(other) = taken_by_other(ip) {
                    return Err(ApiError(StatusCode::CONFLICT, 1006, format!("{ip} is {}'s address", other.name)));
                }
                json!(ip)
            }
            "continents" => json!([det.continent.as_deref().filter(|c| crate::geo::CONTINENTS.contains(c)).ok_or_else(|| missing("continent"))?]),
            _ => json!(det.dc_suggestion.filter(|d| (1..=999).contains(d)).ok_or_else(|| missing("dc"))?),
        };
        patch.insert(field.clone(), value);
    }
    let patch = Value::Object(patch);
    let saved = st.store.save_node_async(Some(&record.id), patch.clone()).await?;
    if let Some(sync) = &st.sync {
        sync.wake_push();
    }
    let note_text = format!("{node}: {patch}");
    let _ = accounts_blocking(&st, move |accounts| {
        accounts.note(&who, "node.detect_apply", note_text, &from);
        Ok(())
    })
    .await;
    ok(json!({ "node": saved, "applied": patch }))
}

/// `GET /fleet/airports?code=NRT` (one airport) or `?lat=..&lon=..` (the
/// airport a place would be named after, and the nearest few).
async fn fleet_airports(Query(q): Params) -> ApiResult {
    use crate::detect::airports;
    if let Some(code) = q.get("code") {
        let a = airports::by_code(code).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, 1003, format!("no airport with IATA code '{}'", code.chars().take(8).collect::<String>())))?;
        return ok(json!(a));
    }
    let coord = |key: &str| q.get(key).and_then(|v| v.trim().parse::<f64>().ok());
    let (Some(lat), Some(lon)) = (coord("lat"), coord("lon")) else {
        return Err(bad("give code=<IATA>, or lat=<degrees>&lon=<degrees>"));
    };
    let near = airports::nearest(lat, lon).ok_or_else(|| bad("lat must be within -90..90 and lon within -180..180"))?;
    let nearby: Vec<Value> = airports::nearest_list(lat, lon, 5).into_iter().map(|(a, km)| json!({ "airport": a, "km": km.round() })).collect();
    ok(json!({ "airport": near.airport, "km": near.km.round(), "close": near.close, "nearby": nearby }))
}

#[derive(Deserialize)]
struct LocateBody {
    ip: String,
}

/// `POST /fleet/locate {"ip": ".."}`: where GeoIP puts an address and the
/// airport that place is named after, as a new node there would be (the
/// panel's add-node dialog).
async fn fleet_locate(State(st): St, bytes: Bytes) -> ApiResult {
    let b: LocateBody = body(&bytes)?;
    let ip = b.ip.trim().parse::<std::net::IpAddr>().map_err(|_| bad("ip: not an IP address"))?.to_canonical();
    if !crate::detect::is_public(ip) {
        return Err(bad(format!("{ip} is not a public address")));
    }
    let geo = st.edge.geo.get();
    let place = geo.and_then(|g| crate::detect::place_of(g, ip));
    let located = crate::detect::locate(None, place.as_ref());
    let nodes = st.store.list_nodes();
    let dc = located.colo.as_deref().map(|colo| crate::detect::register::dc_for(&nodes, None, colo, None));
    ok(json!({
        "ip": ip,
        "geoip": geo.is_some_and(|g| g.has_country_db()),
        "latitude": place.as_ref().filter(|p| p.city.is_some()).map(|p| p.latitude),
        "longitude": place.as_ref().filter(|p| p.city.is_some()).map(|p| p.longitude),
        "accuracy_km": place.as_ref().and_then(|p| p.accuracy_km),
        "city": located.city,
        "country": located.country,
        "continent": located.continent,
        "continents": located.continent.iter().collect::<Vec<_>>(),
        "colo": located.colo,
        "colo_source": located.source,
        "confidence": located.confidence,
        "airport": located.colo.as_deref().and_then(crate::detect::airports::by_code),
        "dc_suggestion": dc,
        "used_by": nodes.iter().find(|n| n.ipv4.map(Into::into) == Some(ip) || n.ipv6.map(Into::into) == Some(ip)).map(|n| &n.name),
    }))
}

async fn verify_token(State(st): St, axum::Extension(who): Who) -> ApiResult {
    match &who.grant {
        Some(g) => {
            let view = st.accounts.token_view(&who, &g.token_id)?;
            ok(json!({ "id": g.token_id, "status": "active", "not_before": view["not_before"], "expires_on": view["expires_on"] }))
        }
        None => ok(json!({ "status": "active" })),
    }
}

/// `GET /backup`: everything the fleet replicates, as this node has it
/// (see crate::backup), to keep somewhere else.
async fn get_backup(State(st): St) -> Result<Response, ApiError> {
    let mut providers: Vec<Arc<dyn SyncProvider>> = vec![st.store.clone(), st.accounts.clone()];
    providers.extend(st.providers.iter().cloned());
    let node = st.node();
    let bytes = tokio::task::spawn_blocking(move || crate::backup::take(&providers, &node))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    let name = format!("attachment; filename=\"fucf-backup-{}.json.gz\"", chrono::Utc::now().format("%Y%m%dT%H%M%SZ"));
    let headers = [(header::CONTENT_TYPE, "application/gzip".to_string()), (header::CONTENT_DISPOSITION, name), (header::CACHE_CONTROL, "no-store".to_string())];
    Ok((headers, bytes).into_response())
}

/// `/user`: who the credentials belong to.
async fn user_details(axum::Extension(who): Who) -> ApiResult {
    ok(json!({
        "id": who.user_id, "email": who.email, "role": who.role,
        "has_pro_zones": false, "has_business_zones": false, "has_enterprise_zones": false, "suspended": false,
        "two_factor_authentication_enabled": false,
    }))
}

fn account_json() -> Value {
    json!({
        "id": crate::tokens::account_id(), "name": crate::tokens::ACCOUNT_NAME, "type": "standard",
        "settings": { "enforce_twofactor": false }, "created_on": "2026-01-01T00:00:00Z",
    })
}

async fn list_accounts(Query(q): Params) -> ApiResult {
    paginated(vec![account_json()], &q, 20)
}

async fn get_account(Path(account_id): Path<String>) -> ApiResult {
    if account_id != crate::tokens::account_id() {
        return Err(StoreError::NotFound.into());
    }
    ok(account_json())
}

async fn permission_groups(Query(q): Params) -> ApiResult {
    paginated(crate::tokens::groups_json(), &q, 100)
}

async fn list_tokens(State(st): St, axum::Extension(who): Who, Query(q): Params) -> ApiResult {
    paginated(st.accounts.tokens(&who), &q, 20)
}

async fn get_token(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    ok(st.accounts.token_view(&who, &id)?)
}

fn writable(st: &ApiState) -> Result<(), ApiError> {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    Ok(())
}

async fn create_token(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    writable(&st)?;
    let spec: TokenSpec = body(&bytes)?;
    let (mut view, value) = accounts_blocking(&st, move |accounts| Ok(accounts.create_token(&who, spec, &from)?)).await?;
    push_auth_critical(&st).await;
    view["value"] = json!(value);
    ok(view)
}

async fn update_token(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    writable(&st)?;
    let spec: TokenSpec = body(&bytes)?;
    let view = accounts_blocking(&st, move |accounts| Ok(accounts.update_token(&who, &id, spec, &from)?)).await?;
    push_auth_critical(&st).await;
    ok(view)
}

async fn roll_token(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, Path(id): Path<String>) -> ApiResult {
    writable(&st)?;
    let value = accounts_blocking(&st, move |accounts| Ok(accounts.roll_token(&who, &id, &from)?)).await?;
    push_auth_critical(&st).await;
    ok(json!(value))
}

async fn delete_token(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, Path(id): Path<String>) -> ApiResult {
    writable(&st)?;
    let gone = id.clone();
    accounts_blocking(&st, move |accounts| Ok(accounts.delete_token(&who, &gone, &from)?)).await?;
    push_auth_critical(&st).await;
    ok(json!({ "id": id }))
}

#[derive(Deserialize)]
struct ApiKeyBody {
    #[serde(default)]
    password: String,
    #[serde(default)]
    remove: bool,
}

/// A new Global API Key for oneself (`remove` takes it away); the password again.
async fn roll_api_key(State(st): St, axum::Extension(who): Who, axum::Extension(from): Caller, bytes: Bytes) -> ApiResult {
    writable(&st)?;
    let b: ApiKeyBody = body(&bytes)?;
    let key = hashing(&st, move |accounts| accounts.roll_api_key(&who, &b.password, b.remove, &from)).await?;
    push_auth_critical(&st).await;
    ok(json!({ "api_key": key }))
}

// --------------------------------------------------------------- zones ----

fn zone_json(z: &Zone) -> Value {
    let a = z.activation.as_ref();
    json!({
        // (a zone that never had to wait is as old as its activation)
        "activated_on": if z.waiting() { None } else { Some(a.map(|a| &a.activated_on).filter(|at| !at.is_empty()).unwrap_or(&z.created_on)) },
        "original_name_servers": a.and_then(|a| a.first.as_ref()),
        "verification_key": a.map(|a| &a.txt).filter(|t| !t.is_empty()),
        "https_when_ready": z.https_when_ready,
        "id": z.id, "name": z.name, "status": z.status, "paused": z.paused, "type": z.kind,
        "settings": z.settings,
        "name_servers": z.name_servers, "created_on": z.created_on, "modified_on": z.modified_on,
        "owner": { "id": z.owner, "type": "user" },
        "account": { "id": crate::tokens::account_id(), "name": crate::tokens::ACCOUNT_NAME },
        "plan": { "id": "free", "name": "Free Website", "price": 0, "currency": "USD", "is_subscribed": true, "can_subscribe": false },
        "permissions": [],
    })
}

async fn list_zones(State(st): St, axum::Extension(who): Who, Query(q): Params) -> ApiResult {
    let name = q.get("name").map(|n| n.trim_end_matches('.').to_ascii_lowercase());
    let status = q.get("status");
    let zones = st.store.list_zones();
    let items = zones
        .iter()
        .filter(|z| name.as_ref().is_none_or(|n| &z.name == n))
        .filter(|z| status.is_none_or(|s| &z.status == s))
        // a token sees the zones it names; nobody but administrators sees other users' zones
        .filter(|z| !who.scoped() || who.grant.as_ref().is_some_and(|g| g.sees_zone(&z.id)))
        .filter(|z| crate::tenancy::may_see(&who, z.owner.as_deref()))
        .map(|z| zone_with_activation(&st, z))
        .collect();
    paginated(items, &q, 20)
}

#[derive(Deserialize)]
struct ZoneBody {
    name: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    paused: Option<bool>,
    /// `{"owner": {"id": "<user id>"}}`, `{"owner": "<user id>"}`, or
    /// null (the administrators' only); administrators alone may send it.
    #[serde(default, deserialize_with = "present")]
    owner: Option<Value>,
}

/// A field that is there, even as null, is `Some` (null included).
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// The zone belongs to whoever makes it (crate::tenancy); one made by
/// somebody who is not an administrator may not overlap another user's.
async fn create_zone(State(st): St, axum::Extension(who): Who, bytes: Bytes) -> ApiResult {
    let b: ZoneBody = body(&bytes)?;
    let name = b.name.ok_or_else(|| bad("'name' is required"))?;
    if b.owner.is_some() {
        return Err(bad("a new zone belongs to whoever makes it: an administrator gives it to somebody else with PATCH"));
    }
    let guarded = who.role != Role::Admin;
    let zone = st.store.create_zone_owned_async(&name, b.kind.as_deref().unwrap_or("full"), who.user_id.clone(), guarded).await?;
    look_soon(&st, &zone);
    ok(zone_with_activation(&st, &zone))
}

/// A zone that waits is looked at for the first time right away, so that
/// what its domain names before the owner changes it is known.
fn look_soon(st: &Arc<ApiState>, zone: &Zone) {
    if zone.waiting() {
        let (check, id) = (st.zone_check.clone(), zone.id.clone());
        tokio::spawn(async move { check.look_now(&id).await });
    }
}

/// The name servers a zone's domain may be handed to.
fn zone_ns(st: &ApiState, z: &Zone) -> Vec<String> {
    crate::zonecheck::public_names(if z.name_servers.is_empty() { st.store.name_servers() } else { z.name_servers.clone() })
}

fn zone_with_activation(st: &ApiState, z: &Zone) -> Value {
    let mut v = zone_json(z);
    v["activation"] = crate::zonecheck::view(z, &zone_ns(st, z));
    v
}

async fn get_zone(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(zone_with_activation(&st, &st.store.get_zone(&zone_id)?))
}

fn activation_answer(st: &ApiState, z: &Zone, look: Option<&crate::zonecheck::Look>) -> Value {
    use crate::zonecheck::parent::Seen;
    let mut v = json!({
        "id": z.id, "name": z.name, "type": z.kind, "status": z.status,
        "activation": crate::zonecheck::view(z, &zone_ns(st, z)),
    });
    if let Some(look) = look {
        v["check"] = match &look.result {
            Ok(Seen::Names { names, ours, above, missing, .. }) => json!({ "name_servers": names, "ours": ours, "above": above, "domain_exists": !missing, "error": null }),
            Ok(Seen::Txt(values)) => json!({ "txt": values.iter().take(20).collect::<Vec<_>>(), "error": null }),
            Err(e) => json!({ "error": e }),
        };
        v["check"]["checked_on"] = json!(crate::store::rfc3339(look.at));
    }
    v
}

/// What is known of a zone's delegation; nothing is looked up.
async fn get_activation(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(activation_answer(&st, &st.store.get_zone(&zone_id)?, None))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ActivationBody {
    /// Administrators: serve the zone without its domain having been seen handed over.
    skip: bool,
}

/// Look at the zone's delegation now, and act on it (Cloudflare's "check
/// nameservers now"); a look a few seconds old stands for this one.
async fn check_activation(State(st): St, axum::Extension(who): Who, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let b: ActivationBody = if bytes.iter().all(u8::is_ascii_whitespace) { Default::default() } else { body(&bytes)? };
    let zone = st.store.get_zone(&zone_id)?;
    if b.skip {
        if who.role != Role::Admin {
            return Err(ApiError(StatusCode::FORBIDDEN, 2010, "only administrators make a zone active without its name servers having been seen".into()));
        }
        if zone.kind == "cert" {
            return Err(bad("a certificate-only zone is not served: there is nothing to verify"));
        }
        return ok(activation_answer(&st, &st.store.skip_zone_check_async(&zone_id).await?, None));
    }
    if !st.zone_check.may_ask(who.user_id.as_deref().unwrap_or("")) {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, 2002, "too many checks: wait a few minutes".into()));
    }
    let look = st.zone_check.look_now(&zone_id).await;
    ok(activation_answer(&st, &st.store.get_zone(&zone_id)?, look.as_ref()))
}

/// The user id a PATCH gives a zone to: none for null or "".
fn owner_of(v: &Value, users: &[Value]) -> Result<Option<String>, ApiError> {
    let id = match v {
        Value::Null => return Ok(None),
        Value::String(s) => s.as_str(),
        Value::Object(o) => match o.get("id") {
            Some(Value::Null) => return Ok(None),
            Some(Value::String(s)) => s.as_str(),
            _ => return Err(bad("'owner' must be a user id, {\"id\": \"<user id>\"} or null")),
        },
        _ => return Err(bad("'owner' must be a user id, {\"id\": \"<user id>\"} or null")),
    };
    if id.is_empty() {
        return Ok(None);
    }
    if !users.iter().any(|u| u["id"] == id) {
        return Err(bad(format!("no user with the id '{id}'")));
    }
    Ok(Some(id.to_string()))
}

async fn patch_zone(State(st): St, axum::Extension(who): Who, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let b: ZoneBody = body(&bytes)?;
    // checked before anything changes, so a refused owner changes nothing else either
    let owner = match &b.owner {
        Some(_) if who.role != Role::Admin => {
            return Err(ApiError(StatusCode::FORBIDDEN, 2010, "only administrators change who a zone belongs to".into()));
        }
        Some(v) => Some(owner_of(v, &st.accounts.users())?),
        None => None,
    };
    st.store.get_zone(&zone_id)?;
    if let Some(owner) = owner {
        let restricted = owner.as_ref().is_some_and(|o| !admin_ids(&st).contains(o));
        st.store.set_zone_owner_async(&zone_id, owner, restricted).await?;
    }
    if let Some(kind) = &b.kind {
        st.store.set_zone_kind_async(&zone_id, kind).await?;
    }
    let zone = match b.paused {
        Some(p) => st.store.set_zone_paused_async(&zone_id, p).await?,
        None => st.store.get_zone(&zone_id)?,
    };
    if b.kind.is_some() {
        look_soon(&st, &zone);
    }
    ok(zone_with_activation(&st, &zone))
}

async fn delete_zone(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    st.store.delete_zone_async(&zone_id).await?;
    ok(json!({ "id": zone_id }))
}

// ------------------------------------------------------------- records ----

fn record_json(z: &Zone, r: &Record) -> Value {
    let mut v = json!({
        "id": r.id, "zone_id": r.zone_id, "zone_name": z.name, "name": r.name, "type": r.rtype,
        "content": r.content, "ttl": r.ttl, "proxied": r.proxied, "proxiable": proxiable(&r.rtype),
        "comment": r.comment, "origin": r.origin, "created_on": r.created_on, "modified_on": r.modified_on,
        "tags": [], "settings": {}, "locked": false,
        "meta": { "auto_added": false, "managed_by_apps": false, "managed_by_argo_tunnel": false },
    });
    if let Some(p) = r.priority {
        v["priority"] = json!(p);
    }
    v
}

#[derive(Deserialize)]
struct RecordBody {
    #[serde(rename = "type")]
    rtype: Option<String>,
    name: Option<String>,
    content: Option<String>,
    ttl: Option<u32>,
    priority: Option<u16>,
    proxied: Option<bool>,
    comment: Option<String>,
    /// Origin options of a proxied record; an empty object removes them.
    origin: Option<RecordOrigin>,
    /// Cloudflare's structured content (SRV, CAA), used when there is no `content`.
    data: Option<Value>,
}

/// Cloudflare's `data` for SRV and CAA records as content (and priority).
fn content_of_data(rtype: &str, data: &Value) -> Result<(String, Option<u16>), ApiError> {
    let num = |k: &str| data[k].as_u64().ok_or_else(|| bad(format!("data.{k} must be a number")));
    let text = |k: &str| data[k].as_str().map(str::to_string).ok_or_else(|| bad(format!("data.{k} must be text")));
    match rtype.to_ascii_uppercase().as_str() {
        "SRV" => {
            let priority = u16::try_from(num("priority")?).map_err(|_| bad("data.priority is too large"))?;
            Ok((format!("{} {} {}", num("weight")?, num("port")?, text("target")?), Some(priority)))
        }
        "CAA" => Ok((format!("{} {} \"{}\"", num("flags")?, text("tag")?, text("value")?.replace('"', "")), None)),
        other => Err(bad(format!("'data' is for SRV and CAA records here, not {other}: use 'content'"))),
    }
}

impl RecordBody {
    /// Build a full record, taking missing fields from `base` (PATCH) or
    /// requiring them (POST/PUT).
    fn into_input(mut self, base: Option<&Record>) -> Result<RecordInput, ApiError> {
        let need = |v: Option<String>, old: Option<&String>, field: &str| {
            v.or_else(|| old.cloned()).ok_or_else(|| bad(format!("'{field}' is required")))
        };
        if let (None, Some(data)) = (&self.content, &self.data) {
            let rtype = self.rtype.clone().or_else(|| base.map(|b| b.rtype.clone())).unwrap_or_default();
            let (content, priority) = content_of_data(&rtype, data)?;
            self.content = Some(content);
            self.priority = self.priority.or(priority);
        }
        Ok(RecordInput {
            rtype: need(self.rtype, base.map(|b| &b.rtype), "type")?,
            name: need(self.name, base.map(|b| &b.name), "name")?,
            content: need(self.content, base.map(|b| &b.content), "content")?,
            ttl: self.ttl.or(base.map(|b| b.ttl)).unwrap_or(1),
            priority: self.priority.or(base.and_then(|b| b.priority)),
            proxied: self.proxied.or(base.map(|b| b.proxied)).unwrap_or(false),
            comment: self.comment.or(base.and_then(|b| b.comment.clone())),
            origin: self.origin.or(base.and_then(|b| b.origin.clone())),
        })
    }
}

type RecordTest = Box<dyn Fn(&Record) -> bool>;

/// Cloudflare's record filters: `type`, `proxied`, `search`, and for name,
/// content and comment `x`, `x.exact`, `x.contains`, `x.startswith`,
/// `x.endswith` (comment also `.present` / `.absent`); `match=any|all`.
fn record_tests(q: &HashMap<String, String>) -> Result<Vec<RecordTest>, ApiError> {
    let mut tests: Vec<RecordTest> = Vec::new();
    let fields: [(&str, fn(&Record) -> String); 3] = [
        ("name", |r| r.name.clone()),
        ("content", |r| r.content.clone()),
        ("comment", |r| r.comment.clone().unwrap_or_default()),
    ];
    for (field, get) in fields {
        for (key, raw) in q {
            let Some(rest) = key.strip_prefix(field) else { continue };
            let op = match rest {
                "" => "exact",
                _ => match rest.strip_prefix('.') {
                    Some(op) => op,
                    None => continue,
                },
            };
            // content compares as given; names and comments regardless of case
            let fold = |v: &str| if field == "content" { v.to_string() } else { v.to_ascii_lowercase() };
            let want = if field == "name" { fold(raw.trim_end_matches('.')) } else { fold(raw) };
            let test: RecordTest = match op {
                "exact" => Box::new(move |r| fold_of(field, &get(r)) == want),
                "contains" => Box::new(move |r| fold_of(field, &get(r)).contains(&want)),
                "startswith" => Box::new(move |r| fold_of(field, &get(r)).starts_with(&want)),
                "endswith" => Box::new(move |r| fold_of(field, &get(r)).ends_with(&want)),
                "present" => Box::new(move |r| !get(r).is_empty()),
                "absent" => Box::new(move |r| get(r).is_empty()),
                _ => return Err(bad(format!("unknown filter '{key}'"))),
            };
            tests.push(test);
        }
    }
    if let Some(t) = q.get("type") {
        let t = t.to_ascii_uppercase();
        tests.push(Box::new(move |r| r.rtype == t));
    }
    if let Some(p) = q.get("proxied") {
        let p = p == "true";
        tests.push(Box::new(move |r| r.proxied == p));
    }
    if let Some(s) = q.get("search").map(|s| s.to_ascii_lowercase()).filter(|s| !s.is_empty()) {
        tests.push(Box::new(move |r| {
            r.name.contains(&s) || r.content.to_ascii_lowercase().contains(&s) || r.comment.as_deref().is_some_and(|c| c.to_ascii_lowercase().contains(&s))
        }));
    }
    Ok(tests)
}

fn fold_of(field: &str, v: &str) -> String {
    if field == "content" {
        v.to_string()
    } else {
        v.to_ascii_lowercase()
    }
}

async fn list_records(State(st): St, Path(zone_id): Path<String>, Query(q): Params) -> ApiResult {
    let (zone, mut records) = st.store.list_records(&zone_id)?;
    let tests = record_tests(&q)?;
    let any = q.get("match").is_some_and(|m| m == "any");
    records.retain(|r| tests.is_empty() || if any { tests.iter().any(|t| t(r)) } else { tests.iter().all(|t| t(r)) });
    match q.get("order").map(String::as_str) {
        Some("type") => records.sort_by(|a, b| a.rtype.cmp(&b.rtype).then(a.name.cmp(&b.name))),
        Some("name") => records.sort_by(|a, b| a.name.cmp(&b.name).then(a.rtype.cmp(&b.rtype))),
        Some("content") => records.sort_by(|a, b| a.content.cmp(&b.content)),
        Some("ttl") => records.sort_by_key(|r| r.ttl),
        Some("proxied") => records.sort_by_key(|r| r.proxied),
        _ => {}
    }
    if q.get("direction").is_some_and(|d| d == "desc") {
        records.reverse();
    }
    let items = records.iter().map(|r| record_json(&zone, r)).collect();
    paginated(items, &q, 100)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct BatchBody {
    deletes: Vec<Value>,
    patches: Vec<Value>,
    puts: Vec<Value>,
    posts: Vec<Value>,
}

/// `POST /dns_records/batch`: deletes, then patches, puts and posts, in
/// that order, as one change: should one of them fail, none is made (the
/// error says which), as Cloudflare's batch does.
async fn batch_records(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    use crate::store::RecordChange;
    let b: BatchBody = body(&bytes)?;
    if b.deletes.len() + b.patches.len() + b.puts.len() + b.posts.len() > 1000 {
        return Err(bad("at most 1000 changes in one batch"));
    }
    let id_of = |v: &Value, at: &str| v["id"].as_str().map(str::to_string).ok_or_else(|| bad(format!("{at}: 'id' is required")));
    // everything is read and checked first, against the zone as it is now
    st.store.get_zone(&zone_id)?;
    let exists = |id: &str| st.store.with_data(|d| d.records.iter().any(|r| r.zone_id == zone_id && r.id == id));
    let missing = |what: String| bad(format!("{what}: {}", ApiError::from(StoreError::RecordNotFound).2));
    let mut changes = Vec::with_capacity(b.deletes.len() + b.patches.len() + b.puts.len() + b.posts.len());
    let mut places = Vec::with_capacity(changes.capacity());
    let mut parsed_patches = Vec::new();
    for (i, v) in b.patches.iter().enumerate() {
        let id = id_of(v, &format!("patches[{i}]"))?;
        let rb: RecordBody = serde_json::from_value(v.clone()).map_err(|e| bad(format!("patches[{i}]: {e}")))?;
        parsed_patches.push((id, rb));
    }
    let mut parsed_puts = Vec::new();
    for (i, v) in b.puts.iter().enumerate() {
        let id = id_of(v, &format!("puts[{i}]"))?;
        let rb: RecordBody = serde_json::from_value(v.clone()).map_err(|e| bad(format!("puts[{i}]: {e}")))?;
        if !exists(&id) {
            return Err(missing(format!("puts: {id}")));
        }
        // what a PUT needs is all there (its origin options come from the record as it is then)
        let sent_origin = rb.origin.is_some();
        let input = rb.into_input(None).map_err(|e| bad(format!("puts[{i}]: {}", e.2)))?;
        parsed_puts.push((id, input, sent_origin));
    }
    let mut parsed_posts = Vec::new();
    for (i, v) in b.posts.iter().enumerate() {
        let rb: RecordBody = serde_json::from_value(v.clone()).map_err(|e| bad(format!("posts[{i}]: {e}")))?;
        parsed_posts.push(rb.into_input(None).map_err(|e| bad(format!("posts[{i}]: {}", e.2)))?);
    }
    for (i, v) in b.deletes.iter().enumerate() {
        let id = id_of(v, &format!("deletes[{i}]"))?;
        if !exists(&id) {
            return Err(missing(format!("deletes[{i}]")));
        }
        changes.push(RecordChange::Delete(id));
        places.push(("deletes", i));
    }
    for (id, _) in &parsed_patches {
        if !exists(id) {
            return Err(missing(format!("patches: {id}")));
        }
    }
    for (i, (id, rb)) in parsed_patches.into_iter().enumerate() {
        // a patch fills in what it leaves out from the record as it is at its turn
        changes.push(RecordChange::Update(
            id,
            Box::new(move |existing: &Record| rb.into_input(Some(existing)).map_err(|e| StoreError::Invalid(format!("patches[{i}]: {}", e.2)))),
        ));
        places.push(("patches", i));
    }
    for (i, (id, input, sent_origin)) in parsed_puts.into_iter().enumerate() {
        changes.push(RecordChange::Update(id, Box::new(move |existing: &Record| Ok(put_origin(input, sent_origin, existing)))));
        places.push(("puts", i));
    }
    for (i, input) in parsed_posts.into_iter().enumerate() {
        changes.push(RecordChange::Create(input));
        places.push(("posts", i));
    }
    let done = st.store.batch_records_async(&zone_id, changes).await.map_err(|(at, e)| {
        let e = ApiError::from(e);
        match at.and_then(|at| places.get(at)) {
            // (a patch's own error already says where it is)
            Some((what, i)) if !e.2.starts_with(&format!("{what}[{i}]")) => ApiError(e.0, e.1, format!("{what}[{i}]: {} (no change was made)", e.2)),
            _ => ApiError(e.0, e.1, format!("{} (no change was made)", e.2)),
        }
    })?;
    let mut out = json!({ "deletes": [], "patches": [], "puts": [], "posts": [] });
    for ((what, _), (zone, rec)) in places.iter().zip(&done) {
        out[*what].as_array_mut().unwrap().push(record_json(zone, rec));
    }
    ok(out)
}

/// A PUT: the whole record as given, as Cloudflare takes it, except the
/// origin options, which Cloudflare's API has no field for. A client
/// written for Cloudflare (a DDNS client: GET the record, set its
/// content, PUT it back) never sends them and would otherwise wipe them,
/// and with them the tunnel a fallback record turns to and the origin's
/// port. They stay while the record is still of its type and proxied;
/// `"origin": {}` removes them.
fn put_origin(mut input: RecordInput, sent_origin: bool, existing: &Record) -> RecordInput {
    if !sent_origin && input.proxied && input.rtype.eq_ignore_ascii_case(&existing.rtype) {
        input.origin = existing.origin.clone();
    }
    input
}

/// A name as it goes in a zone file.
fn dotted(name: &str) -> String {
    if name.is_empty() {
        ".".into()
    } else {
        format!("{}.", name.trim_end_matches('.'))
    }
}

/// `GET /dns_records/export`: the zone as a BIND file (Cloudflare's
/// `cf_tags=cf-proxied:true` marks the proxied ones).
async fn export_records(State(st): St, Path(zone_id): Path<String>) -> Result<Response, ApiError> {
    let (zone, records) = st.store.list_records(&zone_id)?;
    let mut out = format!(";;\n;; Domain:     {}.\n;; Exported:   {}\n;;\n$ORIGIN {}.\n", zone.name, crate::store::now(), zone.name);
    // (a NODE record names a node of the fleet: no BIND record)
    for r in records.iter().filter(|r| r.rtype != crate::store::NODE) {
        let ttl = if r.ttl == 1 { 300 } else { r.ttl };
        let content = match r.rtype.as_str() {
            "CNAME" | "NS" | "PTR" => dotted(&r.content),
            "MX" => format!("{} {}", r.priority.unwrap_or(10), dotted(&r.content)),
            "SRV" => {
                let f: Vec<&str> = r.content.split_whitespace().collect();
                match (f.len(), r.priority) {
                    (3, Some(p)) => format!("{p} {} {} {}", f[0], f[1], dotted(f[2])),
                    (4, _) => format!("{} {} {} {}", f[0], f[1], f[2], dotted(f[3])),
                    _ => r.content.clone(),
                }
            }
            "TXT" if !r.content.starts_with('"') => format!("\"{}\"", r.content.replace('\\', "\\\\").replace('"', "\\\"")),
            _ => r.content.clone(),
        };
        let mut tags = Vec::new();
        if r.proxied {
            tags.push("cf_tags=cf-proxied:true".to_string());
        }
        if let Some(c) = r.comment.as_deref().filter(|c| !c.is_empty()) {
            tags.push(c.replace('\n', " "));
        }
        let note = if tags.is_empty() { String::new() } else { format!(" ; {}", tags.join(" ")) };
        out.push_str(&format!("{}\t{ttl}\tIN\t{}\t{content}{note}\n", dotted(&r.name), r.rtype));
    }
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], out).into_response())
}

/// Words of a zone file line, quotes kept together; what follows `;` is the note.
fn zone_words(line: &str) -> (Vec<String>, String) {
    let (mut words, mut cur, mut quoted, mut escaped) = (Vec::new(), String::new(), false, false);
    for (i, c) in line.char_indices() {
        if escaped {
            cur.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => {
                cur.push(c);
                escaped = true;
            }
            '"' => {
                cur.push(c);
                quoted = !quoted;
            }
            ';' if !quoted => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                return (words, line[i + 1..].trim().to_string());
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    (words, String::new())
}

/// A zone file line without its note and without parentheses outside
/// quotes; the note; whether a parenthesis is still open.
fn without_parens(line: &str) -> (String, String, bool) {
    let (mut out, mut depth, mut quoted, mut escaped) = (String::new(), 0i32, false, false);
    for (i, c) in line.char_indices() {
        if escaped {
            out.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => {
                out.push(c);
                escaped = true;
            }
            '"' => {
                out.push(c);
                quoted = !quoted;
            }
            ';' if !quoted => return (out, line[i + 1..].trim().to_string(), depth > 0),
            '(' if !quoted => {
                depth += 1;
                out.push(' ');
            }
            ')' if !quoted => {
                depth -= 1;
                out.push(' ');
            }
            c => out.push(c),
        }
    }
    (out, String::new(), depth > 0)
}

/// Records of a BIND zone file (SOA and the apex NS are the platform's and left out).
fn parse_zone_file(text: &str, zone: &str, proxied_default: bool) -> (Vec<RecordInput>, Vec<String>) {
    let (mut out, mut skipped) = (Vec::new(), Vec::new());
    let mut origin = zone.to_string();
    let mut default_ttl = 1u32;
    let mut last_name = zone.to_string();
    let mut pending = String::new();
    let fqdn = |n: &str, origin: &str| -> String {
        if n == "@" {
            origin.to_string()
        } else if let Some(abs) = n.strip_suffix('.') {
            abs.to_ascii_lowercase()
        } else {
            format!("{}.{origin}", n.to_ascii_lowercase())
        }
    };
    for (no, raw) in text.lines().enumerate() {
        // records spread over lines with ( ... )
        let line = if pending.is_empty() { raw.to_string() } else { format!("{pending} {raw}") };
        let (code, note, open) = without_parens(&line);
        if open {
            pending = code;
            continue;
        }
        pending.clear();
        let line = if note.is_empty() { code } else { format!("{code};{note}") };
        let starts_blank = line.starts_with([' ', '\t']);
        let (words, note) = zone_words(&line);
        if words.is_empty() {
            continue;
        }
        match words[0].to_ascii_uppercase().as_str() {
            "$ORIGIN" => {
                if let Some(o) = words.get(1) {
                    origin = o.trim_end_matches('.').to_ascii_lowercase();
                }
                continue;
            }
            "$TTL" => {
                default_ttl = words.get(1).and_then(|t| t.parse().ok()).unwrap_or(default_ttl);
                continue;
            }
            w if w.starts_with('$') => {
                skipped.push(format!("line {}: {w} is not supported", no + 1));
                continue;
            }
            _ => {}
        }
        let mut it = words.iter();
        let name = if starts_blank { last_name.clone() } else { fqdn(it.next().map(String::as_str).unwrap_or("@"), &origin) };
        last_name = name.clone();
        let mut ttl = default_ttl;
        let mut rtype = String::new();
        for w in it.by_ref() {
            if let Ok(t) = w.parse::<u32>() {
                ttl = t;
                continue;
            }
            let up = w.to_ascii_uppercase();
            if matches!(up.as_str(), "IN" | "CH" | "HS") {
                continue;
            }
            rtype = up;
            break;
        }
        let rest: Vec<String> = it.cloned().collect();
        if rtype.is_empty() || rest.is_empty() {
            skipped.push(format!("line {}: not a record", no + 1));
            continue;
        }
        if rtype == "SOA" || (rtype == "NS" && name == zone) {
            continue;
        }
        if !crate::dns::wire::SUPPORTED_TYPES.contains(&rtype.as_str()) {
            skipped.push(format!("line {}: {rtype} records are not supported", no + 1));
            continue;
        }
        let target = |n: &str| if n == "." { ".".to_string() } else { fqdn(n, &origin) };
        let (content, priority) = match rtype.as_str() {
            "CNAME" | "NS" | "PTR" => (target(&rest[0]), None),
            "MX" if rest.len() >= 2 => (target(&rest[1]), rest[0].parse().ok()),
            "SRV" if rest.len() >= 4 => (format!("{} {} {}", rest[1], rest[2], target(&rest[3])), rest[0].parse().ok()),
            _ => (rest.join(" "), None),
        };
        let proxied = crate::store::proxiable(&rtype) && !note.contains("cf-proxied:false") && (proxied_default || note.contains("cf-proxied:true"));
        let comment = note
            .split_whitespace()
            .filter(|w| !w.starts_with("cf_tags="))
            .collect::<Vec<_>>()
            .join(" ");
        out.push(RecordInput {
            rtype,
            name,
            content,
            ttl: if ttl <= 1 { 1 } else { ttl.clamp(30, 86400) },
            priority,
            proxied,
            comment: (!comment.is_empty()).then_some(comment),
            origin: None,
        });
    }
    (out, skipped)
}

/// The file of a `multipart/form-data` upload (field `file`), and the
/// other fields; any other body is the file itself.
fn upload(content_type: &str, bytes: &[u8]) -> (String, HashMap<String, String>) {
    let mut fields = HashMap::new();
    let boundary = content_type
        .split(';')
        .filter_map(|p| p.trim().strip_prefix("boundary="))
        .next()
        .map(|b| b.trim_matches('"').to_string());
    let (Some(boundary), true) = (boundary, content_type.starts_with("multipart/form-data")) else {
        return (String::from_utf8_lossy(bytes).into_owned(), fields);
    };
    let text = String::from_utf8_lossy(bytes);
    let mut file = String::new();
    for part in text.split(&format!("--{boundary}")) {
        let Some((head, body)) = part.split_once("\r\n\r\n").or_else(|| part.split_once("\n\n")) else { continue };
        let body = body.strip_suffix("\r\n").or_else(|| body.strip_suffix('\n')).unwrap_or(body);
        let name = head
            .split(';')
            .filter_map(|p| p.trim().strip_prefix("name="))
            .next()
            .map(|n| n.split(['\r', '\n']).next().unwrap_or(n).trim_matches('"').to_string())
            .unwrap_or_default();
        if name == "file" {
            file = body.to_string();
        } else if !name.is_empty() {
            fields.insert(name, body.trim().to_string());
        }
    }
    (file, fields)
}

/// `POST /dns_records/import`: a BIND file (multipart field `file`, as
/// Cloudflare takes it, or the body itself); `proxied=true` proxies what can be.
async fn import_records(State(st): St, Path(zone_id): Path<String>, Query(q): Params, headers: header::HeaderMap, bytes: Bytes) -> ApiResult {
    let zone = st.store.get_zone(&zone_id)?;
    let content_type = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let (file, fields) = upload(content_type, &bytes);
    let proxied = fields.get("proxied").or(q.get("proxied")).is_some_and(|p| p == "true");
    let (records, mut skipped) = parse_zone_file(&file, &zone.name, proxied);
    let total = records.len() + skipped.len();
    let lines: Vec<String> = records.iter().map(|r| format!("{} {} {}", r.name, r.rtype, r.content)).collect();
    // all of them in one write; each one refused says why
    let (added, refused) = st.store.create_records_async(&zone_id, records).await?;
    for (i, e) in refused {
        skipped.push(format!("{}: {}", lines[i], ApiError::from(e).2));
    }
    let mut v = ok(json!({ "recs_added": added, "total_records_parsed": total }))?;
    v.0["messages"] = skipped.iter().map(|m| json!({ "code": 0, "message": m })).collect();
    Ok(v)
}

async fn create_record(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let input = body::<RecordBody>(&bytes)?.into_input(None)?;
    let (zone, rec) = st.store.create_record_async(&zone_id, input).await?;
    ok(record_json(&zone, &rec))
}

async fn get_record(State(st): St, Path((zone_id, record_id)): Path<(String, String)>) -> ApiResult {
    let (zone, rec) = st.store.get_record(&zone_id, &record_id)?;
    ok(record_json(&zone, &rec))
}

// A PUT or PATCH takes what it leaves out from the record as it is at the
// moment of the write, not as it was when the request came in: two changes
// of different fields at once both stay.
async fn put_record(State(st): St, Path((zone_id, record_id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    st.store.get_record(&zone_id, &record_id)?;
    let rb = body::<RecordBody>(&bytes)?;
    let sent_origin = rb.origin.is_some();
    let input = rb.into_input(None)?;
    let (zone, rec) = st.store.update_record_with_async(&zone_id, &record_id, move |existing| Ok(put_origin(input, sent_origin, existing))).await?;
    ok(record_json(&zone, &rec))
}

async fn patch_record(State(st): St, Path((zone_id, record_id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    st.store.get_record(&zone_id, &record_id)?;
    let rb = body::<RecordBody>(&bytes)?;
    let (zone, rec) = st.store.update_record_with_async(&zone_id, &record_id, move |existing| rb.into_input(Some(existing)).map_err(|e| StoreError::Invalid(e.2))).await?;
    ok(record_json(&zone, &rec))
}

async fn delete_record(State(st): St, Path((zone_id, record_id)): Path<(String, String)>) -> ApiResult {
    st.store.delete_record_async(&zone_id, &record_id).await?;
    ok(json!({ "id": record_id }))
}

#[derive(Deserialize)]
struct DnssecBody {
    status: String,
}

async fn get_dnssec(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(st.store.get_dnssec(&zone_id)?)
}

async fn patch_dnssec(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let b: DnssecBody = body(&bytes)?;
    let enable = match b.status.to_ascii_lowercase().as_str() {
        "active" | "enabled" | "on" => true,
        "disabled" | "off" => false,
        other => return Err(bad(format!("status must be 'active' or 'disabled', not '{other}'"))),
    };
    ok(st.store.set_dnssec_async(&zone_id, enable).await?)
}

// ------------------------------------------- generic zone-scoped CRUD ----

/// List/create/read/update/delete routes for one [`Item`] type.
fn crud<T: Item>(path: &str) -> Router<Arc<ApiState>> {
    Router::new()
        .route(path, get(list_items::<T>).post(create_item::<T>))
        .route(
            &format!("{path}/{{item_id}}"),
            get(get_item::<T>).put(put_item::<T>).patch(patch_item::<T>).delete(delete_item::<T>),
        )
}

/// The answer to a rule, or a ruleset, written: with a message for each text in
/// an expression whose `*` is compared as an asterisk ([`crate::expr::Expr::literal_stars`]),
/// which is seldom what was meant. The rule is saved as it is.
fn written(result: Value) -> ApiResult {
    let mut notes: Vec<Value> = Vec::new();
    let rules = result["rules"].as_array().map(Vec::as_slice).unwrap_or_default();
    for src in std::iter::once(&result).chain(rules).filter_map(|r| r["expression"].as_str()) {
        let Ok(e) = crate::expr::Expr::parse(src) else { continue };
        notes.extend(e.literal_stars().iter().map(|s| {
            json!({ "code": 0, "message": format!("\"{s}\" is compared as it is written: * is an asterisk there, not any text. To match a pattern use wildcard (http.request.uri.path wildcard \"/api/*\")") })
        }));
    }
    let mut answer = ok(result)?;
    answer.0["messages"] = Value::Array(notes);
    Ok(answer)
}

async fn list_items<T: Item>(State(st): St, Path(zone_id): Path<String>, Query(q): Params) -> ApiResult {
    let items = st.store.items::<T>(&zone_id)?;
    paginated(items.iter().map(Item::public).collect(), &q, 100)
}

/// A new Worker route of a user's, which counts against their quota: set
/// by the `auth` middleware, and checked again where the route is written.
#[derive(Clone)]
struct RouteQuota(String);

async fn create_item<T: Item>(State(st): St, quota: Option<axum::Extension<RouteQuota>>, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let b = body(&bytes)?;
    let item = match quota {
        Some(axum::Extension(RouteQuota(owner))) => {
            st.store.create_item_checked_async::<T, _>(&zone_id, b, move |d| crate::workers::quota::check_routes(d, &owner, 1)).await?
        }
        None => st.store.save_item_async::<T>(&zone_id, None, b, true).await?,
    };
    written(item.public())
}

async fn get_item<T: Item>(State(st): St, Path((zone_id, id)): Path<(String, String)>) -> ApiResult {
    ok(st.store.item::<T>(&zone_id, &id)?.public())
}

async fn put_item<T: Item>(State(st): St, Path((zone_id, id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    written(st.store.save_item_async::<T>(&zone_id, Some(&id), body(&bytes)?, true).await?.public())
}

async fn patch_item<T: Item>(State(st): St, Path((zone_id, id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    written(st.store.save_item_async::<T>(&zone_id, Some(&id), body(&bytes)?, false).await?.public())
}

async fn delete_item<T: Item>(State(st): St, Path((zone_id, id)): Path<(String, String)>) -> ApiResult {
    st.store.delete_item_async::<T>(&zone_id, &id).await?;
    ok(json!({ "id": id }))
}

// ------------------------------------------- forwarding destinations ----

/// Whose addresses a caller has (crate::mail_addresses): the administrators'
/// (`None`) or the user's own.
fn address_owner(who: &Principal) -> Result<Option<String>, ApiError> {
    Ok(crate::tenancy::Reach::of(who).maker().map_err(|_| bad("only a user has destination addresses"))?)
}

fn own_email_address(st: &ApiState, who: &Principal, id: &str) -> Result<crate::mail_addresses::EmailAddress, ApiError> {
    st.store.get_email_address(id).filter(|a| crate::tenancy::Reach::of(who).sees(a.owner.as_deref())).ok_or_else(|| StoreError::NotFound.into())
}

async fn list_email_addresses(State(st): St, axum::Extension(who): Who, Query(q): Params) -> ApiResult {
    let reach = crate::tenancy::Reach::of(&who);
    let mut all: Vec<_> = st.store.list_email_addresses().into_iter().filter(|a| reach.sees(a.owner.as_deref())).collect();
    all.sort_by(|a, b| a.created.cmp(&b.created));
    paginated(all.iter().map(|a| a.public()).collect(), &q, 50)
}

async fn get_email_address(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    ok(own_email_address(&st, &who, &id)?.public())
}

/// `{"email": ...}`: the address, and a mail with the link that verifies
/// it (again, for a pending one, if the last went out a while ago). An
/// administrator may add `"verified": true` instead, and no mail goes.
async fn create_email_address(State(st): St, axum::Extension(who): Who, bytes: Bytes) -> ApiResult {
    let request: Value = body(&bytes)?;
    let email = request.get("email").and_then(Value::as_str).ok_or_else(|| bad("'email' is required"))?.to_string();
    let verified = match request.get("verified") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) if who.role == Role::Admin => true,
        Some(Value::Bool(true)) => return Err(bad("only administrators set an address verified: the link in the mail does")),
        Some(_) => return Err(bad("'verified' is true or false")),
    };
    let owner = address_owner(&who)?;
    let (address, sent) = request_destination(&st, owner, &email, verified).await?;
    let mut v = address.public();
    v["verification"] = sent;
    ok(v)
}

/// Add an address of `owner` and, when it needs one, send the link: what
/// became of the mail, for the answer (`null` when none was due).
async fn request_destination(st: &ApiState, owner: Option<String>, email: &str, verified: bool) -> Result<(crate::mail_addresses::EmailAddress, Value), ApiError> {
    let now = chrono::Utc::now().timestamp();
    let (address, token) = st.store.request_email_address_async(owner.clone(), email.to_string(), verified, now).await?;
    let Some(token) = token else {
        let state = if address.is_verified() { Value::Null } else { json!({ "sent": false, "reason": "a link went out a few minutes ago: ask again later for another" }) };
        return Ok((address, state));
    };
    let id = address.id.clone();
    let failed = |why: String| {
        let id = id.clone();
        async move {
            let _ = st.store.forget_email_link_async(&id).await;
            json!({ "sent": false, "reason": why })
        }
    };
    let (Some(mail), Some(origin)) = (st.sending(), panel_origin(st)) else {
        let why = if st.sending().is_none() { "this node sends no mail" } else { "the panel's host name is not set, so there is no link to send" };
        return Ok((address.clone(), failed(why.into()).await));
    };
    let Some(zone) = mail.sending_zone(st.panel_host.as_deref()) else {
        return Ok((address.clone(), failed("no zone of the administrators has a DKIM key to sign the mail with".into()).await));
    };
    let link = format!("{origin}/client/v4/email/verify?id={}&token={token}", address.id);
    let account = owner.as_deref().unwrap_or("administrators");
    match mail.send_verification(account, &zone, &address.email, &link).await {
        Ok(()) => Ok((address, json!({ "sent": true, "from": crate::mail_out::Purpose::Verify.from(&zone) }))),
        Err(why) => Ok((address.clone(), failed(why).await)),
    }
}

/// `{"verified": true|false}`: administrators only.
async fn patch_email_address(State(st): St, axum::Extension(who): Who, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    let address = own_email_address(&st, &who, &id)?;
    if who.role != Role::Admin {
        return Err(ApiError(StatusCode::FORBIDDEN, 2010, "only administrators set an address verified: the link in the mail does".into()));
    }
    let request: Value = body(&bytes)?;
    let verified = request.get("verified").and_then(Value::as_bool).ok_or_else(|| bad("the body is {\"verified\": true} or false"))?;
    ok(st.store.set_email_address_verified_async(&address.id, verified).await?.public())
}

async fn delete_email_address(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    own_email_address(&st, &who, &id)?;
    st.store.delete_email_address_async(&id).await?;
    ok(json!({ "id": id }))
}

fn html(status: StatusCode, page: String) -> Response {
    let mut resp = (status, axum::response::Html(page)).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(header::CONTENT_SECURITY_POLICY, header::HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"));
    resp
}

/// The link only shows a button: opening it does nothing yet.
async fn email_verify_page(State(st): St, Query(q): Params) -> Response {
    use crate::mail_addresses::page;
    let (Some(id), Some(token)) = (q.get("id"), q.get("token")) else {
        return html(StatusCode::BAD_REQUEST, page("链接不完整 / Not a verification link", "这个链接缺了一部分，请从邮件里重新打开。This link is incomplete.", false));
    };
    match st.store.get_email_address(id) {
        Some(a) if a.is_verified() => html(StatusCode::OK, page("已确认 / Confirmed", &format!("{0} 已确认，邮件可以转发到这个地址了。{0} is confirmed: mail can be forwarded to it.", a.email), false)),
        Some(a) if a.opens(token, chrono::Utc::now().timestamp()) => {
            html(StatusCode::OK, page("确认这个地址 / Confirm this address", &format!("按下面的按钮，允许把邮件转发到 {0}。Press the button to let mail be forwarded to {0}.", a.email), true))
        }
        _ => html(StatusCode::NOT_FOUND, page("链接失效了 / This link does not work", "可能已经过了 24 小时，或者后来又发了新的链接。请在面板里重新发送。It may be too old, or a newer one was sent: ask for a new one in the panel.", false)),
    }
}

async fn email_verify(State(st): St, Query(q): Params) -> Response {
    use crate::mail_addresses::page;
    let (Some(id), Some(token)) = (q.get("id"), q.get("token")) else {
        return html(StatusCode::BAD_REQUEST, page("链接不完整 / Not a verification link", "这个链接缺了一部分，请从邮件里重新打开。This link is incomplete.", false));
    };
    match st.store.verify_email_address_async(id, token, chrono::Utc::now().timestamp()).await {
        Ok(a) => html(StatusCode::OK, page("已确认 / Confirmed", &format!("{0} 已确认，邮件可以转发到这个地址了。{0} is confirmed: mail can be forwarded to it.", a.email), false)),
        Err(_) => html(StatusCode::NOT_FOUND, page("链接失效了 / This link does not work", "可能已经过了 24 小时，或者后来又发了新的链接。请在面板里重新发送。It may be too old, or a newer one was sent: ask for a new one in the panel.", false)),
    }
}

/// E-mail rules as the generic routes save them; then each destination the
/// zone's owner does not have yet is added and sent its link, as Cloudflare
/// does, and the answer says which still wait for one (`destinations_pending`).
async fn create_email_rule(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let rule = st.store.save_item_async::<EmailRule>(&zone_id, None, body(&bytes)?, true).await?;
    email_rule_answer(&st, &zone_id, rule).await
}

async fn put_email_rule(State(st): St, Path((zone_id, id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    let rule = st.store.save_item_async::<EmailRule>(&zone_id, Some(&id), body(&bytes)?, true).await?;
    email_rule_answer(&st, &zone_id, rule).await
}

async fn patch_email_rule(State(st): St, Path((zone_id, id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    let rule = st.store.save_item_async::<EmailRule>(&zone_id, Some(&id), body(&bytes)?, false).await?;
    email_rule_answer(&st, &zone_id, rule).await
}

async fn email_rule_answer(st: &ApiState, zone_id: &str, rule: EmailRule) -> ApiResult {
    let owner = st.store.get_zone(zone_id)?.owner;
    let mut pending = Vec::new();
    for to in &rule.destinations {
        if st.store.is_verified_destination(owner.as_deref(), to) {
            continue;
        }
        let sent = match request_destination(st, owner.clone(), to, false).await {
            Ok((_, sent)) => sent,
            Err(ApiError(_, _, why)) => json!({ "sent": false, "reason": why }),
        };
        pending.push(json!({ "email": to, "verification": sent }));
    }
    let mut v = rule.public();
    if !pending.is_empty() {
        v["destinations_pending"] = Value::Array(pending);
    }
    ok(v)
}

// ---------------------------------------------------- custom hostnames ----

// The generic item routes, except that every answer carries the DCV
// delegation its owner has to add (crate::custom_hostnames::view), a zone
// whose DNS this fleet could not answer gets none, and there is no PUT (a
// replace could only set what a PATCH sets).
/// API Shield (crate::edge::apishield, crate::edge::openapi): the
/// operations by Cloudflare's paths, its two actions, and OpenAPI uploads.
fn api_gateway_routes() -> Router<Arc<ApiState>> {
    use crate::edge::apishield::ApiOperation;
    let path = "/zones/{zone_id}/api_gateway";
    Router::new()
        .route(&format!("{path}/operations"), get(list_items::<ApiOperation>).post(create_api_operations).delete(delete_api_operations))
        .route(
            &format!("{path}/operations/{{item_id}}"),
            get(get_item::<ApiOperation>).put(put_item::<ApiOperation>).patch(patch_item::<ApiOperation>).delete(delete_item::<ApiOperation>),
        )
        .route(&format!("{path}/settings/schema_validation"), get(get_api_shield_settings).put(put_api_shield_settings).patch(put_api_shield_settings))
        .route(
            &format!("{path}/openapi"),
            post(upload_openapi).layer(axum::extract::DefaultBodyLimit::max(crate::edge::openapi::MAX_DOCUMENT)),
        )
}

/// Hyperdrive configs (crate::workers::hyperdrive): the administrators' alone.
fn hyperdrive_routes() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/hyperdrive/configs", get(list_hyperdrive_configs).post(create_hyperdrive_config))
        .route(
            "/hyperdrive/configs/{hyperdrive_id}",
            get(get_hyperdrive_config).put(put_hyperdrive_config).patch(patch_hyperdrive_config).delete(delete_hyperdrive_config),
        )
}

async fn list_hyperdrive_configs(State(st): St) -> ApiResult {
    ok(crate::workers::hyperdrive::list(&st.store))
}

async fn get_hyperdrive_config(State(st): St, Path(id): Path<String>) -> ApiResult {
    ok(crate::workers::hyperdrive::get(&st.store, &st.edge.hyperdrive, &id)?)
}

async fn create_hyperdrive_config(State(st): St, bytes: Bytes) -> ApiResult {
    ok(crate::workers::hyperdrive::save(&st.store, &st.edge.hyperdrive, None, body(&bytes)?, false).await?)
}

async fn put_hyperdrive_config(State(st): St, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(crate::workers::hyperdrive::save(&st.store, &st.edge.hyperdrive, Some(&id), body(&bytes)?, true).await?)
}

async fn patch_hyperdrive_config(State(st): St, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(crate::workers::hyperdrive::save(&st.store, &st.edge.hyperdrive, Some(&id), body(&bytes)?, false).await?)
}

async fn delete_hyperdrive_config(State(st): St, Path(id): Path<String>) -> ApiResult {
    ok(crate::workers::hyperdrive::delete(&st.store, &id).await?)
}

/// The built-in OAuth 2.0 / OIDC provider (crate::workers::auth_service):
/// the administrators' alone (`permitted`), reads included, since its
/// settings name its storage and its secrets. No API token reaches it
/// (`tokens::need` files it under no permission group): it is the fleet's
/// own identity service, changed by a person signed in to the panel (or the
/// node's own token).
fn auth_service_routes() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/auth_service", get(get_auth_service).put(put_auth_service))
        .route("/auth_service/migrate", post(migrate_auth_service))
        .route("/auth_service/rollback", post(rollback_auth_service))
        // who may sign in to each of its apps, and how (also an agent's, through MCP: crate::mcp_auth)
        .route("/auth_service/clients", get(list_auth_clients).post(create_auth_client))
        .route("/auth_service/clients/{client_id}", axum::routing::patch(patch_auth_client))
        .route("/auth_service/clients/{client_id}/policy", axum::routing::patch(patch_auth_client_policy))
        .route("/auth_service/clients/{client_id}/secret", post(reset_auth_client_secret))
}

/// One of the provider's administrators' actions on its apps, asked of the
/// provider's own script as fucf: the key it takes is a variable set for
/// this one run (crate::workers::auth_service::INTERNAL_VAR).
async fn auth_service_call(st: &Arc<ApiState>, body: Value) -> Result<Value, ApiError> {
    use crate::workers::auth_service as svc;
    let snap = st.store.snapshot();
    let found = st.store.with_data(|d| svc::current(d).and_then(|a| svc::builtin_script(d).map(|s| (a.host, s))));
    let Some((host, mut script)) = found else {
        return Err(ApiError(StatusCode::CONFLICT, 1000, "the built-in sign-in service is not on".into()));
    };
    let key = {
        use ring::rand::SecureRandom;
        let mut bytes = [0u8; 32];
        ring::rand::SystemRandom::new().fill(&mut bytes).map_err(|_| bad("no randomness"))?;
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    script.vars.insert(svc::INTERNAL_VAR.to_string(), key.clone());
    let info = crate::expr::ReqInfo {
        method: "POST".into(),
        host,
        path: "/admin/api".into(),
        ssl: true,
        headers: vec![("content-type".into(), "application/json".into()), ("x-fucf-internal".into(), key)],
        ..Default::default()
    };
    let resp = crate::workers::run(st.edge.clone(), snap, Arc::new(script), info, Bytes::from(body.to_string()))
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, 1000, format!("the sign-in service did not answer: {e:?}")))?;
    let status = resp.status();
    let bytes = {
        let body: axum::body::Body = axum::body::Body::new(resp.into_body());
        axum::body::to_bytes(body, 8 << 20).await.map_err(|_| bad("the sign-in service's answer is too long"))?
    };
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| ApiError(StatusCode::BAD_GATEWAY, 1000, "the sign-in service did not answer JSON".into()))?;
    if !status.is_success() {
        let why = match v["error"].as_str().unwrap_or("error") {
            "empty_allow_list" => "nobody could sign in: allow everyone, or give a list or a URL".to_string(),
            "invalid_request" if status == StatusCode::NOT_FOUND => "no such app".to_string(),
            "invalid_request" => "a value is not valid (see the doc)".to_string(),
            "managed_by_fucf" => "fucf keeps this app's secret itself (the panel's single sign-on, Access): a new one would lock it out".to_string(),
            "invalid_redirect_uri" => "'redirect_uris' takes 1 to 10 https addresses (http only for localhost)".to_string(),
            "redirect_uri_in_use" => "fucf itself signs in with this app's redirect URIs (the panel's single sign-on, Access): more can be added, none taken away".to_string(),
            "public_client" => "this app has no secret (a public app, signing in with PKCE)".to_string(),
            other => other.to_string(),
        };
        let status = match status {
            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN | StatusCode::CONFLICT => status,
            _ => StatusCode::BAD_REQUEST,
        };
        return Err(ApiError(status, 1000, why));
    }
    Ok(v)
}

/// `GET /auth_service/clients`: the provider's apps, with who may sign in to each and how.
async fn list_auth_clients(State(st): St) -> ApiResult {
    let v = auth_service_call(&st, json!({ "action": "clients-list" })).await?;
    ok(v["clients"].clone())
}

/// `POST /auth_service/clients`: register an app (an OAuth / OIDC client).
/// A confidential one (the default) gets a secret, answered this once.
async fn create_auth_client(State(st): St, bytes: Bytes) -> ApiResult {
    const FIELDS: &[&str] = &["name", "redirect_uris", "scopes", "confidential", "trusted", "consent"];
    let Value::Object(mut b) = body::<Value>(&bytes)? else { return Err(bad("the body must be an object")) };
    if let Some(k) = b.keys().find(|k| !FIELDS.contains(&k.as_str())) {
        return Err(bad(format!("unknown field '{k}' (known: {})", FIELDS.join(", "))));
    }
    if b.get("name").and_then(Value::as_str).is_none_or(|n| n.trim().is_empty()) {
        return Err(bad("'name' is needed"));
    }
    if !b.get("redirect_uris").and_then(Value::as_array).is_some_and(|u| !u.is_empty() && u.iter().all(Value::is_string)) {
        return Err(bad("'redirect_uris' is needed: a list of https addresses (http only for localhost)"));
    }
    b.entry("confidential").or_insert(json!(true));
    b.insert("action".into(), json!("client-create"));
    let v = auth_service_call(&st, Value::Object(b)).await?;
    let mut client = v["client"].clone();
    client["client_secret"] = v["client_secret"].clone();
    ok(client)
}

/// `PATCH /auth_service/clients/{client_id}`: the redirect URIs of an app that
/// is there, the whole list. fucf's own apps gain some and lose none.
async fn patch_auth_client(State(st): St, Path(client_id): Path<String>, bytes: Bytes) -> ApiResult {
    let Value::Object(b) = body::<Value>(&bytes)? else { return Err(bad("the body must be an object")) };
    if let Some(k) = b.keys().find(|k| *k != "redirect_uris") {
        return Err(bad(format!("unknown field '{k}' (known: redirect_uris; who may sign in, and how, is .../policy)")));
    }
    let Some(uris) = b.get("redirect_uris").filter(|u| u.as_array().is_some_and(|u| !u.is_empty() && u.iter().all(Value::is_string))) else {
        return Err(bad("'redirect_uris' is needed: a list of https addresses (http only for localhost)"));
    };
    let v = auth_service_call(&st, json!({ "action": "client-update", "id": client_id, "redirect_uris": uris })).await?;
    ok(v["client"].clone())
}

/// `POST /auth_service/clients/{client_id}/secret`: a confidential app's new
/// secret, answered this once; the old one stops working at once.
async fn reset_auth_client_secret(State(st): St, Path(client_id): Path<String>) -> ApiResult {
    let v = auth_service_call(&st, json!({ "action": "client-secret-reset", "id": client_id })).await?;
    ok(json!({ "client_id": v["client_id"], "client_secret": v["client_secret"] }))
}

/// `PATCH /auth_service/clients/{client_id}/policy`: change who may sign in to one app, and how.
async fn patch_auth_client_policy(State(st): St, Path(client_id): Path<String>, bytes: Bytes) -> ApiResult {
    const FIELDS: &[&str] = &["allow_all", "allow_list", "allow_url", "allow_url_auth", "login_methods", "mfa_policy", "mfa_methods", "passkey_skips_mfa", "trusted", "consent"];
    let Value::Object(mut b) = body::<Value>(&bytes)? else { return Err(bad("the body must be an object")) };
    if let Some(k) = b.keys().find(|k| !FIELDS.contains(&k.as_str())) {
        return Err(bad(format!("unknown field '{k}' (known: {})", FIELDS.join(", "))));
    }
    b.insert("action".into(), json!("client-policy"));
    b.insert("id".into(), json!(client_id));
    let v = auth_service_call(&st, Value::Object(b)).await?;
    Ok(Json(json!({
        "success": true,
        "errors": [],
        "messages": v["warning"].as_str().map(|w| vec![json!({ "code": w, "message": v["message"] })]).unwrap_or_default(),
        "result": v["client"],
    })))
}

/// `https://<panel host>` of this node, if it has one: the provider's
/// `PANEL_ORIGIN` when the settings have none yet.
fn panel_origin(st: &ApiState) -> Option<String> {
    st.panel_host.as_deref().map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|h| !h.is_empty()).map(|h| format!("https://{h}"))
}

/// The provider's host is never the panel's own.
fn not_the_panel_host(st: &ApiState, host: &str) -> Result<(), ApiError> {
    if !host.is_empty() && st.panel_host.as_deref().is_some_and(|p| p.trim().trim_end_matches('.').eq_ignore_ascii_case(host)) {
        return Err(bad(format!("'{host}' is the panel's host name")));
    }
    Ok(())
}

/// A blocking job on the KV and D1 stores, with their errors as the API's.
async fn on_storage<T: Send + 'static>(
    st: &ApiState,
    job: impl FnOnce(&crate::workers::kv::KvStore, &crate::workers::db::D1Store) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, ApiError> {
    let (kv, d1) = (kv_store(st)?, d1_store(st)?);
    Ok(tokio::task::spawn_blocking(move || job(&kv, &d1)).await.map_err(|e| bad(e.to_string()))??)
}

async fn get_auth_service(State(st): St) -> ApiResult {
    ok(st.store.with_data(crate::workers::auth_service::view))
}

/// `PUT /auth_service`: turn the provider on or off, move its host, set its
/// variables and secrets. Turning it on makes its reserved KV namespace and
/// D1 database if they are not there yet (after a trial of the change, so a
/// refused change makes nothing).
async fn put_auth_service(State(st): St, bytes: Bytes) -> ApiResult {
    use crate::workers::auth_service as svc;
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let u = svc::parse_update(&body::<Value>(&bytes)?).map_err(bad)?;
    let cur = st.store.auth_service();
    not_the_panel_host(&st, u.host.as_deref().unwrap_or(cur.as_ref().map_or("", |s| s.host.as_str())))?;
    {
        let u = u.clone();
        st.store.with_data(move |d| svc::trial_update(d, &u))?;
    }
    let storage = if svc::turns_on(cur.as_ref(), &u) {
        let workers = st.store.list_workers();
        Some(on_storage(&st, move |kv, d1| svc::ensure_storage(kv, d1, cur.as_ref(), &workers)).await?)
    } else {
        None
    };
    let origin = panel_origin(&st);
    st.store.auth_service_async(move |d, clock, node| svc::apply_update(d, clock, node, u, storage, origin)).await?;
    wake_push(&st);
    ok(st.store.with_data(svc::view))
}

/// `POST /auth_service/migrate`: copy the provider deployed as an ordinary
/// Worker into the built-in one (crate::workers::auth_service). A dry run
/// (the default) says what would be copied and what stands in the way;
/// otherwise the old KV entries and D1 database are copied into the
/// reserved storage, then the settings and the host change in one write.
async fn migrate_auth_service(State(st): St, bytes: Bytes) -> ApiResult {
    use crate::workers::auth_service as svc;
    let m = svc::parse_migrate(&body::<Value>(&bytes)?).map_err(bad)?;
    if !m.dry_run && st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let src = st.store.with_data(|d| svc::source(d, &m))?;
    if let Some((host, _)) = &src.host {
        not_the_panel_host(&st, host)?;
    }
    let cur = st.store.auth_service();
    let survey = {
        let (src, cur) = (src.clone(), cur.clone());
        on_storage(&st, move |kv, d1| svc::survey(kv, d1, &src, cur.as_ref())).await?
    };
    let blocked = st.store.with_data(|d| svc::blockers(d, &src, &m, &survey, cur.as_ref()));
    if m.dry_run {
        return ok(svc::migration_report(&src, &m, &survey, &blocked, cur.as_ref()));
    }
    if !blocked.is_empty() {
        return Err(ApiError(StatusCode::CONFLICT, 81057, format!("nothing was changed: {}", blocked.join("; "))));
    }
    let workers = st.store.list_workers();
    let storage = {
        let (src, cur) = (src.clone(), cur.clone());
        on_storage(&st, move |kv, d1| {
            let (kv_id, db_id) = svc::ensure_storage(kv, d1, cur.as_ref(), &workers)?;
            kv.copy_namespace(&src.kv_namespace_id, &kv_id).map_err(StoreError::Conflict)?;
            d1.copy_database(&src.d1_database_id, &db_id).map_err(StoreError::Conflict)?;
            Ok((kv_id, db_id))
        })
        .await?
    };
    let origin = panel_origin(&st);
    let (src2, m2) = (src.clone(), m.clone());
    let saved = st.store.auth_service_async(move |d, clock, node| svc::apply_migration(d, clock, node, &src2, &m2, storage, origin)).await?;
    wake_push(&st);
    let mut report = svc::migration_report(&src, &m, &survey, &[], Some(&saved));
    report["service"] = st.store.with_data(svc::view);
    ok(report)
}

/// `POST /auth_service/rollback`: the host back to the old Worker (the one
/// migrated from, unless `to_script` names another) and the built-in
/// provider off, in one write. Its storage keeps what it holds.
async fn rollback_auth_service(State(st): St, bytes: Bytes) -> ApiResult {
    use crate::workers::auth_service as svc;
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let b = if bytes.iter().all(u8::is_ascii_whitespace) { Value::Null } else { body::<Value>(&bytes)? };
    let (to, override_dns) = svc::parse_rollback(&b).map_err(bad)?;
    let to = to.or_else(|| st.store.auth_service().map(|s| s.migrated_from)).unwrap_or_default();
    st.store.auth_service_async(move |d, clock, node| svc::apply_rollback(d, clock, node, &to, override_dns)).await?;
    wake_push(&st);
    ok(st.store.with_data(svc::view))
}

// --------------------------------------------------------------- access ----

/// Access (crate::edge::access): the zones' applications (generic zone
/// items, so their owners change them), and the account's settings and
/// signing keys, which are the administrators' alone.
fn access_routes() -> Router<Arc<ApiState>> {
    Router::new()
        .merge(crud::<crate::edge::access::app::AccessApp>("/zones/{zone_id}/access/apps"))
        .route("/access/settings", get(get_access_settings).put(put_access_settings).patch(patch_access_settings))
        .route("/access/settings/test", post(test_access_settings))
        .route("/access/settings/builtin", post(use_builtin_access_provider))
        .route("/access/keys", get(get_access_keys))
        .route("/access/keys/rotate", post(rotate_access_keys))
}

async fn get_access_settings(State(st): St) -> ApiResult {
    ok(crate::edge::access::keys::public(st.store.access_settings().as_ref()))
}

/// Settings from a request body over `base`: a `client_secret` the body
/// leaves out (or sends as null) stays as it was, an empty one clears it.
/// What the GET answers besides the settings may come back and is ignored.
fn access_settings_from(base: crate::edge::access::keys::AccessSettings, stored_secret: &str, bytes: &Bytes) -> Result<crate::edge::access::keys::AccessSettings, ApiError> {
    let Value::Object(body) = body::<Value>(bytes)? else { return Err(bad("request body must be a JSON object")) };
    let mut s = base;
    s.client_secret = stored_secret.to_string();
    for (k, v) in body {
        let text = || -> Result<String, ApiError> {
            match &v {
                Value::String(t) => Ok(t.clone()),
                Value::Null => Ok(String::new()),
                _ => Err(bad(format!("{k} must be a string"))),
            }
        };
        match k.as_str() {
            "team_host" => s.team_host = text()?,
            "issuer" => s.issuer = text()?,
            "client_id" => s.client_id = text()?,
            "scopes" => s.scopes = text()?,
            "trust_email" => s.trust_email = v.as_bool().ok_or_else(|| bad("trust_email must be true or false"))?,
            "client_secret" if v.is_null() => {}
            "client_secret" => s.client_secret = text()?,
            "has_client_secret" | "effective" | "modified_on" => {}
            other => return Err(bad(format!("unknown field '{other}'"))),
        }
    }
    crate::edge::access::keys::validate(&mut s).map_err(bad)?;
    Ok(s)
}

async fn save_access_settings(st: &Arc<ApiState>, bytes: Bytes, replace: bool) -> ApiResult {
    let stored = st.store.access_settings().unwrap_or_default();
    let base = if replace { crate::edge::access::keys::AccessSettings::default() } else { stored.clone() };
    let s = access_settings_from(base, &stored.client_secret, &bytes)?;
    let saved = st.store.set_access_settings_async(move |_| Ok(s)).await?;
    ok(crate::edge::access::keys::public(Some(&saved)))
}

async fn put_access_settings(State(st): St, bytes: Bytes) -> ApiResult {
    save_access_settings(&st, bytes, true).await
}

async fn patch_access_settings(State(st): St, bytes: Bytes) -> ApiResult {
    save_access_settings(&st, bytes, false).await
}

/// Read the provider's discovery document now (not from the cache): the
/// stored issuer, or one the body names (before it is saved).
async fn test_access_settings(State(st): St, bytes: Bytes) -> ApiResult {
    let stored = st.store.access_settings().unwrap_or_default();
    let s = if bytes.is_empty() { stored.clone() } else { access_settings_from(stored.clone(), &stored.client_secret, &bytes)? };
    let mut checked = s.clone();
    crate::edge::access::keys::validate(&mut checked).map_err(bad)?;
    if checked.issuer.is_empty() {
        return Err(bad("no issuer to test: set one first"));
    }
    let d = crate::edge::access::oidc::fetch_discovery(&st.edge, &checked.issuer).await.map_err(bad)?;
    let effective = crate::edge::access::keys::effective(Some(&checked));
    ok(json!({
        "issuer": d.issuer,
        "authorization_endpoint": d.authorization_endpoint,
        "token_endpoint": d.token_endpoint,
        "jwks_uri": d.jwks_uri,
        "userinfo_endpoint": d.userinfo_endpoint,
        "end_session_endpoint": d.end_session_endpoint,
        "redirect_uri": effective.map(|e| e.redirect_uri()),
    }))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BuiltinAccessBody {
    /// The host sign-ins run on; empty: the provider's own host.
    #[serde(default)]
    team_host: String,
}

/// The OAuth client Access signs people in with at the built-in provider.
use crate::workers::auth_service::ACCESS_CLIENT as ACCESS_CLIENT_ID;

/// Point Access at the fleet's built-in OIDC provider
/// (crate::workers::auth_service): register the client `fucf-access` there,
/// with the team host's callback as its redirect URI and no consent screen,
/// and save the issuer, client and secret as the Access settings. Run again
/// (another team host, say), it adds the redirect URI and keeps the secret
/// the settings already hold; a client whose secret only the provider knows
/// is refused, since Access could not use it.
async fn use_builtin_access_provider(State(st): St, bytes: Bytes) -> ApiResult {
    let b: BuiltinAccessBody = if bytes.iter().all(u8::is_ascii_whitespace) { BuiltinAccessBody::default() } else { body(&bytes)? };
    let svc = st.store.auth_service().filter(|s| s.enabled && !s.host.is_empty()).ok_or_else(|| bad("the built-in auth service is not on: turn it on and give it a host first"))?;
    let issuer = svc.vars.get("ISSUER").map(|i| i.trim().trim_end_matches('/').to_string()).filter(|i| !i.is_empty()).unwrap_or_else(|| format!("https://{}", svc.host));
    let team_host = b.team_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let team_host = if team_host.is_empty() { svc.host.to_ascii_lowercase() } else { team_host };
    if team_host.len() > 253 || !team_host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')) || !team_host.contains('.') {
        return Err(bad(format!("team_host: '{team_host}' is not a host name")));
    }
    let redirect = format!("https://{team_host}/cdn-cgi/access/callback");
    let stored = st.store.access_settings().unwrap_or_default();
    let mut s = crate::edge::access::keys::AccessSettings {
        team_host: if team_host == svc.host.to_ascii_lowercase() { String::new() } else { team_host },
        issuer,
        client_id: ACCESS_CLIENT_ID.into(),
        client_secret: String::new(),
        scopes: String::new(),
        ..stored.clone()
    };
    // checked before the client is made, so a refusal leaves nothing behind
    crate::edge::access::keys::validate(&mut s).map_err(bad)?;
    let d1 = d1_store(&st)?;
    let made = crate::workers::auth_service::ensure_client(&st.store, &d1, ACCESS_CLIENT_ID, "fucf Access", &[redirect], crate::edge::access::keys::DEFAULT_SCOPES, true).map_err(bad)?;
    s.client_secret = match made {
        Some(secret) => secret,
        None if stored.client_id == ACCESS_CLIENT_ID && !stored.client_secret.is_empty() => stored.client_secret.clone(),
        None => {
            return Err(ApiError(
                StatusCode::CONFLICT,
                1004,
                format!("the built-in auth service already has a client '{ACCESS_CLIENT_ID}' whose secret these settings do not hold: delete that client in the auth service's admin page and run this again"),
            ))
        }
    };
    let saved = st.store.set_access_settings_async(move |_| Ok(s)).await?;
    wake_push(&st);
    ok(crate::edge::access::keys::public(Some(&saved)))
}

async fn get_access_keys(State(st): St) -> ApiResult {
    ok(crate::edge::access::keys::keys_public(st.store.access_keys().as_ref()))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RotateBody {
    /// How long the replaced key keeps checking out, in seconds.
    #[serde(default)]
    grace_seconds: Option<u64>,
}

/// A new signing key; the one it replaces counts for the grace (sessions
/// it signed stay valid until then, or until they end).
async fn rotate_access_keys(State(st): St, bytes: Bytes) -> ApiResult {
    let b: RotateBody = if bytes.is_empty() { RotateBody::default() } else { body(&bytes)? };
    let grace = b.grace_seconds.unwrap_or(crate::edge::access::keys::DEFAULT_GRACE_SECS);
    if grace > crate::edge::access::keys::MAX_GRACE_SECS {
        return Err(bad(format!("grace_seconds: at most {}", crate::edge::access::keys::MAX_GRACE_SECS)));
    }
    let keys = st.store.rotate_access_keys_async(grace).await?;
    ok(crate::edge::access::keys::keys_public(Some(&keys)))
}

/// Workers Analytics Engine (crate::workers::analytics_engine): SQL over
/// the points this node's Workers wrote, for administrators (and their
/// tokens with Account Analytics Read). Writes come only from Workers.
fn analytics_engine_routes() -> Router<Arc<ApiState>> {
    Router::new()
        .route(
            "/analytics_engine/sql",
            post(analytics_engine_sql).layer(axum::extract::DefaultBodyLimit::max(crate::workers::analytics_engine::MAX_SQL_BYTES + 1024)),
        )
        .route("/analytics_engine/status", get(analytics_engine_status))
}

/// The body is the SQL itself, as at Cloudflare, and so is the answer:
/// ClickHouse's JSON (or JSONEachRow) without the API's envelope. Every
/// node keeps the points its own Workers wrote, and the answer is this
/// node's unless the call says otherwise: `?node=NAME` has that node answer
/// (asked when the call comes, [`fleet_views`]), and `?fleet=1` every node,
/// each with its own points: `{ fleet, node, nodes, answers: [{ node, meta,
/// data, rows } or { node, error }] }`, always as JSON. Nothing is added up
/// across nodes: a `count()` is each node's count.
async fn analytics_engine_sql(State(st): St, Query(mut q): Params, bytes: Bytes) -> Result<Response, ApiError> {
    use crate::fleetview::Kind;
    let me = st.node();
    let fleet = crate::fleetview::wants_fleet(&mut q).map_err(bad)?;
    let only = crate::fleetview::wants_node(&mut q).filter(|n| fleet || !n.eq_ignore_ascii_case(&me));
    if !fleet && only.is_none() {
        let sql = String::from_utf8(bytes.to_vec()).map_err(|_| bad("the query must be UTF-8 text"))?;
        let answer = st.edge.analytics_engine.clone().query_async(sql).await.map_err(analytics_engine_error)?;
        let (body, content_type) = answer.body(&me);
        return Ok(([(header::CONTENT_TYPE, content_type)], body).into_response());
    }
    if std::str::from_utf8(&bytes).is_err() {
        return Err(bad("the query must be UTF-8 text"));
    }
    let views = fleet_views(&st, Kind::AnalyticsEngineSql, &[], Some(bytes), only.as_deref()).await?;
    if !fleet {
        // one node, named: its answer as it would give it itself, or why there is none
        let (name, view) = views.into_iter().next().ok_or_else(|| bad("no node was asked"))?;
        let mut answer = view.map_err(|miss| ApiError(StatusCode::BAD_GATEWAY, 1000, format!("node {name} did not answer the query ({})", miss.as_str())))?;
        if let Some(message) = answer["error"].as_str() {
            let status = answer["status"].as_u64().and_then(|s| StatusCode::from_u16(s as u16).ok()).unwrap_or(StatusCode::BAD_REQUEST);
            return Err(ApiError(status, 1000, format!("node {name}: {message}")));
        }
        answer["node"] = json!(name);
        if answer["format"] == "JSONEachRow" {
            let lines: String = answer["data"].as_array().into_iter().flatten().map(|row| format!("{row}\n")).collect();
            return Ok(([(header::CONTENT_TYPE, "application/x-ndjson")], lines).into_response());
        }
        return Ok(([(header::CONTENT_TYPE, "application/json")], answer.to_string()).into_response());
    }
    let answer = json!({ "fleet": true, "node": me, "nodes": crate::fleetview::nodes(&views, &me), "answers": crate::fleetview::by_node(&views) });
    Ok(([(header::CONTENT_TYPE, "application/json")], answer.to_string()).into_response())
}

/// Why a query of Analytics Engine was not answered, as the API says it.
fn analytics_engine_error(e: crate::workers::analytics_engine::QueryError) -> ApiError {
    use crate::workers::analytics_engine::QueryError;
    match e {
        QueryError::Off => ApiError(StatusCode::SERVICE_UNAVAILABLE, 1000, "Analytics Engine is off on this node (accelerate nodes keep no points)".into()),
        QueryError::Busy => ApiError(StatusCode::TOO_MANY_REQUESTS, 1000, "too many Analytics Engine queries are running on this node: try again in a moment".into()),
        QueryError::TimedOut => bad(format!("the query ran longer than {} seconds", crate::workers::analytics_engine::QUERY_TIME.as_secs())),
        QueryError::Refused(m) => bad(m),
    }
}

/// Whether this node keeps points, how many, and its counters. With
/// `?fleet=1` every node's (`by_node`), asked when the call comes.
async fn analytics_engine_status(State(st): St, Query(mut q): Params) -> ApiResult {
    let me = st.node();
    let mut status = st.edge.analytics_engine.status();
    status["node"] = json!(me);
    if crate::fleetview::wants_fleet(&mut q).map_err(bad)? {
        let views = fleet_views(&st, crate::fleetview::Kind::AnalyticsEngine, &[], None, None).await?;
        status["fleet"] = json!(true);
        status["nodes"] = crate::fleetview::nodes(&views, &me);
        status["by_node"] = json!(crate::fleetview::by_node(&views));
    }
    ok(status)
}

async fn create_api_operations(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(crate::edge::apishield::create(&st.store, &zone_id, body(&bytes)?).await?)
}

async fn delete_api_operations(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(crate::edge::apishield::delete_many(&st.store, &zone_id, body(&bytes)?).await?)
}

async fn get_api_shield_settings(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(crate::edge::apishield::settings_view(&st.store.get_zone(&zone_id)?))
}

async fn put_api_shield_settings(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(crate::edge::apishield::update_settings(&st.store, &zone_id, body(&bytes)?).await?)
}

async fn upload_openapi(State(st): St, Path(zone_id): Path<String>, Query(q): Params, bytes: Bytes) -> ApiResult {
    ok(crate::edge::openapi::upload(&st.store, &zone_id, &bytes, q.get("host").map(String::as_str)).await?)
}

fn custom_hostname_routes() -> Router<Arc<ApiState>> {
    let path = "/zones/{zone_id}/custom_hostnames";
    Router::new()
        .route(path, get(list_custom_hostnames).post(create_custom_hostname))
        .route(&format!("{path}/{{item_id}}"), get(get_custom_hostname).patch(patch_custom_hostname).delete(delete_item::<crate::custom_hostnames::CustomHostname>))
}

async fn list_custom_hostnames(State(st): St, Path(zone_id): Path<String>, Query(q): Params) -> ApiResult {
    let zone = st.store.get_zone(&zone_id)?;
    let items = st.store.items::<crate::custom_hostnames::CustomHostname>(&zone_id)?;
    paginated(items.iter().map(|h| crate::custom_hostnames::view(h, &zone, st.cname_base.as_deref())).collect(), &q, 100)
}

async fn create_custom_hostname(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let zone = st.store.get_zone(&zone_id)?;
    crate::custom_hostnames::may_create(&zone, st.cname_base.as_deref()).map_err(bad)?;
    let h = st.store.save_item_async::<crate::custom_hostnames::CustomHostname>(&zone_id, None, body(&bytes)?, true).await?;
    ok(crate::custom_hostnames::view(&h, &zone, st.cname_base.as_deref()))
}

async fn get_custom_hostname(State(st): St, Path((zone_id, id)): Path<(String, String)>) -> ApiResult {
    let zone = st.store.get_zone(&zone_id)?;
    ok(crate::custom_hostnames::view(&st.store.item(&zone_id, &id)?, &zone, st.cname_base.as_deref()))
}

async fn patch_custom_hostname(State(st): St, Path((zone_id, id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    let zone = st.store.get_zone(&zone_id)?;
    let h = st.store.save_item_async::<crate::custom_hostnames::CustomHostname>(&zone_id, Some(&id), body(&bytes)?, false).await?;
    ok(crate::custom_hostnames::view(&h, &zone, st.cname_base.as_deref()))
}

// ------------------------------------------------------------ rulesets ----

/// Cloudflare's Rulesets API over the existing rule types (crate::rulesets).
async fn list_rulesets(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(crate::rulesets::list(&st.store, &zone_id)?)
}

async fn create_ruleset(State(st): St, Extension(who): Who, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let b: Value = body(&bytes)?;
    let phase = crate::rulesets::phase_in(&b)?;
    // the path (no phase in it) only asks a token for the firewall permission;
    // what is created needs the phase's own as well
    if who.scoped() {
        let path = format!("/zones/{zone_id}/rulesets/phases/{phase}/entrypoint");
        if !who.grant.as_ref().is_some_and(|g| g.allows("PUT", &path, who.user_id.as_deref().unwrap_or_default())) {
            return Err(ApiError(StatusCode::FORBIDDEN, 9109, "Unauthorized to access requested resource".into()));
        }
    }
    written(crate::rulesets::create(&st.store, &zone_id, b).await?)
}

async fn get_entrypoint(State(st): St, Path((zone_id, phase)): Path<(String, String)>) -> ApiResult {
    ok(crate::rulesets::entrypoint(&st.store, &zone_id, crate::rulesets::phase_named(&phase)?)?)
}

async fn put_entrypoint(State(st): St, Path((zone_id, phase)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    let phase = crate::rulesets::phase_named(&phase)?;
    written(crate::rulesets::put_entrypoint(&st.store, &zone_id, phase, body(&bytes)?).await?)
}

async fn get_ruleset(State(st): St, Path((zone_id, id)): Path<(String, String)>) -> ApiResult {
    ok(crate::rulesets::get(&st.store, &zone_id, &id)?)
}

async fn put_ruleset(State(st): St, Path((zone_id, id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    written(crate::rulesets::put_ruleset(&st.store, &zone_id, &id, body(&bytes)?).await?)
}

async fn delete_ruleset(State(st): St, Path((zone_id, id)): Path<(String, String)>) -> ApiResult {
    crate::rulesets::delete_ruleset(&st.store, &zone_id, &id).await?;
    ok(Value::Null)
}

async fn add_ruleset_rule(State(st): St, Path((zone_id, id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    written(crate::rulesets::add_rule(&st.store, &zone_id, &id, body(&bytes)?).await?)
}

async fn patch_ruleset_rule(State(st): St, Path((zone_id, id, rule_id)): Path<(String, String, String)>, bytes: Bytes) -> ApiResult {
    written(crate::rulesets::update_rule(&st.store, &zone_id, &id, &rule_id, body(&bytes)?).await?)
}

async fn delete_ruleset_rule(State(st): St, Path((zone_id, id, rule_id)): Path<(String, String, String)>) -> ApiResult {
    ok(crate::rulesets::delete_rule(&st.store, &zone_id, &id, &rule_id).await?)
}

// ------------------------------------------------------------ IP lists ----

/// Address lists for `ip.src in $name` (crate::lists), at Cloudflare's
/// account paths too (see `account_path`).
async fn list_ip_lists(State(st): St) -> ApiResult {
    ok(crate::lists::list(&st.store))
}

async fn create_ip_list(State(st): St, bytes: Bytes) -> ApiResult {
    ok(crate::lists::create(&st.store, body(&bytes)?).await?)
}

async fn get_ip_list(State(st): St, Path(id): Path<String>) -> ApiResult {
    ok(crate::lists::get(&st.store, &id)?)
}

async fn update_ip_list(State(st): St, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(crate::lists::update(&st.store, &id, body(&bytes)?).await?)
}

async fn delete_ip_list(State(st): St, Path(id): Path<String>) -> ApiResult {
    ok(crate::lists::delete(&st.store, &id).await?)
}

async fn list_ip_list_items(State(st): St, Path(id): Path<String>, Query(q): Params) -> ApiResult {
    ok(crate::lists::items(&st.store, &id, q.get("search").map(String::as_str))?)
}

async fn get_ip_list_item(State(st): St, Path((id, item_id)): Path<(String, String)>) -> ApiResult {
    ok(crate::lists::item(&st.store, &id, &item_id)?)
}

async fn append_ip_list_items(State(st): St, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(crate::lists::append_items(&st.store, &id, body(&bytes)?).await?)
}

async fn replace_ip_list_items(State(st): St, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(crate::lists::replace_items(&st.store, &id, body(&bytes)?).await?)
}

async fn delete_ip_list_items(State(st): St, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(crate::lists::delete_items(&st.store, &id, body(&bytes)?).await?)
}

async fn ip_list_operation(Path(id): Path<String>) -> ApiResult {
    ok(crate::lists::operation(&id)?)
}

// ------------------------------------------------ managed certificates ----

/// A pack as the API shows it. `dns_delegation` lists the CNAME records with
/// which a zone hosted elsewhere lets this server answer its DNS challenges.
fn pack_json(st: &ApiState, pack: &CertificatePack) -> Value {
    let mut v = pack.public();
    if let Some(base) = &st.cname_base {
        let mut names: Vec<&str> = pack.hosts.iter().map(|h| h.trim_start_matches("*.")).collect();
        names.sort();
        names.dedup();
        let record = |h: &&str| json!({ "type": "CNAME", "name": format!("_acme-challenge.{h}"), "content": format!("_acme-challenge.{h}.{base}") });
        v["dns_delegation"] = Value::Array(names.iter().map(record).collect());
    }
    v
}

async fn list_packs(State(st): St, Path(zone_id): Path<String>, Query(q): Params) -> ApiResult {
    let packs = st.store.items::<CertificatePack>(&zone_id)?;
    paginated(packs.iter().map(|p| pack_json(&st, p)).collect(), &q, 100)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PackBody {
    hosts: Vec<String>,
    validation_method: String,
}

/// Order a certificate: it is requested from the CA right away and renewed
/// from then on. Without `hosts`, for the zone's apex and wildcard.
/// Certificate packs one zone may have, unless an administrator orders
/// them: each is a certificate the fleet asks a CA for and keeps renewing.
const PACKS_PER_ZONE: usize = 50;

/// Certificates a user may order an hour (on each node), however many zones
/// they have: the CA limits how many the whole fleet's account orders, so
/// one who ordered and deleted packs without end would keep everybody's
/// certificates from being renewed.
const PACKS_PER_HOUR: u32 = 20;

/// Count an order of `user`: `false` when it is over [`PACKS_PER_HOUR`].
fn order_counted(user: &str) -> bool {
    static ORDERS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, (i64, u32)>>> = std::sync::LazyLock::new(Default::default);
    let hour = crate::acme::unix_now() / 3600;
    let mut orders = ORDERS.lock().unwrap_or_else(|e| e.into_inner());
    orders.retain(|_, (at, _)| *at == hour);
    let n = &mut orders.entry(user.to_string()).or_insert((hour, 0)).1;
    *n += 1;
    *n <= PACKS_PER_HOUR
}

/// A failed certificate is asked for again at most this often on request
/// (`PATCH`), whatever its pause after failures: CAs limit failed
/// validations per name and hour.
const PACK_RETRY_SECS: i64 = 600;

async fn create_pack(State(st): St, axum::Extension(who): Who, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let b: PackBody = if bytes.is_empty() { PackBody::default() } else { body(&bytes)? };
    let order = json!({ "hosts": b.hosts, "validation_method": b.validation_method });
    let capped = who.role != Role::Admin;
    if capped && !order_counted(who.user_id.as_deref().unwrap_or(&who.email)) {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, 971, format!("at most {PACKS_PER_HOUR} certificates are ordered an hour: try again later")));
    }
    let z = zone_id.clone();
    let pack = st
        .store
        .create_item_checked_async::<CertificatePack, _>(&zone_id, order, move |d| {
            if capped && d.certificate_packs.iter().filter(|p| p.meta.zone_id == z).count() >= PACKS_PER_ZONE {
                return Err(StoreError::Invalid(format!("a zone has at most {PACKS_PER_ZONE} certificate packs: delete some first")));
            }
            Ok(())
        })
        .await?;
    ok(pack_json(&st, &pack))
}

async fn get_pack(State(st): St, Path((zone_id, id)): Path<(String, String)>) -> ApiResult {
    ok(pack_json(&st, &st.store.item::<CertificatePack>(&zone_id, &id)?))
}

/// Try again now instead of waiting out the pause after a failure.
/// The failures in a row are kept, so the pause after the next failure
/// is as long as it would have been; and a certificate tried less than
/// [`PACK_RETRY_SECS`] ago is not tried again yet.
async fn retry_pack(State(st): St, Path((zone_id, id)): Path<(String, String)>) -> ApiResult {
    let pack = st.store.item::<CertificatePack>(&zone_id, &id)?;
    if pack.next_attempt.is_none() {
        // already due: nothing to bring forward
        return ok(pack_json(&st, &pack));
    }
    if let Some(wait) = pack_last_attempt(&pack).map(|at| at + PACK_RETRY_SECS - crate::acme::unix_now()).filter(|wait| *wait > 0) {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            971,
            format!("this certificate was tried less than {} minutes ago: try again in {} min", PACK_RETRY_SECS / 60, (wait + 59) / 60),
        ));
    }
    let pack = st
        .store
        .update_pack_async(&id, |p| {
            p.next_attempt = None;
            if p.certificate.is_empty() {
                (p.status, p.error) = ("pending".into(), String::new());
            }
        })
        .await?;
    ok(pack_json(&st, &pack))
}

/// When a pack was last tried, from when its next attempt is due: an hour
/// after a success, the pause of [`crate::acme::backoff`] after a failure.
fn pack_last_attempt(p: &CertificatePack) -> Option<i64> {
    let next = chrono::DateTime::parse_from_rfc3339(p.next_attempt.as_deref()?).ok()?.timestamp();
    Some(next - if p.attempts == 0 { 3600 } else { crate::acme::backoff(p.attempts) })
}

// ------------------------------------------------------------ settings ----

fn setting_json(z: &Zone, name: &str) -> Result<Value, ApiError> {
    let all = serde_json::to_value(&z.settings).unwrap_or_default();
    let value = all.get(name).cloned().ok_or_else(|| bad(format!("unknown setting '{name}'")))?;
    Ok(json!({ "id": name, "value": value, "modified_on": z.modified_on, "editable": true }))
}

async fn get_settings(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    let z = st.store.get_zone(&zone_id)?;
    let all = serde_json::to_value(&z.settings).unwrap_or_default();
    let names: Vec<String> = all.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default();
    ok(Value::Array(names.iter().filter_map(|n| setting_json(&z, n).ok()).collect()))
}

async fn get_setting(State(st): St, Path((zone_id, name)): Path<(String, String)>) -> ApiResult {
    ok(setting_json(&st.store.get_zone(&zone_id)?, &name)?)
}

async fn patch_setting(State(st): St, Path((zone_id, name)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    let mut b: Value = body(&bytes)?;
    let value = b.get_mut("value").map(Value::take).ok_or_else(|| bad("'value' is required"))?;
    let z = st.store.update_setting_async(&zone_id, &name, value).await?;
    ok(setting_json(&z, &name)?)
}

/// Cloudflare's own path for the zone setting `cache_reserve`
/// (crate::edge::reserve), answered like `/settings/cache_reserve`.
async fn get_cache_reserve(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(setting_json(&st.store.get_zone(&zone_id)?, "cache_reserve")?)
}

async fn patch_cache_reserve(st: St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    patch_setting(st, Path((zone_id, "cache_reserve".to_string())), bytes).await
}

// ------------------------------------------------------------- e-mail ----

/// This node's side of mail routing: the listener, its names, where it
/// hands mail on, and what came through lately. Every node keeps the mail
/// that went through it and tells no other; with `?fleet=1` (or
/// `?node=NAME`) every node (or that one) is asked now: `by_node` (each
/// node's listener and how it sends) and `activity` of them all, the newest
/// first, each entry with its `node` (crate::fleetview::mail). `limit`
/// (50; at most 200) and `domain` (mail from or to it alone) cut what each
/// node gives.
async fn email_status(State(st): St, Query(mut q): Params) -> ApiResult {
    let (fleet, only) = (crate::fleetview::wants_fleet(&mut q).map_err(bad)?, crate::fleetview::wants_node(&mut q));
    if fleet || only.is_some() {
        let limit = crate::fleetview::mail_limit(&q).map_err(bad)?;
        let mut params = vec![("limit".to_string(), limit.to_string())];
        params.extend(crate::fleetview::mail_domain(&q).map_err(bad)?.map(|d| ("domain".to_string(), d)));
        let views = fleet_views(&st, crate::fleetview::Kind::Mail, &params, None, only.as_deref()).await?;
        return ok(crate::fleetview::mail(&views, &st.node(), limit));
    }
    let mut v = st.mail.as_ref().map(|m| m.status()).unwrap_or_else(|| {
        json!({ "listening": Value::Null, "hosts": [], "relay": Value::Null })
    });
    v["activity"] = Value::Array(st.mail.as_ref().map(|m| m.activity()).unwrap_or_default());
    v["outbound"] = st.sending().map_or(Value::Null, |o| o.status());
    // the nodes that send the fleet's mail out, and what each says of its port 25
    let (me, version) = (st.node(), st.store.version());
    v["senders"] = Value::Array(
        st.store
            .list_nodes()
            .iter()
            .filter(|n| n.mail_send)
            .map(|n| {
                let (online, port25) = if n.name.eq_ignore_ascii_case(&me) {
                    (json!(true), v["outbound"]["port25"].clone())
                } else {
                    let status = st.fleet.status(&n.name, &version).unwrap_or(Value::Null);
                    (status["online"].clone(), status["status"]["mail_out"]["port25"].clone())
                };
                json!({ "name": n.name, "enabled": n.enabled, "online": online, "mail_hostname": n.mail_hostname, "port25": port25 })
            })
            .collect(),
    );
    ok(v)
}

/// `{"to": "someone@example.com"}`: send a short test message the way the
/// fleet sends its own mail (signed by an administrators' zone, handed to a
/// sending node where this one sends none), so an administrator can see
/// whether it arrives and where it lands. Administrators only.
async fn email_test(State(st): St, bytes: Bytes) -> ApiResult {
    let request: Value = body(&bytes)?;
    let to = request.get("to").and_then(Value::as_str).map(|t| t.trim().to_ascii_lowercase()).unwrap_or_default();
    let to = crate::items::check_mailbox("to", &to)?;
    let mail = st.sending().ok_or_else(|| bad("this node sends no mail"))?;
    if mail.sending_zone(st.panel_host.as_deref()).is_none() {
        return Err(bad("no zone of the administrators has a DKIM key to sign the mail with"));
    }
    let brand = st.store.deployment().brand().to_string();
    let node = st.node();
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
    let subject = format!("{brand}：发信检查 / Mail delivery check");
    let text = format!(
        "你好，\n\n\
         这是 {brand} 的发信检查，由节点 {node} 在 {now} 发出。能在收件箱里读到它，\
         就说明 {brand} 发往这个地址的提醒和验证信都能送到。\n\n\
         如果它进了垃圾邮件，把它标记为「不是垃圾邮件」，以后的信就更容易直接进收件箱。\n\n\
         ----\n\n\
         Hello,\n\n\
         This is a delivery check from {brand}, sent by node {node} at {now}. If you can read it in\n\
         your inbox, alerts and verification mails from {brand} reach this address. If it landed in\n\
         spam, marking it as not spam helps the next ones arrive in the inbox.\n\n\
         -- {brand}\n"
    );
    let started = std::time::Instant::now();
    match mail.notify(crate::mail_out::Purpose::Test, "test", &to, &subject, &text).await {
        // (the address it actually went from)
        Ok(from) => ok(json!({ "sent": true, "from": from, "to": to, "ms": started.elapsed().as_millis() as u64 })),
        Err(why) => ok(json!({ "sent": false, "reason": why.message, "to": to })),
    }
}

/// A zone's mail routing: is it on, its rules, its DKIM key (never the
/// private part), and whether the DNS the world needs (MX at the zone, an
/// SPF that allows the exchangers, the DKIM key's TXT) is there; what is
/// missing comes back ready to paste.
async fn email_zone(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    let (z, records) = st.store.list_records(&zone_id)?;
    let rules = st.store.items::<EmailRule>(&zone_id)?;
    let apex = |rtype: &str| {
        records.iter().filter(|r| r.rtype == rtype && r.name == z.name).map(|r| r.content.clone()).collect::<Vec<_>>()
    };
    let mx = apex("MX");
    let spf: Vec<String> = apex("TXT").into_iter().filter(|t| t.starts_with("v=spf1")).collect();
    let mut needed = Vec::new();
    if mx.is_empty() {
        needed.push(json!({ "type": "MX", "name": z.name, "priority": 10,
            "content": st.mail.as_ref().and_then(|m| m.hosts.first().cloned()).unwrap_or_else(|| "mx.example".into()) }));
    }
    // the machines that send as this zone: the exchangers, else (crate::mail_out) the sending nodes
    let senders: Vec<crate::items::EdgeNode> = st.store.list_nodes().into_iter().filter(|n| n.enabled && n.mail_send).collect();
    let sender_terms: Vec<(String, String)> = senders
        .iter()
        .flat_map(|n| {
            let v4 = n.ipv4.map(|ip| (n.name.clone(), format!("ip4:{ip}")));
            let v6 = n.ipv6.map(|ip| (n.name.clone(), format!("ip6:{ip}")));
            v4.into_iter().chain(v6)
        })
        .collect();
    let mut spf_suggested = Value::Null;
    let mut spf_missing: Vec<String> = Vec::new();
    match spf.first() {
        None => {
            let terms: Vec<&str> = sender_terms.iter().map(|(_, t)| t.as_str()).collect();
            let content = if terms.is_empty() { "v=spf1 mx -all".to_string() } else { format!("v=spf1 mx {} -all", terms.join(" ")) };
            needed.push(json!({ "type": "TXT", "name": z.name, "content": content }));
        }
        Some(have) => {
            let words: Vec<String> = have.split_whitespace().map(|w| w.to_ascii_lowercase()).collect();
            let absent: Vec<&(String, String)> = sender_terms.iter().filter(|(_, t)| !words.iter().any(|w| w.trim_start_matches('+') == t.as_str())).collect();
            if !absent.is_empty() {
                // the record is changed, not a second one added (two SPF records fail both)
                let mut out: Vec<String> = have.split_whitespace().map(str::to_string).collect();
                let at = out.iter().position(|w| w.to_ascii_lowercase().trim_start_matches(['+', '-', '~', '?']) == "all" || w.to_ascii_lowercase().starts_with("redirect=")).unwrap_or(out.len());
                for (i, (_, t)) in absent.iter().enumerate() {
                    out.insert(at + i, t.clone());
                }
                spf_suggested = json!(out.join(" "));
                spf_missing = absent.iter().map(|(n, _)| n.clone()).collect();
                spf_missing.dedup();
            }
        }
    }
    // a DMARC record (p=none: reports only) is what big mailbox providers want of a sending domain
    let dmarc_name = format!("_dmarc.{}", z.name);
    let dmarc: Vec<String> = records.iter().filter(|r| r.rtype == "TXT" && r.name == dmarc_name && r.content.starts_with("v=DMARC1")).map(|r| r.content.clone()).collect();
    if dmarc.is_empty() && !senders.is_empty() {
        needed.push(json!({ "type": "TXT", "name": dmarc_name, "content": "v=DMARC1; p=none; adkim=r; aspf=r" }));
    }
    let (dkim, dkim_needed) = crate::dkim::view(&z, &records);
    needed.extend(dkim_needed);
    let mut v = json!({
        "enabled": z.settings.email_routing,
        "rules": rules.iter().map(Item::public).collect::<Vec<_>>(),
        "mx": mx,
        "spf": spf,
        "spf_suggested": spf_suggested,
        "spf_missing_senders": spf_missing,
        "dmarc": dmarc,
        "senders": senders.iter().map(|n| n.name.clone()).collect::<Vec<_>>(),
        "needed_records": needed,
    });
    if let Some(o) = v.as_object_mut() {
        o.extend(dkim);
    }
    ok(v)
}

/// Change a zone's e-mail settings: for now its DKIM key
/// (`dkim_selector`, `dkim_private_key`; see crate::dkim::patch). Answers
/// what GET does.
async fn patch_email(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    crate::dkim::patch(&st.store, &zone_id, &body::<Value>(&bytes)?).await?;
    email_zone(State(st), Path(zone_id)).await
}

// ----------------------------------------------------------- origin CA ----

/// A zone's private origin CA (crate::origin_ca): its certificate, never its key.
async fn get_origin_ca(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(crate::origin_ca::view(&st.store.get_zone(&zone_id)?))
}

/// Make the zone's origin CA (409 if it has one).
async fn create_origin_ca(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(crate::origin_ca::view(&crate::origin_ca::create(&st.store, &zone_id).await?))
}

async fn delete_origin_ca(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    crate::origin_ca::remove(&st.store, &zone_id).await?;
    ok(json!({ "id": zone_id }))
}

/// Sign a certificate for names of the zone; its key is in this answer only.
async fn sign_origin_ca(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let zone = st.store.get_zone(&zone_id)?;
    ok(crate::origin_ca::sign(&zone, &body(&bytes)?)?)
}

// --------------------------------------------------------- signed URLs ----

/// A zone's signed URLs (crate::edge::signedurl): its paths and keys, never a secret.
async fn get_signed_urls(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(crate::edge::signedurl::view(&st.store.get_zone(&zone_id)?))
}

/// Set the paths that need a signature (`{"paths": [...]}`).
async fn patch_signed_urls(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(crate::edge::signedurl::view(&crate::edge::signedurl::set_paths(&st.store, &zone_id, body(&bytes)?).await?))
}

async fn list_signing_keys(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(crate::edge::signedurl::view(&st.store.get_zone(&zone_id)?)["keys"].clone())
}

/// Add a key (an empty body: the server makes its secret); the answer is
/// the only one that holds the secret. A body that does not parse gets an
/// error of its own, since the parser's would quote what was sent.
async fn create_signing_key(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let new = if bytes.iter().all(u8::is_ascii_whitespace) {
        Default::default()
    } else {
        serde_json::from_slice(&bytes).map_err(|_| bad(r#"invalid request body: send nothing, {}, or {"secret": "<32 to 128 base64 characters>"}"#))?
    };
    ok(crate::edge::signedurl::add_key(&st.store, &zone_id, new).await?)
}

async fn get_signing_key(State(st): St, Path((zone_id, key_id)): Path<(String, String)>) -> ApiResult {
    ok(crate::edge::signedurl::key_view(&st.store.get_zone(&zone_id)?, &key_id)?)
}

/// Make a key `active` or `retired` (`{"state": ...}`).
async fn patch_signing_key(State(st): St, Path((zone_id, key_id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    ok(crate::edge::signedurl::set_state(&st.store, &zone_id, &key_id, body(&bytes)?).await?)
}

async fn delete_signing_key(State(st): St, Path((zone_id, key_id)): Path<(String, String)>) -> ApiResult {
    crate::edge::signedurl::remove_key(&st.store, &zone_id, &key_id).await?;
    ok(json!({ "id": key_id }))
}

// ------------------------------------------------- cache and security ----

#[derive(Deserialize)]
struct PurgeBody {
    #[serde(default)]
    purge_everything: bool,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    prefixes: Vec<String>,
    /// What the origin tagged with one of these in its `Cache-Tag` header.
    #[serde(default)]
    tags: Vec<String>,
    /// Everything of these host names (Cloudflare's `hosts`).
    #[serde(default)]
    hosts: Vec<String>,
}

async fn purge_cache(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    purge(&st, &zone_id, body(&bytes)?).await
}

/// `GET /zones/{id}/cache/analysis`: what the cache did for the zone's latest
/// requests, out of the request log of this node (`fleet=1`: of every node,
/// asked now; `node=NAME`: of that one), and why it did no more.
async fn cache_analysis(State(st): St, Path(zone_id): Path<String>, Query(mut q): Params) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    let (fleet, only) = (crate::fleetview::wants_fleet(&mut q).map_err(bad)?, crate::fleetview::wants_node(&mut q));
    if !fleet && only.is_none() {
        let mine = crate::edge::cacheanalysis::view(&st.edge.reqlog, &zone_id);
        let mut v = crate::edge::cacheanalysis::merge(std::iter::once(&mine));
        v["node"] = json!(st.node());
        return ok(v);
    }
    let views = fleet_views(&st, crate::fleetview::Kind::CacheAnalysis, &[("zone".into(), zone_id)], None, only.as_deref()).await?;
    let mut v = crate::edge::cacheanalysis::merge(views.iter().filter_map(|(_, view)| view.as_ref().ok()));
    v["node"] = json!(st.node());
    v["nodes"] = crate::fleetview::nodes(&views, &st.node());
    v["fleet"] = json!(true);
    ok(v)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrefetchBody {
    files: Vec<String>,
    /// Only these nodes; left out, every node that serves the zone.
    #[serde(default)]
    nodes: Vec<String>,
}

/// What a node is sent of it (crate::fleetview::Kind::CachePrefetch).
#[derive(Deserialize, serde::Serialize)]
struct PrefetchHere {
    files: Vec<String>,
    /// The zone's purges of the last minutes: the node waits until it has them.
    #[serde(default)]
    purges: Vec<String>,
}

/// `POST /zones/{id}/cache/prefetch`: every node that serves the zone fetches
/// the URLs into its cache now (crate::edge::prefetch); the answer says of
/// each URL what came of it on each node.
async fn cache_prefetch(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let zone = st.store.get_zone(&zone_id)?;
    let b: PrefetchBody = body(&bytes)?;
    let mut files: Vec<String> = Vec::new();
    for url in b.files.iter().map(|u| u.trim().to_string()).filter(|u| !u.is_empty()) {
        if !files.contains(&url) {
            files.push(url);
        }
    }
    crate::edge::prefetch::check(&st.store.snapshot(), &zone_id, &files).map_err(bad)?;
    let me = st.node().to_ascii_lowercase();
    let mut others = fleet_others(&st, &me, None)?;
    let serving = &zone.settings.edge_nodes;
    let named = |list: &[String], name: &str| list.iter().any(|n| n.trim().eq_ignore_ascii_case(name));
    let known = |name: &str| name == me || others.reached.iter().any(|n| n.name == name) || others.missing.iter().any(|(n, _)| n == name);
    if let Some(stranger) = b.nodes.iter().find(|n| !known(&n.trim().to_ascii_lowercase())) {
        return Err(bad(format!("no node named '{}' serves requests", stranger.trim())));
    }
    let wanted = |name: &str| if b.nodes.is_empty() { serving.is_empty() || named(serving, name) } else { named(&b.nodes, name) };
    others.reached.retain(|n| wanted(&n.name));
    others.missing.retain(|(n, _)| wanted(n));
    // (a node remembers its latest purges only: the newest few are enough, they come in order)
    let since = crate::sync::clock::unix_ms().saturating_sub(crate::edge::prefetch::PURGE_NEWS.as_millis() as u64);
    let purges = st.store.snapshot().purges.iter().rev().filter(|p| p.zone_id == zone_id && p.sync.updated_ms >= since).take(5).map(|p| p.id.clone()).collect();
    if !others.reached.is_empty() && !st.views.admit() {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, 1000, "the nodes were asked too often just now: try again in a moment".into()));
    }
    let ask = serde_json::to_vec(&PrefetchHere { files: files.clone(), purges }).map_err(|e| bad(e.to_string()))?;
    let own = wanted(&me).then_some(me.as_str());
    let views = gather_views(&st, crate::fleetview::Kind::CachePrefetch, &[("zone".into(), zone_id)], Some(ask.into()), others, own).await;
    let files: Vec<Value> = files
        .iter()
        .map(|url| {
            let mut nodes: Vec<Value> = views
                .iter()
                .filter_map(|(name, view)| {
                    let mut one = view.as_ref().ok()?["files"].as_array()?.iter().find(|f| f["url"] == url.as_str())?.clone();
                    one.as_object_mut()?.remove("url");
                    one["node"] = json!(name);
                    Some(one)
                })
                .collect();
            nodes.sort_by(|a, b| a["node"].as_str().cmp(&b["node"].as_str()));
            json!({ "url": url, "nodes": nodes })
        })
        .collect();
    let mut nodes = crate::fleetview::nodes(&views, &me);
    for n in nodes.as_array_mut().into_iter().flatten() {
        // a node that answered, but did not fetch
        let said = views.iter().find(|(name, _)| n["name"] == name.as_str()).and_then(|(_, v)| v.as_ref().ok()?["error"].as_str().map(String::from));
        if let Some(why) = said {
            n["ok"] = json!(false);
            n["error"] = json!("busy");
            n["message"] = json!(why);
        }
    }
    ok(json!({ "files": files, "nodes": nodes }))
}

/// Purge what the reserved `/cdn-cgi/fucf-warp` endpoint keeps in the edge
/// cache; `files` and `prefixes` name its objects by their keys.
async fn purge_warp_cache(State(st): St, bytes: Bytes) -> ApiResult {
    purge(&st, crate::edge::warp::CACHE_SCOPE, body(&bytes)?).await
}

/// Drop cached objects of one scope (a zone, or the edge's own) on this
/// node and, through the configuration, on every other one.
async fn purge(st: &ApiState, scope: &str, mut b: PurgeBody) -> ApiResult {
    // a host is the prefix that ends where its paths begin
    let hosts = std::mem::take(&mut b.hosts);
    b.prefixes.extend(hosts.iter().map(|h| h.trim().trim_end_matches('/').to_ascii_lowercase()).filter(|h| !h.is_empty()).map(|h| format!("{h}/")));
    b.tags = b.tags.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
    if !b.purge_everything && b.files.is_empty() && b.prefixes.is_empty() && b.tags.is_empty() {
        return Err(bad("specify purge_everything, files, prefixes, hosts or tags"));
    }
    let purge_id = st.store.add_purge_async(scope, b.purge_everything, b.files.clone(), b.prefixes.clone(), b.tags.clone()).await?;
    let purged = crate::edge::cache::apply_purge(&st.cache, &purge_id, scope, b.purge_everything, &b.files, &b.prefixes, &b.tags);
    ok(json!({ "id": scope, "purge_id": purge_id, "purged": purged }))
}

async fn purge_status(State(st): St, Path((zone_id, purge_id)): Path<(String, String)>) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    purge_progress(&st, &zone_id, &purge_id)
}

async fn warp_purge_status(State(st): St, Path(purge_id): Path<String>) -> ApiResult {
    purge_progress(&st, crate::edge::warp::CACHE_SCOPE, &purge_id)
}

/// Where a purge of `scope` stands on every node: what it took on the
/// nodes that applied it (as they told in their status), and which are
/// still to (or out of touch, and apply it when they are back).
fn purge_progress(st: &ApiState, scope: &str, purge_id: &str) -> ApiResult {
    let snap = st.store.snapshot();
    if !snap.purges.iter().any(|p| p.id == purge_id && p.zone_id == scope) {
        return Err(StoreError::NotFound.into());
    }
    let (me, version) = (st.node(), st.store.version());
    let mut names: Vec<String> = st.store.list_nodes().into_iter().map(|n| n.name).collect();
    for known in std::iter::once(me.clone()).chain(st.fleet.all(&version).as_object().into_iter().flat_map(|peers| peers.keys().cloned())) {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(&known)) {
            names.push(known);
        }
    }
    let (mut objects, mut applied, mut waiting) = (0usize, 0usize, 0usize);
    let nodes: Vec<Value> = names
        .iter()
        .map(|name| {
            let own = name.eq_ignore_ascii_case(&me);
            let peer = if own { None } else { st.fleet.status(name, &version) };
            let online = own || peer.as_ref().is_some_and(|p| p["online"] == true);
            let took = if own {
                st.cache.purged(purge_id)
            } else {
                peer.as_ref()
                    .and_then(|p| p["status"]["purges"].as_array().cloned())
                    .and_then(|done| done.iter().find(|d| d["id"] == purge_id).and_then(|d| d["objects"].as_u64()))
                    .map(|n| n as usize)
            };
            match took {
                Some(n) => {
                    objects += n;
                    applied += 1;
                }
                None if online => waiting += 1,
                None => {}
            }
            json!({ "node": name, "self": own, "online": online, "purged": took })
        })
        .collect();
    ok(json!({ "id": purge_id, "objects": objects, "applied": applied, "waiting": waiting, "nodes": nodes }))
}

/// Score a request with the zone's managed ruleset (crate::edge::wafscore):
/// nothing is sent anywhere, nothing logged.
async fn waf_score(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let zone = st.store.get_zone(&zone_id)?;
    let t = body::<crate::edge::wafscore::Try>(&bytes)?;
    ok(crate::edge::wafscore::try_request(&zone.name, &zone.settings, t).map_err(bad)?)
}

async fn security_events(State(st): St, Path(zone_id): Path<String>, Query(q): Params) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    let limit = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(100usize).min(5000);
    let mut events = st.waf.events(&zone_id, limit);
    let me = st.node();
    events.iter_mut().filter(|e| e.node.is_empty()).for_each(|e| e.node = me.clone());
    ok(serde_json::to_value(events).unwrap_or_default())
}

/// The zone's security events picked by filters (crate::edge::secstats),
/// a page at a time: `since` (a window, as the analytics take it), `source`,
/// `action`, `country`, `asn`, `node`, `ip`, `host`, `q`, `page`, `per_page`.
async fn search_security_events(State(st): St, Path(zone_id): Path<String>, Query(q): Params) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    let now = crate::edge::stats::now_secs();
    let filter = crate::edge::secstats::Filter::parse(&q, now.saturating_sub(window(&q, 1440)? * 60)).map_err(bad)?;
    let (page, per_page) = crate::edge::secstats::paging(&q);
    let mut events = st.waf.events(&zone_id, usize::MAX);
    let me = st.node();
    events.iter_mut().filter(|e| e.node.is_empty()).for_each(|e| e.node = me.clone());
    ok(crate::edge::secstats::search(&events, &filter, page, per_page))
}

/// `GET /zones/{id}/security/scraping`: how many pages a client may read at
/// this moment, by what this node has seen of the zone (`fleet=1`: on every
/// node, asked now; `node=NAME`: on that one), and who is held back
/// (crate::edge::scrapelimit).
async fn scraping(State(st): St, Path(zone_id): Path<String>, Query(mut q): Params) -> ApiResult {
    let zone = st.store.get_zone(&zone_id)?;
    let (fleet, only) = (crate::fleetview::wants_fleet(&mut q).map_err(bad)?, crate::fleetview::wants_node(&mut q));
    let me = st.node();
    if !fleet && only.is_none() {
        let mut v = st.waf.scrape_view(&zone.id, &zone.settings.scrape_limit);
        v["node"] = json!(me);
        return ok(v);
    }
    let views = fleet_views(&st, crate::fleetview::Kind::Scraping, &[("zone".into(), zone_id)], None, only.as_deref()).await?;
    ok(json!({ "fleet": true, "node": me, "mode": zone.settings.scrape_limit, "nodes": crate::fleetview::nodes(&views, &me), "by_node": crate::fleetview::by_node(&views) }))
}

/// The leaderboards of what the automatic firewall banned for attacking
/// (crate::edge::secstats::boards): `board` is `ips` (the default), `asns`
/// or `countries`; `all=1` puts every address that attacked on the
/// boards, banned or not. Filters: `since`, `country`, `asn`, `q`; a page
/// at a time (`page`, `per_page`).
async fn security_bans(State(st): St, Path(zone_id): Path<String>, Query(q): Params) -> ApiResult {
    use crate::edge::{autofw, secstats};
    let zone = st.store.get_zone(&zone_id)?;
    let now = crate::edge::stats::now_secs();
    let filter = secstats::Filter::parse(&q, now.saturating_sub(window(&q, 1440)? * 60)).map_err(bad)?;
    let (page, per_page) = secstats::paging(&q);
    let rules = st.store.items::<FirewallRule>(&zone_id)?;
    let bans_of = |by: &str| rules.iter().find(|r| r.managed_by == by).map(|r| r.auto_bans.clone()).unwrap_or_default();
    let (ip_bans, net_bans) = (bans_of(autofw::MANAGED_BY), bans_of(autofw::MANAGED_BY_NETWORKS));
    let events = st.waf.events(&zone_id, usize::MAX);
    let geo = st.edge.geo.get().cloned();
    let locate = |ip: std::net::IpAddr| {
        let Some(geo) = &geo else { return secstats::Whereabouts::default() };
        let l = geo.locate(ip);
        secstats::Whereabouts { country: l.country.unwrap_or_default(), asn: l.asn.map(i64::from).unwrap_or(0), as_org: l.as_org.unwrap_or_default() }
    };
    let all = q.get("all").is_some_and(|v| v == "1" || v == "true");
    let b = secstats::boards(&events, &ip_bans, &net_bans, now, &filter, all, locate);
    let board = q.get("board").map(String::as_str).unwrap_or("ips");
    let (items, total, page, pages) = match board {
        "ips" => {
            let (items, page, pages) = secstats::page(&b.ips, page, per_page);
            (serde_json::to_value(items).unwrap_or_default(), b.ips.len(), page, pages)
        }
        "asns" => {
            let (items, page, pages) = secstats::page(&b.asns, page, per_page);
            (serde_json::to_value(items).unwrap_or_default(), b.asns.len(), page, pages)
        }
        "countries" => {
            let (items, page, pages) = secstats::page(&b.countries, page, per_page);
            (serde_json::to_value(items).unwrap_or_default(), b.countries.len(), page, pages)
        }
        _ => return Err(bad("'board' must be ips, asns or countries")),
    };
    ok(json!({
        "board": board,
        "items": items,
        "total": total,
        "page": page,
        "pages": pages,
        "per_page": per_page,
        "since": crate::store::rfc3339(filter.from as i64),
        "oldest": events.iter().map(|e| e.occurred_at.as_str()).min(),
        "auto_firewall": zone.settings.auto_firewall,
        "banned_now": ip_bans.values().filter(|u| **u > now).count(),
        "challenged_networks_now": net_bans.values().filter(|u| **u > now).count(),
    }))
}

// ------------------------------------------------------------- workers ----

fn worker_json(w: &WorkerScript) -> Value {
    json!({
        "id": w.name,
        "size": w.script.len(),
        "kv_bindings": w.kv_bindings,
        "d1_bindings": w.d1_bindings,
        "hyperdrive_bindings": w.hyperdrive_bindings,
        "analytics_engine_bindings": w.analytics_engine_bindings,
        "crons": w.crons,
        "workflow_bindings": w.workflow_bindings,
        "created_on": w.created_on,
        "modified_on": w.modified_on,
    })
}

async fn list_workers(State(st): St, axum::Extension(who): Who) -> ApiResult {
    let reach = Reach::of(&who);
    ok(Value::Array(st.store.list_workers().iter().filter(|w| reach.sees(w.owner.as_deref())).map(worker_json).collect()))
}

/// A script the caller reaches (crate::tenancy::Reach); another account's
/// is answered as not there.
fn own_worker(st: &ApiState, who: &Principal, name: &str) -> Result<WorkerScript, ApiError> {
    let w = st.store.get_worker(name)?;
    if !Reach::of(who).sees(w.owner.as_deref()) {
        return Err(StoreError::NotFound.into());
    }
    Ok(w)
}

/// The owner of what the caller makes or changes: `None` for
/// administrators, the user's id for a user (crate::tenancy::Reach::maker).
fn actor(who: &Principal) -> Result<Option<String>, ApiError> {
    Ok(Reach::of(who).maker()?)
}

/// A script of `owner` may be bound only to that account's KV namespaces
/// and D1 databases (crate::tenancy::may_reference), and only an
/// administrators' script to Hyperdrive and Analytics Engine: a Hyperdrive
/// config logs in to a database with the administrators' credentials, and
/// an Analytics Engine dataset is one for the whole fleet, which only
/// administrators read, so neither can be given to one account alone.
/// Workflow bindings are checked where they are set
/// (crate::workers::workflows::set_bindings).
/// Nobody's script is bound to the storage of the built-in auth service, which
/// holds its signing key (crate::workers::auth_service::is_private).
fn check_bindings(
    st: &ApiState,
    who: &Principal,
    owner: Option<&str>,
    kv: Option<&std::collections::BTreeMap<String, String>>,
    d1: Option<&std::collections::BTreeMap<String, String>>,
    hyperdrive: Option<&std::collections::BTreeMap<String, String>>,
    analytics_engine: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<(), ApiError> {
    let by_token = matches!(who.via, Via::Token | Via::Agent);
    let closed = st.store.with_data(|d| {
        let closed = |id: &&String| crate::workers::auth_service::is_reserved(d, id) || (by_token && crate::workers::auth_service::is_private(d, id));
        kv.into_iter().chain(d1).flat_map(|b| b.values()).find(closed).cloned()
    });
    if let Some(id) = closed {
        return Err(ApiError(StatusCode::FORBIDDEN, 9109, format!("'{id}' is the built-in auth service's own storage: no other Worker is bound to it")));
    }
    let Some(owner) = owner else { return Ok(()) };
    if hyperdrive.is_some_and(|b| !b.is_empty()) || analytics_engine.is_some_and(|b| !b.is_empty()) {
        return Err(bad("Hyperdrive and Analytics Engine bindings are for the administrators' Workers only"));
    }
    let fits = |of: Option<&str>| crate::tenancy::may_reference(Some(owner), of);
    for id in kv.into_iter().flat_map(|b| b.values()) {
        let kv = kv_store(st)?;
        if !kv.get_namespace(id).is_some_and(|ns| fits(ns.owner.as_deref())) {
            return Err(ApiError(StatusCode::BAD_REQUEST, 10041, format!("there is no KV namespace '{id}' on this account")));
        }
    }
    for id in d1.into_iter().flat_map(|b| b.values()) {
        let d1 = d1_store(st)?;
        if !d1.get_database(id).is_some_and(|db| fits(db.owner.as_deref())) {
            return Err(ApiError(StatusCode::BAD_REQUEST, 7404, format!("there is no D1 database '{id}' on this account")));
        }
    }
    Ok(())
}

/// The limits in effect and what the caller's account uses of them: the
/// Workers objects of the configuration, its KV namespaces and D1
/// databases. `limited`: whether the quotas hold for this account (they
/// hold for every user's, not for the administrators').
async fn get_worker_limits(State(st): St, axum::Extension(who): Who) -> ApiResult {
    let reach = Reach::of(&who);
    let owner = match &reach {
        Reach::All => None,
        Reach::Own(me) => Some(me.clone()),
        Reach::Nothing => return Err(StoreError::NotFound.into()),
    };
    let (limits, mut usage) = st.store.with_data(|d| (crate::workers::quota::stored(d), crate::workers::quota::usage(d, owner.as_deref())));
    let (kv, d1) = (st.edge.kv.get().cloned(), st.edge.d1.get().cloned());
    let of = owner.clone();
    let (kv, d1) = tokio::task::spawn_blocking(move || (kv.map(|k| k.usage(of.as_deref())), d1.map(|d| d.usage(of.as_deref()))))
        .await
        .map_err(|e| bad(e.to_string()))?;
    usage["kv"] = kv.unwrap_or(Value::Null);
    usage["d1"] = d1.unwrap_or(Value::Null);
    ok(json!({
        "limits": limits.view(),
        "limited": owner.is_some(),
        "cpu_ms": limits.effective().cpu_ms_for(owner.as_deref()),
        "usage": usage,
        "modified_on": limits.modified_on,
    }))
}

/// Change some of the limits (administrators only, see `permitted`):
/// a body of `{name: whole number}` for any of them.
async fn patch_worker_limits(State(st): St, bytes: Bytes) -> ApiResult {
    let changes: Value = body(&bytes)?;
    let limits = st.store.set_worker_limits_async(move |l| l.changed(&changes).map_err(StoreError::Invalid)).await?;
    wake_push(&st);
    ok(json!({ "limits": limits.view(), "modified_on": limits.modified_on }))
}

/// Upload a script: the request body is the JavaScript source, or wrangler's
/// `multipart/form-data` upload holding one module (see `workers::upload`).
async fn put_worker(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, headers: header::HeaderMap, bytes: Bytes) -> ApiResult {
    let reach = Reach::of(&who);
    if st.store.get_worker(&name).is_ok_and(|w| reach.sees(w.owner.as_deref()) && !w.hyperdrive_bindings.is_empty()) {
        may_use_hyperdrive(&who)?;
    }
    let content_type = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let (script, workflow_bindings) = if crate::workers::upload::is_multipart(content_type) {
        let up = crate::workers::upload::parse_upload(content_type, &bytes).map_err(bad)?;
        (up.script, up.workflow_bindings)
    } else {
        (String::from_utf8(bytes.to_vec()).map_err(|_| bad("script must be UTF-8"))?, Default::default())
    };
    if script.trim().is_empty() {
        return Err(bad("script is empty"));
    }
    crate::workers::check_syntax(&script).map_err(bad)?;
    // a user's new script is theirs; another account's name is taken (crate::store::apply_put_worker)
    let change = crate::store::WorkerChange { script: Some(script), ..Default::default() };
    let mut w = st.store.change_worker_async(actor(&who)?, &name, change).await?;
    // an upload without workflow bindings keeps those set before, as it
    // keeps the vars and the KV and D1 bindings
    if !workflow_bindings.is_empty() {
        w = crate::workers::workflows::set_bindings(&st.store, &reach, &name, workflow_bindings).await?;
    }
    ok(worker_json(&w))
}

async fn get_worker(State(st): St, Extension(who): Extension<Principal>, Path(name): Path<String>) -> Result<Response, ApiError> {
    let w = own_worker(&st, &who, &name)?;
    // the source may hold what the vars would (a viewer sees those as "***")
    if who.role == Role::Viewer {
        return Err(ApiError(StatusCode::FORBIDDEN, 2010, "your role does not allow this".into()));
    }
    Ok(([(header::CONTENT_TYPE, "application/javascript")], w.script).into_response())
}

async fn delete_worker(State(st): St, axum::Extension(who): Who, Path(name): Path<String>) -> ApiResult {
    st.store.delete_worker_as_async(actor(&who)?, &name).await?;
    ok(json!({ "id": name }))
}

async fn get_worker_settings(State(st): St, Extension(who): Extension<Principal>, Path(name): Path<String>) -> ApiResult {
    let w = own_worker(&st, &who, &name)?;
    let secret_vars: Vec<String> = w.secret_var_names().into_iter().map(str::to_string).collect();
    let vars = if who.role == Role::Viewer {
        w.vars.keys().map(|k| (k.clone(), "***".to_string())).collect()
    } else {
        w.vars
    };
    ok(json!({
        "vars": vars,
        "secret_vars": secret_vars,
        "kv_bindings": w.kv_bindings,
        "d1_bindings": w.d1_bindings,
        "hyperdrive_bindings": w.hyperdrive_bindings,
        "analytics_engine_bindings": w.analytics_engine_bindings,
        "send_email_bindings": w.send_email_bindings,
        "crons": w.crons,
        "workflow_bindings": w.workflow_bindings,
        "cache_options": w.cache_options.unwrap_or_default(),
    }))
}

#[derive(Deserialize)]
struct WorkerSettings {
    #[serde(default)]
    vars: Option<std::collections::BTreeMap<String, String>>,
    /// The names of the vars that hold secrets (all of them, each time).
    #[serde(default)]
    secret_vars: Option<std::collections::BTreeSet<String>>,
    #[serde(default)]
    kv_bindings: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    d1_bindings: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    hyperdrive_bindings: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    analytics_engine_bindings: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    send_email_bindings: Option<std::collections::BTreeMap<String, crate::items::SendEmailBinding>>,
    #[serde(default)]
    crons: Option<Vec<String>>,
    #[serde(default)]
    workflow_bindings: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    cache_options: Option<crate::items::WorkerCache>,
}

/// Code bound to a Hyperdrive config runs SQL as that config's database
/// user, so writing it, or binding it, is as much as holding the config:
/// administrators only, and their API tokens need Hyperdrive Write too.
fn may_use_hyperdrive(who: &Principal) -> Result<(), ApiError> {
    let token_may = || who.grant.as_ref().is_some_and(|g| g.allows("PUT", "/hyperdrive/configs", who.user_id.as_deref().unwrap_or_default()));
    if who.role != Role::Admin || (who.scoped() && !token_may()) {
        return Err(ApiError(StatusCode::FORBIDDEN, 2010, "only administrators change Workers bound to Hyperdrive (an API token also needs Hyperdrive Write)".into()));
    }
    Ok(())
}

async fn patch_worker_settings(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, bytes: Bytes) -> ApiResult {
    let b: WorkerSettings = body(&bytes)?;
    if let Some(crons) = &b.crons {
        for expr in crons {
            crate::workers::cron::CronExpr::parse(expr).map_err(bad)?;
        }
    }
    let send_email_bindings = match b.send_email_bindings {
        Some(map) => {
            let mut out = std::collections::BTreeMap::new();
            if map.len() > 10 {
                return Err(bad("at most 10 send-email bindings"));
            }
            for (name, binding) in map {
                let ident = name.len() <= 64
                    && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
                if !ident {
                    return Err(bad(format!("send-email binding '{name}': a name is a JavaScript identifier of at most 64 characters")));
                }
                out.insert(name, binding.checked()?);
            }
            Some(out)
        }
        None => None,
    };
    if b.hyperdrive_bindings.is_some() || b.analytics_engine_bindings.is_some() || send_email_bindings.is_some() || b.vars.is_some() || b.kv_bindings.is_some() || b.d1_bindings.is_some() || b.workflow_bindings.is_some() {
        // the Hyperdrive and Analytics Engine bindings and the names the
        // Worker's env will hold besides each, after this change: a new var
        // must not hide one either
        let w = own_worker(&st, &who, &name)?;
        check_bindings(&st, &who, w.owner.as_deref(), b.kv_bindings.as_ref(), b.d1_bindings.as_ref(), b.hyperdrive_bindings.as_ref(), b.analytics_engine_bindings.as_ref())?;
        let hd = b.hyperdrive_bindings.as_ref().unwrap_or(&w.hyperdrive_bindings);
        let ae = b.analytics_engine_bindings.as_ref().unwrap_or(&w.analytics_engine_bindings);
        if !hd.is_empty() || !w.hyperdrive_bindings.is_empty() {
            may_use_hyperdrive(&who)?;
        }
        let plain: Vec<&str> = b.vars.as_ref().unwrap_or(&w.vars).keys()
            .chain(b.kv_bindings.as_ref().unwrap_or(&w.kv_bindings).keys())
            .chain(b.d1_bindings.as_ref().unwrap_or(&w.d1_bindings).keys())
            .chain(b.workflow_bindings.as_ref().unwrap_or(&w.workflow_bindings).keys())
            .map(String::as_str)
            .collect();
        let se = send_email_bindings.as_ref().unwrap_or(&w.send_email_bindings);
        // a send-email binding's name may not hide another binding or var either
        if let Some(clash) = se.keys().find(|n| plain.contains(&n.as_str()) || hd.contains_key(*n) || ae.contains_key(*n)) {
            return Err(bad(format!("'{clash}' is already a binding or variable of this Worker")));
        }
        let plain: Vec<&str> = plain.into_iter().chain(se.keys().map(String::as_str)).collect();
        let besides_hd: Vec<&str> = plain.iter().copied().chain(ae.keys().map(String::as_str)).collect();
        let besides_ae: Vec<&str> = plain.iter().copied().chain(hd.keys().map(String::as_str)).collect();
        crate::workers::hyperdrive::check_bindings(&st.store, hd, &besides_hd).map_err(bad)?;
        crate::workers::analytics_engine::check_bindings(ae, &besides_ae).map_err(bad)?;
    }
    let change = crate::store::WorkerChange {
        script: None,
        vars: b.vars,
        secret_vars: b.secret_vars,
        kv_bindings: b.kv_bindings,
        d1_bindings: b.d1_bindings,
        hyperdrive_bindings: b.hyperdrive_bindings,
        analytics_engine_bindings: b.analytics_engine_bindings,
        send_email_bindings,
        crons: b.crons,
        cache_options: b.cache_options,
    };
    let mut w = st.store.change_worker_async(actor(&who)?, &name, change).await?;
    if let Some(bindings) = b.workflow_bindings {
        w = crate::workers::workflows::set_bindings(&st.store, &Reach::of(&who), &name, bindings).await?;
    }
    wake_push(&st);
    ok(json!({
        "vars": w.vars,
        "secret_vars": w.secret_var_names(),
        "kv_bindings": w.kv_bindings,
        "d1_bindings": w.d1_bindings,
        "hyperdrive_bindings": w.hyperdrive_bindings,
        "analytics_engine_bindings": w.analytics_engine_bindings,
        "send_email_bindings": w.send_email_bindings,
        "crons": w.crons,
        "workflow_bindings": w.workflow_bindings,
        "cache_options": w.cache_options.unwrap_or_default(),
    }))
}

// ----------------------------------------------------------- workflows ----
// Thin handlers: the rules live in crate::workers::workflows, which keeps
// every caller to the workflows of their own account (tenancy::Reach).

/// A request body as JSON, an empty one as null.
fn json_body(bytes: &Bytes) -> Result<Value, ApiError> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Null);
    }
    body(bytes)
}

async fn list_workflows(State(st): St, axum::Extension(who): Who, Query(q): Params) -> ApiResult {
    paginated(crate::workers::workflows::list(&st.store, &Reach::of(&who)), &q, 50)
}

async fn get_workflow(State(st): St, axum::Extension(who): Who, Path(name): Path<String>) -> ApiResult {
    ok(crate::workers::workflows::get(&st.store, &Reach::of(&who), &name)?)
}

async fn put_workflow(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, bytes: Bytes) -> ApiResult {
    let w = crate::workers::workflows::put(&st.store, &Reach::of(&who), &name, json_body(&bytes)?).await?;
    wake_push(&st);
    ok(w)
}

async fn delete_workflow(State(st): St, axum::Extension(who): Who, Path(name): Path<String>) -> ApiResult {
    let gone = crate::workers::workflows::delete(&st.store, &Reach::of(&who), &name).await?;
    wake_push(&st);
    ok(gone)
}

async fn list_workflow_instances(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, Query(q): Params) -> ApiResult {
    let list = crate::workers::workflows::list_instances(&st.store, &Reach::of(&who), &name, q.get("status").map(String::as_str))?;
    paginated(list, &q, 50)
}

async fn create_workflow_instance(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, bytes: Bytes) -> ApiResult {
    let made = crate::workers::workflows::create(&st.store, &Reach::of(&who), &name, json_body(&bytes)?).await?;
    wake_push(&st);
    ok(made)
}

async fn get_workflow_instance(State(st): St, Extension(who): Extension<Principal>, Path((name, id)): Path<(String, String)>) -> ApiResult {
    ok(crate::workers::workflows::get_instance(&st.store, &Reach::of(&who), &name, &id, who.role == Role::Viewer)?)
}

async fn patch_workflow_instance_status(State(st): St, axum::Extension(who): Who, Path((name, id)): Path<(String, String)>, bytes: Bytes) -> ApiResult {
    let done = crate::workers::workflows::set_status(&st.store, &Reach::of(&who), &name, &id, json_body(&bytes)?).await?;
    wake_push(&st);
    ok(done)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TriggerScheduledBody {
    cron: Option<String>,
}

async fn trigger_worker_scheduled(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, bytes: Bytes) -> ApiResult {
    let req: TriggerScheduledBody = if bytes.is_empty() {
        TriggerScheduledBody::default()
    } else {
        body(&bytes)?
    };
    let w = std::sync::Arc::new(own_worker(&st, &who, &name)?);
    let cron_expr = req
        .cron
        .or_else(|| w.crons.first().cloned())
        .unwrap_or_else(|| "* * * * *".into());
    crate::workers::cron::CronExpr::parse(&cron_expr).map_err(bad)?;
    let ms = crate::sync::clock::unix_ms();
    crate::workers::run_scheduled(st.edge.clone(), st.store.snapshot(), w, &cron_expr, ms)
        .await
        .map_err(bad)?;
    ok(json!({ "triggered": true, "cron": cron_expr, "scheduledTime": ms }))
}

// ---------------------------------------- workers: what wrangler asks ----

/// The script, or Cloudflare's "no such Worker" (code 10007), the one
/// answer wrangler takes for "not there yet" (`workers::services`).
fn deployed_worker(st: &ApiState, who: &Principal, name: &str) -> Result<WorkerScript, ApiError> {
    own_worker(st, who, name).map_err(|e| match e {
        ApiError(StatusCode::NOT_FOUND, ..) => ApiError(StatusCode::NOT_FOUND, 10007, "This Worker does not exist on your account.".into()),
        other => other,
    })
}

/// [`deployed_worker`] as the store answers it, for a change made after
/// the script was found (deleted meanwhile: 10007).
fn worker_gone(e: StoreError) -> ApiError {
    match e {
        StoreError::NotFound => ApiError(StatusCode::NOT_FOUND, 10007, "This Worker does not exist on your account.".into()),
        other => other.into(),
    }
}

async fn get_worker_service(State(st): St, axum::Extension(who): Who, Path(name): Path<String>) -> ApiResult {
    ok(crate::workers::services::service(&deployed_worker(&st, &who, &name)?))
}

async fn get_worker_view(State(st): St, axum::Extension(who): Who, Path(name): Path<String>) -> ApiResult {
    ok(crate::workers::services::worker(&deployed_worker(&st, &who, &name)?))
}

/// The account's `workers.dev` subdomain: there is none, and saying "not
/// registered" (10007) would have wrangler offer to register one.
async fn get_workers_subdomain() -> ApiResult {
    Err(ApiError(StatusCode::NOT_FOUND, 1002, crate::workers::services::NO_WORKERS_DEV.into()))
}

async fn get_worker_subdomain(State(st): St, axum::Extension(who): Who, Path(name): Path<String>) -> ApiResult {
    deployed_worker(&st, &who, &name)?;
    ok(crate::workers::services::subdomain())
}

async fn post_worker_subdomain(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, bytes: Bytes) -> ApiResult {
    deployed_worker(&st, &who, &name)?;
    crate::workers::services::check_subdomain(&body::<Value>(&bytes)?).map_err(bad)?;
    ok(crate::workers::services::subdomain())
}

/// Secrets are none here (variables are plain text, set in the settings).
async fn list_worker_secrets(State(st): St, axum::Extension(who): Who, Path(name): Path<String>) -> ApiResult {
    deployed_worker(&st, &who, &name)?;
    ok(json!([]))
}

async fn get_worker_schedules(State(st): St, axum::Extension(who): Who, Path(name): Path<String>) -> ApiResult {
    ok(crate::workers::services::schedules(&deployed_worker(&st, &who, &name)?))
}

async fn put_worker_schedules(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, bytes: Bytes) -> ApiResult {
    deployed_worker(&st, &who, &name)?;
    let crons = crate::workers::services::parse_schedules(&body::<Value>(&bytes)?).map_err(bad)?;
    let change = crate::store::WorkerChange { crons: Some(crons), ..Default::default() };
    let w = st.store.change_worker_async(actor(&who)?, &name, change).await.map_err(worker_gone)?;
    wake_push(&st);
    ok(crate::workers::services::schedules(&w))
}

/// Nothing here keeps deployments (one script is what runs).
async fn list_worker_deployments(State(st): St, axum::Extension(who): Who, Path(name): Path<String>) -> ApiResult {
    deployed_worker(&st, &who, &name)?;
    ok(json!({ "deployments": [] }))
}

/// The versions API (upload a version, deploy versions), which wrangler
/// uses for a Worker that is already there: refused with a 400, which
/// wrangler does not retry, and words that say what to do instead.
async fn worker_versions_refused() -> ApiResult {
    Err(bad(crate::workers::services::NO_VERSIONS))
}

/// Replace the routes of one script, in whichever zones they are or go:
/// each zone's routes change as one step (`batch_items_async`), after the
/// whole body has been checked against every zone it touches. The same
/// route objects the zones' own `/workers/routes` keep, so an API token
/// needs the right to change those in each zone touched, as it would there;
/// without it the answer is Cloudflare's authentication error (10000), on
/// which wrangler goes on route by route through the zones' own paths.
async fn put_worker_routes(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, bytes: Bytes) -> ApiResult {
    use crate::workers::services;
    let w = deployed_worker(&st, &who, &name)?;
    let specs = services::parse_routes(&name, &body::<Value>(&bytes)?).map_err(bad)?;
    let zones = st.store.list_zones();
    let mut wanted: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for spec in &specs {
        let zone = services::zone_for(spec, &zones).map_err(bad)?;
        // routes go only in the caller's zones, and a user's Worker only in that user's
        if !crate::tenancy::may_see(&who, zone.owner.as_deref()) {
            return Err(StoreError::ZoneNotFound.into());
        }
        if !crate::tenancy::may_reference(w.owner.as_deref(), zone.owner.as_deref()) {
            return Err(bad(format!("'{}': a user's Worker runs only in that user's own zones", spec.pattern)));
        }
        wanted.entry(zone.id.clone()).or_default().push(spec.pattern.clone());
    }
    if let Some(owner) = w.owner.as_deref() {
        st.store.with_data(|d| crate::workers::quota::check_script_routes(d, owner, &name, specs.len()))?;
    }
    let mine = |r: &WorkerRoute| r.script.as_deref() == Some(name.as_str());
    let mut touched: std::collections::BTreeSet<String> = wanted.keys().cloned().collect();
    touched.extend(st.store.all_items::<WorkerRoute>().iter().filter(|r| mine(r)).map(|r| r.meta.zone_id.clone()));
    let user = who.user_id.clone().unwrap_or_default();
    for z in &touched {
        let path = format!("/zones/{z}/workers/routes");
        if who.scoped() && !who.grant.as_ref().is_some_and(|g| g.allows("PUT", &path, &user)) {
            return Err(ApiError(StatusCode::FORBIDDEN, 10000, format!("Authentication error: this token may not change the Worker routes of the zone {z}")));
        }
    }
    // every zone is checked before the first is changed
    for (z, patterns) in &wanted {
        services::route_ops(&name, patterns, &st.store.items::<WorkerRoute>(z)?)?;
    }
    for z in &touched {
        let (script, patterns) = (name.clone(), wanted.get(z).cloned().unwrap_or_default());
        st.store.batch_items_async::<WorkerRoute, _>(z, move |current| services::route_ops(&script, &patterns, &current)).await?;
    }
    let zones = st.store.list_zones();
    let out = st
        .store
        .all_items::<WorkerRoute>()
        .iter()
        .filter(|r| mine(r))
        .filter_map(|r| zones.iter().find(|z| z.id == r.meta.zone_id).map(|z| services::route_view(r, z)))
        .collect();
    ok(Value::Array(out))
}

// ------------------------------------------- workers: custom domains ----

/// Whether `who` may see a custom domain: one in a zone of theirs
/// (crate::tenancy), as the zone's records are; other users' are left out
/// of lists and answered as not there.
fn sees_domain(who: &Principal, d: &crate::store::Data, w: &crate::workers::domains::WorkerDomain) -> bool {
    let owner = d.zones.iter().find(|z| z.id == w.meta.zone_id).and_then(|z| z.owner.as_deref());
    crate::tenancy::may_see(who, owner)
}

/// A custom domain changes a zone's Worker routing and its DNS records, so
/// an API token needs the right to change both in each zone touched, as
/// those paths ask; without it the answer is Cloudflare's authentication
/// error. (Which zones and Workers the caller may use at all,
/// [`may_bind`] decides.)
fn may_bind_in(who: &Principal, zones: &std::collections::BTreeSet<String>) -> Result<(), ApiError> {
    if !who.scoped() {
        return Ok(());
    }
    let user = who.user_id.clone().unwrap_or_default();
    for z in zones {
        let allowed = who
            .grant
            .as_ref()
            .is_some_and(|g| g.allows("PUT", &format!("/zones/{z}/workers/routes"), &user) && g.allows("POST", &format!("/zones/{z}/dns_records"), &user));
        if !allowed {
            return Err(ApiError(StatusCode::FORBIDDEN, 10000, format!("Authentication error: this token may not change the Worker routes and DNS records of the zone {z}")));
        }
    }
    Ok(())
}

/// The panel's own host name is answered by the panel before any Worker:
/// binding it would do nothing but hide that.
fn not_the_panel(st: &ApiState, binds: &[crate::workers::domains::Bind]) -> Result<(), ApiError> {
    match binds.iter().find(|b| st.panel_host.as_deref().is_some_and(|p| p.trim().trim_end_matches('.').eq_ignore_ascii_case(&b.hostname))) {
        Some(b) => Err(bad(format!("'{}' is the panel's host name", b.hostname))),
        None => Ok(()),
    }
}

/// May `who` bind the host names of `binds`, each to its Worker: only in
/// the caller's own zones (others' answer as not there), only the caller's
/// own Workers, and a user's Worker only in that user's zones
/// (crate::tenancy::may_reference), whoever binds it.
fn may_bind(st: &ApiState, who: &Principal, binds: &[crate::workers::domains::Bind]) -> Result<(), ApiError> {
    let zones = st.store.list_zones();
    for b in binds {
        let zone = crate::workers::domains::zone_for(b, &zones)?;
        if !crate::tenancy::may_see(who, zone.owner.as_deref()) {
            return Err(StoreError::ZoneNotFound.into());
        }
        // The built-in auth service is the administrators' and hidden from
        // the script endpoints; where it may be bound is its own check
        // (crate::workers::auth_service::check_bind).
        let owner = if b.service == crate::workers::auth_service::SCRIPT_NAME && matches!(Reach::of(who), Reach::All) {
            None
        } else {
            deployed_worker(st, who, &b.service)?.owner
        };
        if !crate::tenancy::may_reference(owner.as_deref(), zone.owner.as_deref()) {
            return Err(bad(format!("'{}': a user's Worker runs only in that user's own zones", b.hostname)));
        }
    }
    Ok(())
}

/// The zones that binding `binds` touches, each found as the binding will.
fn zones_of(st: &ApiState, binds: &[crate::workers::domains::Bind]) -> Result<std::collections::BTreeSet<String>, ApiError> {
    let zones = st.store.list_zones();
    binds.iter().map(|b| Ok(crate::workers::domains::zone_for(b, &zones)?.id.clone())).collect()
}

async fn list_worker_domains(State(st): St, axum::Extension(who): Who, Query(q): Params) -> ApiResult {
    use crate::workers::domains;
    let out = st.store.with_data(|d| d.worker_domains.iter().filter(|w| sees_domain(&who, d, w) && domains::filtered(w, d, &q)).map(|w| domains::view(w, d)).collect());
    paginated(out, &q, 100)
}

async fn get_worker_domain(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    let found = st.store.with_data(|d| d.worker_domains.iter().find(|w| w.meta.id == id && sees_domain(&who, d, w)).map(|w| crate::workers::domains::view(w, d)));
    ok(found.ok_or(StoreError::NotFound)?)
}

/// `PUT /workers/domains`: bind one host name (Cloudflare's "attach").
async fn put_worker_domain(State(st): St, axum::Extension(who): Who, bytes: Bytes) -> ApiResult {
    use crate::workers::domains::{self, DomainOp};
    let b = domains::parse_bind(&body::<Value>(&bytes)?).map_err(bad)?;
    let binds = vec![b];
    not_the_panel(&st, &binds)?;
    may_bind(&st, &who, &binds)?;
    may_bind_in(&who, &zones_of(&st, &binds)?)?;
    let me = who.user_id.clone().filter(|_| who.role != Role::Admin);
    let bound = st
        .store
        .worker_domains_async(move |d| {
            if let Some(me) = &me {
                let hosts: Vec<String> = binds.iter().map(|b| b.hostname.clone()).collect();
                crate::workers::quota::check_domains(d, me, &binds[0].service, &hosts, false)?;
            }
            Ok(binds.into_iter().map(DomainOp::Bind).collect())
        })
        .await?;
    wake_push(&st);
    ok(st.store.with_data(|d| bound.first().map(|w| domains::view(w, d))).unwrap_or(Value::Null))
}

/// `DELETE /workers/domains/{id}`: remove a custom domain and its record.
async fn delete_worker_domain(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    use crate::workers::domains::DomainOp;
    let zone = st
        .store
        .with_data(|d| d.worker_domains.iter().find(|w| w.meta.id == id && sees_domain(&who, d, w)).map(|w| w.meta.zone_id.clone()))
        .ok_or(StoreError::NotFound)?;
    may_bind_in(&who, &std::collections::BTreeSet::from([zone]))?;
    let step = DomainOp::Unbind(id.clone());
    st.store.worker_domains_async(move |_| Ok(vec![step])).await?;
    wake_push(&st);
    ok(json!({ "id": id }))
}

/// wrangler's dry run (crate::workers::domains::changeset).
async fn worker_domains_changeset(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, Query(q): Params, bytes: Bytes) -> ApiResult {
    use crate::workers::domains;
    deployed_worker(&st, &who, &name)?;
    let binds = domains::parse_origins(&name, &body::<Value>(&bytes)?, false, false).map_err(bad)?;
    not_the_panel(&st, &binds)?;
    may_bind(&st, &who, &binds)?;
    let replace = q.get("replace_state").is_some_and(|v| v == "true");
    ok(st.store.with_data(|d| domains::changeset(d, &name, &binds, replace))?)
}

/// wrangler's `PUT .../domains/records`: the script's custom domains made
/// what the body says, as one change. The answer is the script's custom
/// domains afterwards.
async fn put_worker_domain_records(State(st): St, axum::Extension(who): Who, Path(name): Path<String>, bytes: Bytes) -> ApiResult {
    use crate::workers::domains;
    deployed_worker(&st, &who, &name)?;
    let (binds, scope) = domains::parse_records(&name, &body::<Value>(&bytes)?).map_err(bad)?;
    not_the_panel(&st, &binds)?;
    may_bind(&st, &who, &binds)?;
    let mut touched = zones_of(&st, &binds)?;
    if scope {
        let dropped: Vec<String> = st.store.with_data(|d| {
            d.worker_domains.iter().filter(|w| w.service == name && !binds.iter().any(|b| b.hostname == w.hostname)).map(|w| w.meta.zone_id.clone()).collect()
        });
        touched.extend(dropped);
    }
    may_bind_in(&who, &touched)?;
    let script = name.clone();
    let me = who.user_id.clone().filter(|_| who.role != Role::Admin);
    st.store
        .worker_domains_async(move |d| {
            if let Some(me) = &me {
                let hosts: Vec<String> = binds.iter().map(|b| b.hostname.clone()).collect();
                crate::workers::quota::check_domains(d, me, &script, &hosts, scope)?;
            }
            Ok(domains::records_ops(d, &script, binds, scope))
        })
        .await?;
    wake_push(&st);
    let out = st.store.with_data(|d| d.worker_domains.iter().filter(|w| w.service == name).map(|w| domains::view(w, d)).collect());
    ok(Value::Array(out))
}

// ------------------------------------------------------------------ kv ----

fn kv_store(st: &ApiState) -> Result<std::sync::Arc<crate::workers::kv::KvStore>, ApiError> {
    st.edge
        .kv
        .get()
        .cloned()
        .ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, 5030, "KV store not initialized".into()))
}

fn d1_store(st: &ApiState) -> Result<std::sync::Arc<crate::workers::db::D1Store>, ApiError> {
    st.edge
        .d1
        .get()
        .cloned()
        .ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, 5031, "D1 store not initialized".into()))
}

fn wake_push(st: &ApiState) {
    if let Some(s) = &st.sync {
        s.wake_push();
    }
}

/// The KV namespace or D1 database a path is about, percent-decoded as the
/// router decodes it for the handler.
fn reserved_storage(path: &str) -> Option<String> {
    let mut segs = path.trim_start_matches('/').split('/');
    let id = match (segs.next(), segs.next(), segs.next()) {
        (Some("kv"), Some("namespaces"), Some(id)) | (Some("d1"), Some("database"), Some(id)) if !id.is_empty() => id,
        _ => return None,
    };
    Some(percent_encoding::percent_decode_str(id).decode_utf8_lossy().into_owned())
}

/// The Worker script a path is about, decoded the same way.
fn script_of(path: &str) -> Option<String> {
    let mut segs = path.trim_start_matches('/').split('/');
    match (segs.next(), segs.next(), segs.next()) {
        (Some("workers"), Some("scripts"), Some(name)) if !name.is_empty() => Some(percent_encoding::percent_decode_str(name).decode_utf8_lossy().into_owned()),
        _ => None,
    }
}

/// The built-in auth service's reserved storage (crate::workers::auth_service)
/// is not deleted or renamed through the ordinary endpoints while its
/// settings exist.
fn not_reserved(st: &ApiState, id: &str, what: &str) -> Result<(), ApiError> {
    if st.store.with_data(|d| crate::workers::auth_service::is_reserved(d, id)) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            81057,
            format!("this {what} is the built-in auth service's own storage: it stays while the service is set up"),
        ));
    }
    Ok(())
}

/// A KV namespace the caller reaches (crate::tenancy::Reach); another
/// account's is answered as not there.
fn own_namespace(kv: &crate::workers::kv::KvStore, who: &Principal, id: &str) -> Result<crate::workers::kv::KvNamespace, ApiError> {
    kv.get_namespace(id)
        .filter(|ns| Reach::of(who).sees(ns.owner.as_deref()))
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, 1001, "KV namespace not found".into()))
}

/// A D1 database the caller reaches, as [`own_namespace`].
fn own_database(d1: &crate::workers::db::D1Store, who: &Principal, id: &str) -> Result<crate::workers::db::D1Database, ApiError> {
    d1.get_database(id)
        .filter(|db| Reach::of(who).sees(db.owner.as_deref()))
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, 1002, "D1 database not found".into()))
}

/// A namespace as the API shows it: with where its primary is
/// (crate::sync::storage), `null` until it has one.
fn kv_ns_view(kv: &crate::workers::kv::KvStore, ns: &crate::workers::kv::KvNamespace) -> Value {
    let mut v = json!(ns);
    v["primary"] = kv.placement(&ns.id).map(|p| p.view()).unwrap_or(Value::Null);
    v
}

fn d1_db_view(d1: &crate::workers::db::D1Store, db: &crate::workers::db::D1Database) -> Value {
    let mut v = json!(db);
    v["primary"] = d1.placement(&db.id).map(|p| p.view()).unwrap_or(Value::Null);
    v
}

async fn kv_list_namespaces(State(st): St, axum::Extension(who): Who) -> ApiResult {
    let kv = kv_store(&st)?;
    let reach = Reach::of(&who);
    let list: Vec<_> = tokio::task::spawn_blocking(move || {
        kv.list_namespaces().iter().filter(|ns| reach.sees(ns.owner.as_deref())).map(|ns| kv_ns_view(&kv, ns)).collect::<Vec<_>>()
    })
    .await
    .map_err(|e| bad(e.to_string()))?;
    ok(json!(list))
}

#[derive(Deserialize)]
struct KvNamespaceInput {
    title: String,
    /// (On create) the node that takes this namespace's writes; by
    /// default the node that makes it.
    #[serde(default)]
    primary: Option<String>,
}

/// The node to make a primary, as named in a request: one of the fleet's
/// full nodes (an accelerate node writes nothing of its own).
fn primary_node(st: &ApiState, name: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(name) = name.map(str::trim).filter(|n| !n.is_empty()) else { return Ok(None) };
    let name = name.to_ascii_lowercase();
    let nodes = st.store.list_nodes();
    let known = nodes.iter().find(|n| n.name.eq_ignore_ascii_case(&name));
    if known.is_none() && name != st.node().to_ascii_lowercase() {
        return Err(bad(format!("no node named '{name}'")));
    }
    if known.is_some_and(|n| n.role.eq_ignore_ascii_case("accelerate")) {
        return Err(bad(format!("'{name}' is an accelerate node: a primary is a full node")));
    }
    Ok(Some(name))
}

async fn kv_create_namespace(State(st): St, axum::Extension(who): Who, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let inp: KvNamespaceInput = body(&bytes)?;
    let owner = actor(&who)?;
    let primary = primary_node(&st, inp.primary.as_deref())?;
    let kv = kv_store(&st)?;
    let view = tokio::task::spawn_blocking(move || {
        kv.create_namespace_on(&inp.title, owner, primary.as_deref()).map(|ns| kv_ns_view(&kv, &ns))
    })
    .await
    .map_err(|e| bad(e.to_string()))?
    .map_err(bad)?;
    wake_push(&st);
    ok(view)
}

async fn kv_get_namespace(State(st): St, axum::Extension(who): Who, Path(ns_id): Path<String>) -> ApiResult {
    let kv = kv_store(&st)?;
    let ns = tokio::task::spawn_blocking(move || own_namespace(&kv, &who, &ns_id).map(|ns| kv_ns_view(&kv, &ns)))
        .await
        .map_err(|e| bad(e.to_string()))??;
    ok(ns)
}

#[derive(Deserialize)]
struct PrimaryInput {
    node: String,
    /// (D1) Move without the current primary: it is gone, and the writes
    /// the new primary does not have yet are lost.
    #[serde(default)]
    force: bool,
}

/// `GET /kv/namespaces/{id}/primary`: where the namespace's writes go.
async fn kv_get_primary(State(st): St, axum::Extension(who): Who, Path(ns_id): Path<String>) -> ApiResult {
    let kv = kv_store(&st)?;
    own_namespace(&kv, &who, &ns_id)?;
    ok(kv.placement(&ns_id).map(|p| p.view()).unwrap_or(Value::Null))
}

/// `PUT /kv/namespaces/{id}/primary` `{"node"}`: send the namespace's
/// writes to another node from now on (the namespace's owner, or an
/// administrator for the administrators' namespaces).
async fn kv_put_primary(State(st): St, axum::Extension(who): Who, Path(ns_id): Path<String>, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let inp: PrimaryInput = body(&bytes)?;
    let node = primary_node(&st, Some(&inp.node))?.ok_or_else(|| bad("name the node"))?;
    let kv = kv_store(&st)?;
    own_namespace(&kv, &who, &ns_id)?;
    let p = tokio::task::spawn_blocking(move || kv.set_primary(&ns_id, &node))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    wake_push(&st);
    ok(p.view())
}

async fn kv_rename_namespace(State(st): St, axum::Extension(who): Who, Path(ns_id): Path<String>, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let inp: KvNamespaceInput = body(&bytes)?;
    let kv = kv_store(&st)?;
    own_namespace(&kv, &who, &ns_id)?;
    not_reserved(&st, &ns_id, "KV namespace")?;
    let ns = tokio::task::spawn_blocking(move || kv.rename_namespace(&ns_id, &inp.title).map(|ns| kv_ns_view(&kv, &ns)))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    wake_push(&st);
    ok(ns)
}

async fn kv_delete_namespace(State(st): St, axum::Extension(who): Who, Path(ns_id): Path<String>) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let kv = kv_store(&st)?;
    own_namespace(&kv, &who, &ns_id)?;
    not_reserved(&st, &ns_id, "KV namespace")?;
    let id = ns_id.clone();
    tokio::task::spawn_blocking(move || kv.delete_namespace(&id))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    wake_push(&st);
    ok(json!({ "id": ns_id }))
}

async fn kv_list_keys(State(st): St, axum::Extension(who): Who, Path(ns_id): Path<String>, Query(q): Params) -> ApiResult {
    let kv = kv_store(&st)?;
    own_namespace(&kv, &who, &ns_id)?;
    let prefix = q.get("prefix").cloned();
    let limit = q.get("limit").and_then(|s| s.parse::<usize>().ok());
    let cursor = q.get("cursor").cloned();
    let res = tokio::task::spawn_blocking(move || {
        kv.list(&ns_id, prefix.as_deref(), limit, cursor.as_deref())
    })
    .await
    .map_err(|e| bad(e.to_string()))?
    .map_err(bad)?;
    ok(res)
}

async fn kv_get_value(
    State(st): St,
    Extension(who): Extension<Principal>,
    Path((ns_id, key)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let kv = kv_store(&st)?;
    own_namespace(&kv, &who, &ns_id)?;
    // values are what a viewer never sees, as a Worker's vars
    if who.role == Role::Viewer {
        return Err(ApiError(StatusCode::FORBIDDEN, 2010, "your role does not allow this".into()));
    }
    let got = tokio::task::spawn_blocking(move || kv.get_with_metadata(&ns_id, &key))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    match got {
        Some((bytes, _)) => Ok(([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response()),
        None => Err(ApiError(StatusCode::NOT_FOUND, 1009, "key not found".into())),
    }
}

async fn kv_put_value(
    State(st): St,
    axum::Extension(who): Who,
    Path((ns_id, key)): Path<(String, String)>,
    Query(q): Params,
    bytes: Bytes,
) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let expiration = q.get("expiration").and_then(|s| s.parse::<u64>().ok());
    let expiration_ttl = q.get("expiration_ttl").and_then(|s| s.parse::<u64>().ok());
    let metadata: Option<Value> = match q.get("metadata") {
        Some(m) => Some(serde_json::from_str(m).map_err(|e| bad(e.to_string()))?),
        None => None,
    };
    let kv = kv_store(&st)?;
    own_namespace(&kv, &who, &ns_id)?;
    tokio::task::spawn_blocking(move || kv.put(&ns_id, &key, &bytes, expiration, expiration_ttl, metadata))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    wake_push(&st);
    ok(json!({ "saved": true }))
}

async fn kv_delete_value(State(st): St, axum::Extension(who): Who, Path((ns_id, key)): Path<(String, String)>) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let kv = kv_store(&st)?;
    own_namespace(&kv, &who, &ns_id)?;
    tokio::task::spawn_blocking(move || kv.delete(&ns_id, &key))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    wake_push(&st);
    ok(json!({ "deleted": true }))
}

// ------------------------------------------------------------------ d1 ----

async fn d1_list_databases(State(st): St, axum::Extension(who): Who) -> ApiResult {
    let d1 = d1_store(&st)?;
    let reach = Reach::of(&who);
    let list: Vec<_> = tokio::task::spawn_blocking(move || {
        d1.list_databases().iter().filter(|db| reach.sees(db.owner.as_deref())).map(|db| d1_db_view(&d1, db)).collect::<Vec<_>>()
    })
    .await
    .map_err(|e| bad(e.to_string()))?;
    ok(json!(list))
}

#[derive(Deserialize)]
struct D1CreateInput {
    name: String,
    /// The node that takes this database's writes (by default the node
    /// that makes it). Cloudflare's `primary_location_hint` is a region;
    /// here a node's name is taken under either name.
    #[serde(default, alias = "primary_location_hint")]
    primary: Option<String>,
}

async fn d1_create_database(State(st): St, axum::Extension(who): Who, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let inp: D1CreateInput = body(&bytes)?;
    let owner = actor(&who)?;
    let primary = primary_node(&st, inp.primary.as_deref())?;
    let d1 = d1_store(&st)?;
    let db = tokio::task::spawn_blocking(move || d1.create_database_on(&inp.name, owner, primary.as_deref()).map(|db| d1_db_view(&d1, &db)))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    wake_push(&st);
    ok(db)
}

async fn d1_get_database(State(st): St, axum::Extension(who): Who, Path(db_id): Path<String>) -> ApiResult {
    let d1 = d1_store(&st)?;
    let db = tokio::task::spawn_blocking(move || own_database(&d1, &who, &db_id).map(|db| d1_db_view(&d1, &db)))
        .await
        .map_err(|e| bad(e.to_string()))??;
    ok(db)
}

/// `GET /d1/database/{id}/primary`: where the database's writes run.
async fn d1_get_primary(State(st): St, axum::Extension(who): Who, Path(db_id): Path<String>) -> ApiResult {
    let d1 = d1_store(&st)?;
    own_database(&d1, &who, &db_id)?;
    ok(d1.placement(&db_id).map(|p| p.view()).unwrap_or(Value::Null))
}

/// `PUT /d1/database/{id}/primary` `{"node", "force"}`: move the
/// database's primary (the database's owner, or an administrator for the
/// administrators' databases). Without `force` the current primary hands
/// over (and must be reachable); with it, `node` takes over as it is.
async fn d1_put_primary(State(st): St, axum::Extension(who): Who, Path(db_id): Path<String>, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let inp: PrimaryInput = body(&bytes)?;
    let node = primary_node(&st, Some(&inp.node))?.ok_or_else(|| bad("name the node"))?;
    let d1 = d1_store(&st)?;
    own_database(&d1, &who, &db_id)?;
    let p = tokio::task::spawn_blocking(move || d1.move_primary(&db_id, &node, inp.force))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    wake_push(&st);
    ok(p.view())
}

async fn d1_delete_database(State(st): St, axum::Extension(who): Who, Path(db_id): Path<String>) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let d1 = d1_store(&st)?;
    own_database(&d1, &who, &db_id)?;
    not_reserved(&st, &db_id, "D1 database")?;
    let id = db_id.clone();
    tokio::task::spawn_blocking(move || d1.delete_database(&id))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    wake_push(&st);
    ok(json!({ "id": db_id }))
}

#[derive(Deserialize)]
struct D1QueryBody {
    sql: String,
    #[serde(default)]
    params: Vec<Value>,
}

async fn d1_query(State(st): St, axum::Extension(who): Who, Path(db_id): Path<String>, bytes: Bytes) -> ApiResult {
    let req: D1QueryBody = body(&bytes)?;
    let params = req
        .params
        .iter()
        .map(crate::workers::db::D1Param::from_json)
        .collect::<Result<Vec<_>, _>>()
        .map_err(bad)?;
    let d1 = d1_store(&st)?;
    own_database(&d1, &who, &db_id)?;
    // (its `columns` say their order: a row is an object, whose keys are sorted)
    let res = tokio::task::spawn_blocking(move || d1.query(&db_id, &req.sql, params, false, false, None))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    if !st.role.is_accelerate() {
        wake_push(&st);
    }
    ok(json!([res]))
}

async fn d1_raw(State(st): St, axum::Extension(who): Who, Path(db_id): Path<String>, bytes: Bytes) -> ApiResult {
    let req: D1QueryBody = body(&bytes)?;
    let params = req
        .params
        .iter()
        .map(crate::workers::db::D1Param::from_json)
        .collect::<Result<Vec<_>, _>>()
        .map_err(bad)?;
    let d1 = d1_store(&st)?;
    own_database(&d1, &who, &db_id)?;
    let res = tokio::task::spawn_blocking(move || d1.query(&db_id, &req.sql, params, true, true, None))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    if !st.role.is_accelerate() {
        wake_push(&st);
    }
    ok(res)
}

/// The look-back window of an analytics query, in minutes: `since=-1440`
/// (as Cloudflare writes it), `1440`, `90m`, `24h` or `7d`.
fn window(q: &HashMap<String, String>, default: u64) -> Result<u64, ApiError> {
    let Some(raw) = q.get("since") else { return Ok(default) };
    let s = raw.trim().trim_start_matches('-');
    let (digits, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let per_unit = match unit {
        "" | "m" => 1,
        "h" => 60,
        "d" => 1440,
        _ => 0,
    };
    match digits.parse::<u64>() {
        Ok(n) if per_unit > 0 && n > 0 => Ok(n.saturating_mul(per_unit).min(crate::edge::stats::MAX_WINDOW)),
        _ => Err(bad("'since' must look like -1440 (minutes), 90m, 24h or 7d")),
    }
}

/// Traffic of one zone: totals, time series, split by node and breakdowns.
async fn analytics(State(st): St, Path(zone_id): Path<String>, Query(q): Params) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    let step = q.get("step").and_then(|v| v.parse().ok());
    let node = q.get("node").map(|n| n.trim()).filter(|n| !n.is_empty());
    ok(st.stats.report_of(crate::edge::stats::now_secs(), &zone_id, &st.node(), window(&q, 1440)?, step, node))
}

/// The newest requests of one zone, as the node answering this call saw
/// them (crate::edge::reqlog): other nodes keep their own. With `fleet=1`
/// (or `node=NAME`) every node's (or that node's), each node asked for its
/// page and the pages merged by time; `since` is then the `cursor` string
/// of the answer before.
async fn request_log(State(st): St, Path(zone_id): Path<String>, Query(mut q): Params) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    let fleet = match q.remove("fleet").as_deref().map(str::trim) {
        None | Some("0" | "false") => false,
        Some("1" | "true") => true,
        Some(_) => return Err(bad("'fleet' must be 1 or 0")),
    };
    let only = q.remove("node").map(|n| n.trim().to_ascii_lowercase());
    if !fleet && only.is_none() {
        let query = crate::edge::reqlog::LogQuery::parse(&zone_id, &q).map_err(bad)?;
        return ok(st.edge.reqlog.answer(&query, &st.node()));
    }
    let before = match q.remove("since") {
        Some(s) => crate::edge::reqlog::parse_fleet_cursor(s.trim()).map_err(bad)?,
        None => Default::default(),
    };
    // the filters, checked once here and passed on as they came
    let query = crate::edge::reqlog::LogQuery::parse(&zone_id, &q).map_err(bad)?;
    ok(fleet_request_log(&st, &zone_id, &q, query, &before, only.as_deref()).await?)
}

/// Every node's page of a zone's log (or one node's), merged
/// (crate::edge::reqlog::merge_fleet). This node reads its own; the others
/// are asked at once ([`ask_node`]), each with its cursor, and given
/// [`crate::edge::reqlog::NODE_TIMEOUT`].
async fn fleet_request_log(
    st: &Arc<ApiState>,
    zone_id: &str,
    filters: &HashMap<String, String>,
    query: crate::edge::reqlog::LogQuery,
    before: &std::collections::BTreeMap<String, u64>,
    only: Option<&str>,
) -> Result<Value, ApiError> {
    let me = st.node().to_ascii_lowercase();
    let others = fleet_others(st, &me, only)?;
    let wanted = |name: &str| only.is_none_or(|o| o.eq_ignore_ascii_case(name));
    let mut pages: Vec<(String, crate::edge::reqlog::NodePage)> = Vec::new();
    if wanted(&me) {
        let mut own = query.clone();
        own.since = before.get(&me).copied();
        pages.push((me.clone(), Ok(st.edge.reqlog.answer(&own, &me))));
    }
    pages.extend(others.missing.into_iter().map(|(name, miss)| (name, Err(miss))));
    let mut asks = Vec::new();
    for node in others.reached {
        let mut params: Vec<(String, String)> = filters.iter().map(|(k, v)| (k.clone(), v.trim().to_string())).collect();
        params.push(("zone".into(), zone_id.to_string()));
        params.push(("limit".into(), query.limit.to_string()));
        if let Some(seq) = before.get(&node.name) {
            params.push(("since".into(), seq.to_string()));
        }
        let ask = Ask { uri: format!("/client/v4/replication/reqlog?{}", query_string(&params)), sql: None, most: REQLOG_PAGE_MAX, within: crate::edge::reqlog::NODE_TIMEOUT, what: "request log" };
        let st = st.clone();
        asks.push(async move {
            let (name, page) = ask_node(st, node, ask).await;
            // a page of a log, and nothing else
            (name, page.and_then(|page| if page["entries"].is_array() { Ok(page) } else { Err(crate::fleetview::NodeMiss::Mismatch) }))
        });
    }
    pages.extend(crate::sync::futures_join_all(asks).await);
    Ok(crate::edge::reqlog::merge_fleet(pages, before, query.limit, &me))
}

/// The most one node's page of a request log may weigh (a page is 1000
/// entries at most).
const REQLOG_PAGE_MAX: usize = 4 << 20;

/// A node of the fleet, as the node that gathers reaches it.
struct Reached {
    name: String,
    addrs: Vec<std::net::IpAddr>,
    /// What it is shown (crate::fleet::Fleet::bearer_for).
    bearer: String,
    /// The panel's name (which a node's certificate is for), at whose place
    /// each of the node's addresses is put in turn.
    template: crate::edge::upstream::Target,
}

/// The other nodes of the fleet for a look at what each holds on its own:
/// those that are asked, and those that are not, with why.
struct Others {
    reached: Vec<Reached>,
    missing: Vec<(String, crate::fleetview::NodeMiss)>,
}

/// The enabled nodes besides this one (`me`, lower case), or `only` the one
/// named: each to be asked at its own addresses under the panel's name, or
/// left out for a reason that needs no asking (this node cannot speak for
/// the fleet, the node has not been heard of for ten minutes or since this
/// node started, its accelerate credential was revoked, the fleet has no
/// address for it). `only` naming this node leaves nobody; naming nobody
/// that serves requests is an error.
fn fleet_others(st: &ApiState, me: &str, only: Option<&str>) -> Result<Others, ApiError> {
    use crate::fleetview::NodeMiss;
    let snap = st.store.snapshot();
    let others: Vec<&crate::items::EdgeNode> = snap.nodes.iter().filter(|n| n.enabled && !n.name.eq_ignore_ascii_case(me)).collect();
    if let Some(name) = only.filter(|n| !n.eq_ignore_ascii_case(me)) {
        if !others.iter().any(|n| n.name.eq_ignore_ascii_case(name)) {
            return Err(bad(format!("no node named '{name}' serves requests")));
        }
    }
    // only a node that holds the fleet's token reaches the others, under the panel's name
    let holds_token = crate::fleetkey::Secrets::new(&st.token).token.is_some();
    let panel = st
        .panel_host
        .as_deref()
        .filter(|_| holds_token && !st.role.is_accelerate())
        .and_then(|host| crate::edge::upstream::Target::from_url(&format!("https://{host}")).ok());
    let mut out = Others { reached: Vec::new(), missing: Vec::new() };
    for n in others.iter().filter(|n| only.is_none_or(|o| o.eq_ignore_ascii_case(&n.name))) {
        let name = n.name.to_ascii_lowercase();
        let Some(template) = panel.clone() else {
            out.missing.push((name, NodeMiss::NotHere));
            continue;
        };
        if st.fleet.silence(&name).is_some_and(|quiet| quiet > std::time::Duration::from_secs(600)) {
            out.missing.push((name, NodeMiss::Offline));
            continue;
        }
        let addrs: Vec<std::net::IpAddr> = [n.ipv4.map(std::net::IpAddr::V4), n.ipv6.map(std::net::IpAddr::V6)].into_iter().flatten().collect();
        if addrs.is_empty() {
            out.missing.push((name, NodeMiss::NoAddress));
            continue;
        }
        let Some(bearer) = st.fleet.bearer_for(&st.token, n, &snap.fleet_security) else {
            out.missing.push((name, NodeMiss::Offline));
            continue;
        };
        out.reached.push(Reached { name, addrs, bearer, template });
    }
    Ok(out)
}

/// `k=v&k=v`, every key and value escaped.
fn query_string(params: &[(String, String)]) -> String {
    let esc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    params.iter().map(|(k, v)| format!("{}={}", esc(k), esc(v))).collect::<Vec<_>>().join("&")
}

/// What a node is asked: the call (a `GET`, or a `POST` of `sql`), how
/// much it may answer and how long it may take; `what` names it in this
/// node's log.
#[derive(Clone)]
struct Ask {
    uri: String,
    sql: Option<Bytes>,
    most: usize,
    within: std::time::Duration,
    what: &'static str,
}

/// Ask one node for what it alone holds (a `/replication/...` call on it):
/// spoken to at each of its addresses in turn under the panel's name, as a
/// peer is for sync: with the fleet's token, or the accelerate credential of
/// its name for an accelerate node (which may not hold the token). The
/// answer is the call's `result`, taken only from the node itself (it names
/// itself in it) and only up to `most` bytes. Why it failed is kept here, in
/// this node's log; the answer says only what kind of failure it was.
async fn ask_node(st: Arc<ApiState>, node: Reached, ask: Ask) -> (String, crate::fleetview::NodeView) {
    use crate::fleetview::NodeMiss;
    use http_body_util::BodyExt;
    let Reached { name, addrs, bearer, template } = node;
    let what = ask.what;
    let seal = crate::fleetkey::direct_seal(&bearer);
    let asking = async {
        let mut miss = NodeMiss::Unreachable;
        for ip in &addrs {
            let mut target = template.clone();
            (target.host, target.alternates) = (ip.to_string(), Vec::new());
            let mut req = hyper::Request::builder()
                .method(if ask.sql.is_some() { hyper::Method::POST } else { hyper::Method::GET })
                .uri(ask.uri.as_str())
                .header("authorization", format!("Bearer {bearer}"))
                .header("x-fucf-node-role", st.role.as_str())
                .header(crate::edge::SYNC_DIRECT, seal.as_str());
            if ask.sql.is_some() {
                req = req.header("content-type", "text/plain; charset=utf-8");
            }
            let sent = ask.sql.as_ref().map_or(0, |b| b.len()) as u64;
            let Ok(req) = req.body(crate::edge::full(ask.sql.clone().unwrap_or_default())) else { return Err(NodeMiss::Refused) };
            let resp = match st.edge.upstream.send(&target, req).await {
                Ok(resp) => resp,
                Err(e) => {
                    tracing::debug!(node = %name, "{what}: {e:?}");
                    continue;
                }
            };
            let status = resp.status();
            let bytes = match http_body_util::Limited::new(resp.into_body(), ask.most).collect().await {
                Ok(b) => b.to_bytes(),
                Err(e) if e.downcast_ref::<http_body_util::LengthLimitError>().is_some() => {
                    st.edge.limits.add_fleet_kind(crate::limits::FleetKind::View, sent + ask.most as u64);
                    tracing::info!(node = %name, "{what}: the node answered more than {} bytes", ask.most);
                    return Err(NodeMiss::TooLarge);
                }
                Err(e) => {
                    tracing::debug!(node = %name, "{what}: {e}");
                    continue;
                }
            };
            st.edge.limits.add_fleet_kind(crate::limits::FleetKind::View, sent + bytes.len() as u64);
            if status == StatusCode::NOT_FOUND {
                return Err(NodeMiss::OldBuild);
            }
            if !status.is_success() {
                tracing::info!(node = %name, "{what}: the node answered {status}");
                miss = NodeMiss::Refused;
                continue;
            }
            let mut v: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(_) => return Err(NodeMiss::Refused),
            };
            let result = v["result"].take();
            // whoever answers under this address must be that node (not the panel's, passed on)
            if !result["node"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(&name)) {
                return Err(NodeMiss::Mismatch);
            }
            return Ok(result);
        }
        Err(miss)
    };
    let answer = tokio::time::timeout(ask.within, asking).await.unwrap_or(Err(NodeMiss::Timeout));
    (name, answer)
}

/// What every node holds of `kind` (crate::fleetview), gathered now: this
/// node's own view ([`local_view`]) and every other node's (or `only` the
/// one named), each asked at once for `GET /replication/view` (a query:
/// `POST`, with `sql`). What was gathered answers the same question for a
/// few seconds more (crate::fleetview::Memo); a query is always run.
async fn fleet_views(
    st: &Arc<ApiState>,
    kind: crate::fleetview::Kind,
    params: &[(String, String)],
    sql: Option<Bytes>,
    only: Option<&str>,
) -> Result<crate::fleetview::Views, ApiError> {
    let me = st.node().to_ascii_lowercase();
    let others = fleet_others(st, &me, only)?;
    let key = sql.is_none().then(|| crate::fleetview::memo_key(kind, params, only));
    if let Some(held) = key.as_deref().and_then(|key| st.views.get(key)) {
        return Ok(held);
    }
    // somebody asks the nodes only so often (when there are any to ask)
    if !others.reached.is_empty() && !st.views.admit() {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, 1000, "the nodes were asked too often just now: try again in a moment".into()));
    }
    let views = gather_views(st, kind, params, sql, others, only.is_none_or(|o| o.eq_ignore_ascii_case(&me)).then_some(me.as_str())).await;
    if let Some(key) = key {
        st.views.put(key, &views);
    }
    Ok(views)
}

/// Ask `others` for their views of `kind`, all at once, and read this
/// node's own (as `own` names it) unless it is not wanted.
async fn gather_views(
    st: &Arc<ApiState>,
    kind: crate::fleetview::Kind,
    params: &[(String, String)],
    sql: Option<Bytes>,
    others: Others,
    own: Option<&str>,
) -> crate::fleetview::Views {
    let asked: HashMap<String, String> = params.iter().cloned().collect();
    let mut views: crate::fleetview::Views = Vec::new();
    let body = sql.clone();
    // this node's own, as the others give theirs: what it cannot give is said like theirs
    let mine = async {
        match own {
            Some(me) => Some((me.to_string(), local_view(st, kind, &asked, body.as_deref()).await.map_err(|_| crate::fleetview::NodeMiss::Refused))),
            None => None,
        }
    };
    views.extend(others.missing.into_iter().map(|(name, miss)| (name, Err(miss))));
    let mut query: Vec<(String, String)> = params.to_vec();
    query.push(("kind".into(), kind.as_str().to_string()));
    let ask = Ask { uri: format!("/client/v4/replication/view?{}", query_string(&query)), sql, most: kind.reply_max(), within: kind.timeout(), what: kind.as_str() };
    let asks: Vec<_> = others
        .reached
        .into_iter()
        .map(|node| {
            let (st, ask) = (st.clone(), ask.clone());
            async move {
                let (name, answer) = ask_node(st, node, ask).await;
                // the view of the kind that was asked for
                let view = answer.and_then(|mut r| if r["kind"] == kind.as_str() { Ok(r["view"].take()) } else { Err(crate::fleetview::NodeMiss::Mismatch) });
                (name, view)
            }
        })
        .collect();
    let (mine, theirs) = tokio::join!(mine, crate::sync::futures_join_all(asks));
    // (first, as before the others)
    views.splice(0..0, mine);
    views.extend(theirs);
    views
}

/// What this node itself holds of `kind`, as `GET /replication/view` gives
/// it to the node that gathers (and as that node reads its own). `q` is the
/// question: `zone` for a view of a zone, `limit` and `domain` for mail.
async fn local_view(st: &Arc<ApiState>, kind: crate::fleetview::Kind, q: &HashMap<String, String>, sql: Option<&[u8]>) -> Result<Value, ApiError> {
    use crate::fleetview::Kind;
    let zone = || -> Result<String, ApiError> {
        let zone = q.get("zone").map(|z| z.trim().to_string()).unwrap_or_default();
        if zone.is_empty() || zone.len() > 64 || !zone.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(bad("'zone' must be a zone id"));
        }
        Ok(zone)
    };
    Ok(match kind {
        Kind::DnsAnalytics => {
            let mut v = serde_json::to_value(crate::dns::resolver::query_count(&zone()?)).unwrap_or_default();
            v["since"] = json!(st.started_at);
            v
        }
        Kind::OriginHealth => st.edge.origins.report(&zone()?),
        Kind::LeakedPasswords => json!({ "table_entries": st.edge.leaked_passwords.get().map(|t| t.entries()) }),
        Kind::AnalyticsEngine => st.edge.analytics_engine.status(),
        Kind::AnalyticsEngineSql => {
            let sql = sql.ok_or_else(|| bad("the query is the body"))?;
            let sql = String::from_utf8(sql.to_vec()).map_err(|_| bad("the query must be UTF-8 text"))?;
            // why a query was not answered is part of the node's answer: the node that
            // gathers passes it on in the node's own words
            match st.edge.analytics_engine.clone().query_async(sql).await.map_err(analytics_engine_error) {
                Ok(answer) => answer.json(),
                Err(ApiError(status, _, message)) => json!({ "error": message, "status": status.as_u16() }),
            }
        }
        Kind::Mail => {
            let (limit, domain) = (crate::fleetview::mail_limit(q).map_err(bad)?, crate::fleetview::mail_domain(q).map_err(bad)?);
            let mut v = st.mail.as_ref().map(|m| m.status()).unwrap_or_else(|| json!({ "listening": Value::Null, "hosts": [], "relay": Value::Null }));
            let all = st.mail.as_ref().map(|m| m.activity()).unwrap_or_default();
            v["activity"] = Value::Array(crate::fleetview::mail_activity(all, domain.as_deref(), limit));
            v["outbound"] = st.sending().map_or(Value::Null, |o| o.status());
            v
        }
        Kind::Launch => launch_view(st),
        Kind::AccessLog => access_rules::own_log(st, q),
        Kind::CacheAnalysis => crate::edge::cacheanalysis::view(&st.edge.reqlog, &zone()?),
        Kind::Scraping => {
            let zone = st.store.get_zone(&zone()?)?;
            st.waf.scrape_view(&zone.id, &zone.settings.scrape_limit)
        }
        Kind::CachePrefetch => {
            let b: PrefetchHere = serde_json::from_slice(sql.unwrap_or_default()).map_err(|_| bad("the URLs are the body"))?;
            let zone = zone()?;
            if b.files.len() > crate::edge::prefetch::MAX_URLS || b.purges.len() > 64 {
                return Err(bad("too many URLs at once"));
            }
            match st.edge.clone().prefetch(zone, b.files, b.purges).await {
                Ok(files) => json!({ "files": files }),
                Err(why) => json!({ "error": why }),
            }
        }
    })
}

/// What this node was started with, and the data it loaded then: none of it
/// is configuration, so none of it syncs, and a change takes a restart of
/// that node.
fn launch_view(st: &ApiState) -> Value {
    let geo = st.edge.geo.get();
    json!({
        "role": st.role.as_str(),
        "build": env!("CARGO_PKG_VERSION"),
        "exe": st.releases.updater.own(),
        "started_at": st.started_at,
        "cname_base": st.cname_base,
        "panel_host": st.panel_host,
        "edge_ips": st.edge_ips,
        "name_servers": st.store.launch_name_servers(),
        "listeners": st.info.listeners,
        "release_key": st.releases.updater.enabled(),
        "mail_listening": st.mail.as_ref().and_then(|m| m.status()["listening"].as_str().map(String::from)),
        "geoip": geo.is_some_and(|g| g.has_country_db()),
        "cn_provinces": geo.is_some_and(|g| g.has_cn_db()),
        "geoip_zx": geo.is_some_and(|g| g.has_zx()),
        "reputation_lists": st.edge.reputation.get().map(|r| r.loaded().into_iter().map(|(name, n)| json!({ "name": name, "networks": n })).collect::<Vec<_>>()),
        "leaked_password_entries": st.edge.leaked_passwords.get().map(|t| t.entries()),
        "analytics_engine": st.edge.analytics_engine.enabled(),
    })
}

/// `GET /replication/view?kind=...` (an Analytics Engine query: `POST`, the
/// SQL as the body): what this node alone holds of one thing, for the node
/// that gathers the fleet's ([`fleet_views`]). Only for the fleet: its
/// token, or (on an accelerate node started with the token) the accelerate
/// credential of this very node. The answer names the node and the kind.
async fn replication_view(State(st): St, axum::Extension(who): Who, method: axum::http::Method, Query(mut q): Params, bytes: Bytes) -> ApiResult {
    let me = st.node();
    let fleet = who.via == Via::System || who.accelerate_node().is_some_and(|n| n.eq_ignore_ascii_case(&me));
    if !fleet {
        return Err(ApiError(StatusCode::FORBIDDEN, 9109, "only the fleet's nodes read each other's views".into()));
    }
    let kind = q.remove("kind").unwrap_or_default();
    let kind = crate::fleetview::Kind::parse(kind.trim()).ok_or_else(|| bad("'kind' must be a view a node keeps for itself"))?;
    // (what changes the cache is asked for with a POST, never by looking)
    if kind == crate::fleetview::Kind::CachePrefetch && method != axum::http::Method::POST {
        return Err(bad("a prefetch is a POST with the URLs as its body"));
    }
    // an accelerate credential opens looks, and filling its node's own cache; no query
    if who.via == Via::Accelerate && method == axum::http::Method::POST && kind != crate::fleetview::Kind::CachePrefetch {
        return Err(ApiError(StatusCode::FORBIDDEN, 9109, "an accelerate node's credential asks no query".into()));
    }
    let sql = kind.with_body().then_some(&bytes[..]);
    let view = local_view(&st, kind, &q, sql).await?;
    let answer = ok(json!({ "node": me, "kind": kind.as_str(), "view": view }))?;
    // counted as it leaves, about as large as it is on the way
    st.limits.add_fleet_kind(crate::limits::FleetKind::View, serde_json::to_vec(&answer.0).map_or(0, |b| b.len()) as u64);
    Ok(answer)
}

/// `GET /replication/reqlog`: this node's own page of a zone's request log,
/// for the node that merges the fleet's ([`fleet_request_log`]). Only for
/// the fleet: its token, or (on an accelerate node started with the token)
/// the accelerate credential of this very node.
async fn replication_reqlog(State(st): St, axum::Extension(who): Who, Query(mut q): Params) -> ApiResult {
    let me = st.node();
    let fleet = who.via == Via::System || who.accelerate_node().is_some_and(|n| n.eq_ignore_ascii_case(&me));
    if !fleet {
        return Err(ApiError(StatusCode::FORBIDDEN, 9109, "only the fleet's nodes read each other's request logs".into()));
    }
    let zone = q.remove("zone").map(|z| z.trim().to_string()).unwrap_or_default();
    if zone.is_empty() || zone.len() > 64 || !zone.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(bad("'zone' must be a zone id"));
    }
    let query = crate::edge::reqlog::LogQuery::parse(&zone, &q).map_err(bad)?;
    ok(st.edge.reqlog.answer(&query, &me))
}

/// `POST /replication/mail?from=&to=&to=...` (the message as the body): a
/// node hands this sending node a message to send out (crate::mail_out).
/// Only for the fleet's full nodes, with its token. The answer says whether
/// it went, else what the destination said (`permanent`: it never will);
/// 409 when this node does not send the fleet's mail or will not take it.
async fn replication_mail(State(st): St, axum::Extension(who): Who, Query(q): Query<Vec<(String, String)>>, bytes: Bytes) -> ApiResult {
    // (an accelerate node is shown the credential of its own name: crate::fleet::Fleet::bearer_for)
    if who.via != Via::System && !who.accelerate_node().is_some_and(|n| n.eq_ignore_ascii_case(&st.node())) {
        return Err(ApiError(StatusCode::FORBIDDEN, 9109, "only the fleet's nodes hand each other mail".into()));
    }
    let Some(out) = st.sending() else {
        return Err(ApiError(StatusCode::CONFLICT, 1001, "this node does not send the fleet's mail".into()));
    };
    let from = q.iter().find(|(k, _)| k == "from").map(|(_, v)| v.trim().to_string()).unwrap_or_default();
    let to: Vec<String> = q.iter().filter(|(k, _)| k == "to").map(|(_, v)| v.trim().to_string()).collect();
    // the hourly allowances the handing node counted it under, counted again
    // here, so that they hold across the nodes that hand mail to this one
    let mut quotas: Vec<crate::mail_out::Quota> = Vec::new();
    for (k, v) in &q {
        match k.as_str() {
            "quota" => quotas.push(crate::mail_out::Quota::new(v.clone(), 0)),
            "quota_limit" => match (quotas.last_mut(), v.trim().parse::<u32>()) {
                (Some(last), Ok(n)) if last.limit == 0 => last.limit = n,
                _ => return Err(bad("'quota_limit' must follow its 'quota'")),
            },
            _ => {}
        }
    }
    // the delivery goes on if the node that handed it stops waiting: a message
    // cut off after the destination took it would be sent again
    let taking = tokio::spawn(async move { out.take(&from, &to, &bytes, &quotas).await });
    match taking.await.map_err(|_| ApiError(StatusCode::CONFLICT, 1001, "sending stopped".into()))? {
        Err(why) => Err(ApiError(StatusCode::CONFLICT, 1001, why)),
        Ok(Ok(())) => ok(json!({ "node": st.node(), "sent": true })),
        Ok(Err(e)) => ok(json!({ "node": st.node(), "sent": false, "permanent": e.permanent, "message": e.message })),
    }
}

/// Traffic totals of every zone.
async fn analytics_summary(State(st): St, axum::Extension(who): Who, Query(q): Params) -> ApiResult {
    let window = window(&q, 1440)?;
    let mut by_zone = st.stats.summary(window);
    let mut totals = crate::edge::stats::Counters::default();
    let mut zones = serde_json::Map::new();
    // the totals are of the zones the asker may see (crate::tenancy)
    for z in st.store.list_zones().into_iter().filter(|z| crate::tenancy::may_see(&who, z.owner.as_deref())) {
        let c = by_zone.remove(&z.id).unwrap_or_default();
        totals.add(&c);
        let mut v = c.json();
        v["name"] = json!(z.name);
        zones.insert(z.id, v);
    }
    ok(json!({ "window": window, "totals": totals.json(), "zones": zones }))
}

// ------------------------------------------------ fleet: nodes, system ----

/// The deployment's settings (crate::deployment), with what the panel shows
/// beside them: how each name server resolves, the glue to keep at the
/// registrar, the zones whose name servers are others, and what this node
/// was started with. Administrators only.
/// The settings the fleet shares, and what this node was started with
/// (`this_node`). What a node was started with is its own and syncs
/// nowhere; with `?fleet=1` every node is asked now for it (`launch`: each
/// node's, see [`launch_view`]).
async fn get_system_settings(State(st): St, axum::Extension(who): Who, Query(mut q): Params) -> ApiResult {
    if who.role != Role::Admin {
        return Err(ApiError(StatusCode::FORBIDDEN, 2010, "only administrators see the system settings".into()));
    }
    let mut view = system_settings_view(&st);
    if crate::fleetview::wants_fleet(&mut q).map_err(bad)? {
        let me = st.node();
        let views = fleet_views(&st, crate::fleetview::Kind::Launch, &[], None, None).await?;
        view["fleet"] = json!(true);
        view["fleet_nodes"] = crate::fleetview::nodes(&views, &me);
        view["launch"] = json!(crate::fleetview::by_node(&views));
    }
    ok(view)
}

fn system_settings_view(st: &ApiState) -> Value {
    use crate::deployment::{addrs_of, resolves, NameServer, Resolves};
    let launch = st.store.launch_name_servers();
    let cname_base = st.cname_base.clone();
    // read before the configuration is held: working out this node's name reads it too
    let this_node = st.node();
    st.store.with_data(|d| {
        let dep = d.deployment.clone().unwrap_or_default();
        let from_settings = dep.name_servers.is_some();
        let list: Vec<NameServer> = dep
            .name_servers
            .clone()
            .unwrap_or_else(|| launch.iter().map(|h| NameServer { host: h.clone(), node: String::new(), family: "both".into() }).collect());
        let node_of = |v4: &[std::net::Ipv4Addr], v6: &[std::net::Ipv6Addr]| -> Vec<String> {
            d.nodes.iter().filter(|n| n.ipv4.is_some_and(|ip| v4.contains(&ip)) || n.ipv6.is_some_and(|ip| v6.contains(&ip))).map(|n| n.name.clone()).collect()
        };
        let servers: Vec<Value> = list
            .iter()
            .map(|n| {
                let pointed = (!n.node.is_empty()).then(|| addrs_of(&d.nodes, &n.node, &n.family)).flatten();
                let (how, zone, v4, v6) = match (&pointed, resolves(d, cname_base.as_deref(), &n.host)) {
                    (Some(a), r) => ("node", if let Resolves::Records { zone, .. } = r { zone } else { String::new() }, a.v4.clone(), a.v6.clone()),
                    (None, Resolves::Records { zone, v4, v6 }) => ("records", zone, v4, v6),
                    (None, Resolves::CnameBase) => ("cname_base", String::new(), Vec::new(), Vec::new()),
                    (None, Resolves::Outside) => ("outside", String::new(), Vec::new(), Vec::new()),
                };
                json!({
                    "host": n.host, "node": n.node, "family": n.family,
                    // the node is named but gone or without an address: the records answer
                    "node_missing": !n.node.is_empty() && pointed.is_none(),
                    "resolves": how, "zone": zone, "ipv4": v4, "ipv6": v6,
                    "nodes": node_of(&v4, &v6),
                })
            })
            .collect();
        let hosts: Vec<String> = list.iter().map(|n| n.host.clone()).collect();
        let differ: Vec<&str> = d.zones.iter().filter(|z| z.name_servers != hosts).map(|z| z.name.as_str()).collect();
        json!({
            "brand": dep.brand(),
            "brand_default": crate::deployment::DEFAULT_BRAND,
            // the human check in front of fucf's own sign-ins (crate::edge::signin)
            "sign_in_check": if dep.sign_in_check_off { "off" } else { "on" },
            "name_servers_from": if from_settings { "settings" } else { "launch" },
            "name_servers": servers,
            "launch_name_servers": launch,
            "zones": { "total": d.zones.len(), "differ": differ.len(), "differ_names": differ.iter().take(20).collect::<Vec<_>>() },
            "nodes": d.nodes.iter().map(|n| json!({ "name": n.name, "ipv4": n.ipv4, "ipv6": n.ipv6, "role": n.role, "enabled": n.enabled })).collect::<Vec<_>>(),
            "this_node": {
                "node": this_node,
                "cname_base": st.cname_base,
                "panel_host": st.panel_host,
                "edge_ips": st.edge_ips,
            },
            "modified_on": dep.modified_on,
        })
    })
}

/// Change the settings given: `brand` (empty: the default), `sign_in_check`
/// (`on` / `off`: crate::edge::signin), `name_servers`
/// (a list of host names or `{host, node, family}`; null: those each node
/// was started with). `apply_to_zones`: give every zone the name servers
/// then in effect, in the same change.
async fn patch_system_settings(State(st): St, axum::Extension(who): Who, bytes: Bytes) -> ApiResult {
    if who.role != Role::Admin {
        return Err(ApiError(StatusCode::FORBIDDEN, 2010, "only administrators change the system settings".into()));
    }
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let b: Value = body(&bytes)?;
    let o = b.as_object().ok_or_else(|| bad("request body must be a JSON object"))?.clone();
    let apply = o.get("apply_to_zones").and_then(Value::as_bool).unwrap_or(false);
    let cname_base = st.cname_base.clone();
    let (_, changed) = st
        .store
        .set_deployment_async(
            move |d, mut dep| {
                if let Some(v) = o.get("brand") {
                    let raw = v.as_str().ok_or_else(|| StoreError::Invalid("brand is a string".into()))?;
                    dep.brand = crate::deployment::normalize_brand(raw).map_err(StoreError::Invalid)?;
                }
                match o.get("sign_in_check") {
                    None => {}
                    Some(v) => match v.as_str() {
                        Some("on") => dep.sign_in_check_off = false,
                        Some("off") => dep.sign_in_check_off = true,
                        _ => return Err(StoreError::Invalid("sign_in_check is \"on\" or \"off\"".into())),
                    },
                }
                match o.get("name_servers") {
                    None => {}
                    Some(Value::Null) => dep.name_servers = None,
                    Some(v) => dep.name_servers = Some(crate::deployment::checked_name_servers(d, cname_base.as_deref(), v).map_err(StoreError::Invalid)?),
                }
                Ok(dep)
            },
            apply,
        )
        .await?;
    wake_push(&st);
    let mut view = system_settings_view(&st);
    view["zones_changed"] = json!(changed);
    ok(view)
}

/// Give every zone the name servers in effect (they keep the ones they
/// were made with otherwise).
async fn apply_system_name_servers(State(st): St, axum::Extension(who): Who) -> ApiResult {
    if who.role != Role::Admin {
        return Err(ApiError(StatusCode::FORBIDDEN, 2010, "only administrators change the system settings".into()));
    }
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let (_, changed) = st.store.set_deployment_async(|_, dep| Ok(dep), true).await?;
    wake_push(&st);
    let mut view = system_settings_view(&st);
    view["zones_changed"] = json!(changed);
    ok(view)
}

async fn system(State(st): St) -> ApiResult {
    let (accel, version) = (st.role.is_accelerate(), st.store.version());
    let fleet = if accel { Value::Null } else { st.fleet.all(&version) };
    ok(json!({
        "role": st.role.as_str(),
        "writable": !accel,
        "node": st.node(),
        "build": env!("CARGO_PKG_VERSION"),
        "exe": st.releases.updater.own(),
        "started_at": st.started_at,
        "version": version,
        "sync_rev": st.store.current_rev(),
        "cname_base": st.cname_base,
        "name_servers": st.store.name_servers(),
        "panel_host": st.panel_host,
        "brand": st.store.deployment().brand(),
        // which addresses are nodes of the fleet, for who shows addresses to people
        "node_addresses": st.store.with_data(crate::workers::auth_service::nodes_by_address),
        "continents": crate::geo::CONTINENTS,
        "peers": fleet,
        "replicas": fleet,
        // how changes wait for a copy on another node (crate::sync::Durability)
        "durability": st.sync.as_ref().map(|s| s.durability_view()),
    }))
}

/// The configuration version an accelerate node with a credential reports,
/// as the version of the whole configuration it stands for: its copy lacks
/// what it is not sent (crate::withheld), so its own version is another.
async fn as_full_version(st: &ApiState, theirs: &str) -> String {
    let (full, withheld) = st.store.withheld_version_async().await;
    if !theirs.is_empty() && theirs == withheld {
        full
    } else {
        theirs.to_string()
    }
}

fn record_peer_query(st: &ApiState, q: &HashMap<String, String>) {
    if let (Some(node), Some(theirs)) = (q.get("node").filter(|n| !n.is_empty()), q.get("version")) {
        // (the role first: it is never taken for a full node in between)
        if let Some(role) = q.get("role").filter(|r| !r.is_empty()) {
            st.fleet.set_role(node, role);
        }
        st.fleet.seen(node, theirs, q.get("build").map(String::as_str).unwrap_or(""));
        if let Some(exe) = q.get("exe").filter(|exe| !exe.is_empty()) {
            let list = |key: &str| q.get(key).map(|l| l.split(',').filter(|s| !s.is_empty()).map(String::from).collect());
            st.fleet.runs(
                node,
                crate::fleet::PeerExe {
                    sha256: exe.clone(),
                    trusted: q.get("trusted").is_none_or(|t| t != "0"),
                    submission: q.get("submission").cloned().unwrap_or_default(),
                    rejected: list("rejected").unwrap_or_default(),
                },
            );
        }
    }
}

/// `GET /replication/whoami`: the address this request came from, as this
/// node sees it. Nodes behind NAT learn their public addresses so (see
/// crate::detect); only for the fleet token and accelerate credentials.
async fn replication_whoami(axum::Extension(who): Who, axum::Extension(from): Caller) -> ApiResult {
    if !matches!(who.via, Via::System | Via::Accelerate) {
        return Err(ApiError(StatusCode::FORBIDDEN, 9109, "only the fleet's token may ask this".into()));
    }
    ok(json!({ "ip": from.ip.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_canonical()) }))
}

/// The fleet's security settings (crate::fleetkey::FleetSecurity).
async fn get_fleet_security(State(st): St) -> ApiResult {
    ok(st.store.fleet_security().view())
}

/// Change them: the fields given.
async fn put_fleet_security(State(st): St, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let patch: Value = body(&bytes)?;
    let next = st.store.set_fleet_security_async(move |cur| cur.patched(&patch).map_err(StoreError::Invalid)).await?;
    ok(next.view())
}

// ------------------------------------------- rolling updates from GitHub ----

/// The settings, what the coordinator found on GitHub, and the roll-outs
/// this node ran (with what each node ran before and after).
async fn get_auto_update(State(st): St) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::NotFound.into());
    }
    ok(st.auto_update.view(&st.node()))
}

/// Change the settings (the fields given). Turned on without a coordinator,
/// this node becomes it.
async fn put_auto_update(State(st): St, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let patch: Value = body(&bytes)?;
    st.auto_update.configure(patch).await?;
    get_auto_update(State(st)).await
}

/// Look at GitHub now (on the coordinator).
async fn check_auto_update(State(st): St) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    st.auto_update.check_now().await.map_err(|e| ApiError(StatusCode::CONFLICT, 1005, e))?;
    get_auto_update(State(st)).await
}

/// Roll a release out again whose roll-out failed (`{"sha256": ...}`).
async fn retry_auto_update(State(st): St, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let req: Value = body(&bytes)?;
    let sha256 = req["sha256"].as_str().ok_or_else(|| bad("'sha256' is required"))?.to_ascii_lowercase();
    st.auto_update.retry(&sha256).await.map_err(|e| ApiError(StatusCode::CONFLICT, 1005, e))?;
    get_auto_update(State(st)).await
}

/// Legacy state endpoint (compat for older tools/replicas).
async fn replication_state(State(st): St, Query(q): Params) -> ApiResult {
    let version = st.store.version();
    record_peer_query(&st, &q);
    let (release, commands) = match q.get("node").filter(|n| !n.is_empty()) {
        Some(node) if !st.role.is_accelerate() => (st.releases.directive(node, None), st.fleet.take_commands(node)),
        _ => (Value::Null, Vec::new()),
    };
    if q.get("version") == Some(&version) {
        return ok(json!({ "version": version, "changed": false, "release": release, "commands": commands }));
    }
    ok(json!({ "version": version, "changed": true, "data": st.store.export(), "release": release, "commands": commands }))
}

fn caller_is_accelerate(headers: &axum::http::HeaderMap, role_hint: Option<&str>) -> bool {
    headers
        .get("x-fucf-node-role")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.eq_ignore_ascii_case("accelerate"))
        || role_hint.is_some_and(|s| s.eq_ignore_ascii_case("accelerate"))
}

/// What an accelerate credential is refused when it speaks for another node.
fn not_its_node(node: &str) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, 9109, format!("this credential is the accelerate node {node}'s: it speaks for no other node"))
}

/// What peers sync of the replicated storage besides the configuration and
/// the accounts, for an accelerate credential: what an accelerate node serves.
const ACCELERATE_DOMAINS: [&str; 2] = ["kv", "d1"];

/// The longest a pull is held for an accelerate node (see [`hold_pull`]):
/// well within the 30 s it gives a pull.
const PULL_HOLD_MAX_SECS: u64 = 20;

/// Hold a pull of accelerate node `node` until something it would be sent
/// changed here (the configuration, its storage, commands for it, the plan of
/// rolling updates), at most `limit`: it gets no pushes, so this is how a
/// change reaches it at once, and how its idle pulls come less often. The
/// domains looked at are those the pull would send (`bound`: by its credential).
async fn hold_pull(st: &Arc<ApiState>, q: &HashMap<String, String>, node: &str, bound: bool, limit: std::time::Duration) {
    let since_cfg: u64 = q.get("since").and_then(|v| v.parse().ok()).unwrap_or(0);
    let ep_cfg = q.get("epoch").cloned().unwrap_or_default();
    let cursors: HashMap<String, (String, u64)> = q.get("domains").and_then(|d| serde_json::from_str(d).ok()).unwrap_or_default();
    let plan = || {
        let d = st.releases.directive(node, None);
        (d["sha256"].clone(), d["go"].clone(), d["revert"].clone(), d["grant"].clone())
    };
    let first = plan();
    let news = || {
        st.store.current_rev() > since_cfg
            || ep_cfg != st.store.epoch()
            || st
                .synced()
                .iter()
                .filter(|p| !(p.passive() && !cursors.contains_key(p.domain())) && (!bound || ACCELERATE_DOMAINS.contains(&p.domain())))
                .any(|p| match cursors.get(p.domain()) {
                    Some((ep, rev)) => p.current_rev() > *rev || *ep != p.epoch(),
                    None => true,
                })
            || st.fleet.has_commands(node)
            || plan() != first
    };
    let until = std::time::Instant::now() + limit;
    while !news() && std::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

/// Incremental (or epoch-mismatch full-resync) peer sync pull endpoint.
///
/// An accelerate credential (crate::fleetkey) is its node: `node=` is that
/// name or left out, the role recorded is `accelerate`, and the accounts
/// are never sent. A caller with the fleet's token that says it is an
/// accelerate node (`x-fucf-node-role` or `role=`, what nodes before the
/// credential send) gets no accounts either, which takes nothing from it.
async fn replication_sync(State(st): St, axum::Extension(who): Who, headers: axum::http::HeaderMap, Query(mut q): Params) -> Result<Response, ApiError> {
    let bound = who.accelerate_node().map(str::to_string);
    if let Some(node) = &bound {
        if q.get("node").is_some_and(|n| !n.is_empty() && !n.eq_ignore_ascii_case(node)) {
            return Err(not_its_node(node));
        }
        q.insert("node".into(), node.clone());
        q.insert("role".into(), "accelerate".into());
        if let Some(theirs) = q.get("version").cloned() {
            q.insert("version".into(), as_full_version(&st, &theirs).await);
        }
    }
    record_peer_query(&st, &q);
    let is_accel_caller = bound.is_some() || caller_is_accelerate(&headers, q.get("role").map(|s| s.as_str()));
    // a full node that pulls from this one (pushes to it may then carry this node's own writes only)
    if let Some(node) = q.get("node").filter(|n| !is_accel_caller && !n.is_empty()) {
        st.fleet.pulled(node);
    }
    // an accelerate node gets no pushes: it asks for a pull that would bring it nothing
    // to be held until something it is sent changes here, or its time is up
    let hold = q
        .get("node")
        .filter(|n| is_accel_caller && !n.is_empty())
        .zip(q.get("wait").and_then(|w| w.parse::<u64>().ok()).filter(|w| *w > 0));
    let waited = hold.is_some();
    if let Some((node, secs)) = hold {
        hold_pull(&st, &q, node, bound.is_some(), std::time::Duration::from_secs(secs.min(PULL_HOLD_MAX_SECS))).await;
    }
    let (release, commands) = match q.get("node").filter(|n| !n.is_empty()) {
        Some(node) if !st.role.is_accelerate() => {
            // the coordinator's account of rolling updates, for a full node that asks (and lacks it)
            let have = q.get("progress").and_then(|p| p.parse::<u64>().ok()).filter(|_| !is_accel_caller);
            (st.releases.directive(node, have), st.fleet.take_commands(node))
        }
        _ => (Value::Null, Vec::new()),
    };

    let since_cfg: u64 = q.get("since").and_then(|v| v.parse().ok()).unwrap_or(0);
    let ep_cfg = q.get("epoch").filter(|s| !s.is_empty()).cloned();
    let cfg_cur_ep = st.store.epoch();
    let need_cfg = st.store.current_rev() > since_cfg
        || ep_cfg.as_deref() != Some(cfg_cur_ep.as_str());
    let config_delta = if need_cfg && bound.is_some() {
        // the configuration less what such a node is not sent (crate::withheld)
        Some(st.store.export_withheld_since_async(since_cfg, ep_cfg.as_deref()).await.map_err(bad)?)
    } else if need_cfg {
        Some(st.store.export_since_async(since_cfg, ep_cfg.as_deref()).await.map_err(bad)?)
    } else {
        None
    };

    let since_acc: u64 = q.get("since_accounts").and_then(|v| v.parse().ok()).unwrap_or(0);
    let ep_acc = q.get("epoch_accounts").filter(|s| !s.is_empty()).cloned();
    let acc_cur_ep = st.accounts.epoch();
    let need_acc = !is_accel_caller
        && (st.accounts.current_rev() > since_acc
            || ep_acc.as_deref() != Some(acc_cur_ep.as_str()));
    let accounts_delta = if need_acc {
        let ep_opt = ep_acc.clone();
        Some(
            accounts_blocking::<crate::sync::DomainDelta>(&st, move |accounts| {
                accounts.export_since(since_acc, ep_opt.as_deref()).map_err(bad)
            })
            .await?,
        )
    } else {
        None
    };

    let mut domains_out: Vec<crate::sync::DomainDelta> = Vec::new();
    let (withheld_kv, withheld_d1) = if bound.is_some() { st.store.withheld_storage() } else { Default::default() };
    let held: Option<crate::reports::Held> = q.get("have").and_then(|h| serde_json::from_str(h).ok());
    if let Some(dom_json) = q.get("domains") {
        if let Ok(cursors) = serde_json::from_str::<HashMap<String, (String, u64)>>(dom_json) {
            for p in st.synced() {
                if p.passive() && !cursors.contains_key(p.domain()) {
                    continue;
                }
                if bound.is_some() && !ACCELERATE_DOMAINS.contains(&p.domain()) {
                    continue;
                }
                let (ep, since) = cursors.get(p.domain()).map(|(e, r)| (Some(e.clone()), *r)).unwrap_or((None, 0));
                if p.current_rev() > since || ep.as_deref() != Some(p.epoch().as_str()) {
                    // the reports, less those the caller says it holds (crate::reports)
                    let reports = (p.domain() == "reports").then(|| (st.reports.clone(), held.clone(), q.get("node").cloned()));
                    let domain = p.domain();
                    let exported = tokio::task::spawn_blocking(move || match reports {
                        Some((r, Some(held), to)) => r.export_for(since, ep.as_deref(), to.as_deref(), Some(&held)),
                        _ => p.export_since(since, ep.as_deref()),
                    })
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r);
                    // a domain that cannot be read now is left out (the caller asks for it
                    // again next time) rather than the whole pull refused
                    let mut delta = match exported {
                        Ok(delta) => delta,
                        Err(e) => {
                            tracing::warn!("sync: {domain} could not be exported: {e}");
                            continue;
                        }
                    };
                    match delta.domain.as_str() {
                        "kv" => crate::withheld::storage_delta(&mut delta, &withheld_kv),
                        "d1" => crate::withheld::storage_delta(&mut delta, &withheld_d1),
                        _ => {}
                    }
                    domains_out.push(delta);
                }
            }
        }
    }

    let (hlc_ms, hlc_seq) = st.sync.as_ref().map(|s| s.clock.current()).unwrap_or_else(|| st.store.clock().current());
    #[derive(serde::Serialize)]
    struct Hlc {
        ms: u64,
        seq: u64,
    }
    #[derive(serde::Serialize)]
    struct SyncAnswer<C> {
        node: String,
        role: &'static str,
        version: String,
        build: &'static str,
        hlc: Hlc,
        config: Option<crate::sync::DomainDelta>,
        accounts: Option<crate::sync::DomainDelta>,
        domains: Vec<crate::sync::DomainDelta>,
        release: Value,
        commands: C,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        waited: bool,
    }
    let answer = SyncAnswer {
        node: st.node(),
        role: st.role.as_str(),
        version: st.store.version(),
        build: env!("CARGO_PKG_VERSION"),
        hlc: Hlc { ms: hlc_ms, seq: hlc_seq },
        config: config_delta,
        accounts: accounts_delta,
        domains: domains_out,
        release,
        commands,
        waited,
    };
    let big = answer.config.as_ref().is_some_and(|d| d.full_resync) || answer.domains.len() > 2;
    // compressed when the caller takes that (crate::sync::wire)
    let zstd = crate::sync::wire::wants(&headers);
    let limits = st.limits.clone();
    let write = move || -> Result<Response, ApiError> {
        let (resp, size) = crate::sync::wire::reply(typed_bytes(&answer)?, "application/json", zstd, crate::sync::wire::JSON_LEVEL);
        limits.add_fleet_kind(crate::limits::FleetKind::Sync, size);
        Ok(resp)
    };
    // big deltas are written (and compressed) on a blocking thread, straight to bytes
    if big {
        tokio::task::spawn_blocking(write).await.map_err(|e| bad(e.to_string()))?
    } else {
        write()
    }
}

#[derive(Deserialize)]
struct SyncHlc {
    ms: u64,
    seq: u64,
}

#[derive(Deserialize)]
struct TelemetryPush {
    #[serde(default)]
    boot: String,
    #[serde(default)]
    seq: u64,
    #[serde(default)]
    stats: HashMap<String, crate::edge::stats::Series>,
    #[serde(default)]
    events: Vec<crate::edge::waf::Event>,
    #[serde(default)]
    usage: Option<crate::limits::Usage>,
    #[serde(default)]
    status: Value,
    #[serde(default)]
    rtt: HashMap<String, crate::rtt::Measure>,
    #[serde(default)]
    blocks: Vec<crate::edge::waf::Block>,
    #[serde(default, deserialize_with = "crate::edge::fleetrate::lenient")]
    rate: Vec<crate::edge::fleetrate::RateCount>,
    #[serde(default, deserialize_with = "crate::edge::pageshield::lenient")]
    scripts: Vec<crate::edge::pageshield::ScriptSeen>,
    #[serde(default, deserialize_with = "crate::edge::webanalytics::lenient")]
    web_analytics: Vec<crate::edge::webanalytics::DayReport>,
}

#[derive(Deserialize)]
struct SyncPushBody {
    #[serde(default)]
    node: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    build: String,
    #[serde(default)]
    hlc: Option<SyncHlc>,
    #[serde(default)]
    config: Option<crate::sync::DomainDelta>,
    #[serde(default)]
    accounts: Option<crate::sync::DomainDelta>,
    #[serde(default)]
    domains: Vec<crate::sync::DomainDelta>,
    #[serde(default)]
    telemetry: Option<TelemetryPush>,
    /// The accelerate nodes in touch with the sender (crate::fleet::Vouch); a
    /// list that cannot be read is left out without failing the push.
    #[serde(default, deserialize_with = "lenient_list")]
    vouched: Vec<crate::fleet::Vouch>,
    /// Reports of accelerate nodes the sender took from them itself
    /// (crate::reports::Reports::relays), taken as leniently.
    #[serde(default, deserialize_with = "lenient_list")]
    relayed: Vec<crate::reports::Report>,
}

/// A list a build cannot read is left out without failing the push.
fn lenient_list<'de, D: serde::Deserializer<'de>, T: serde::de::DeserializeOwned>(d: D) -> Result<Vec<T>, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(serde_json::from_value(v).unwrap_or_default())
}

/// Peer push-notify & telemetry absorption endpoint.
async fn replication_sync_push(State(st): St, axum::Extension(who): Who, headers: axum::http::HeaderMap, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    // sent compressed by a peer that knows this node takes it (crate::sync::wire)
    st.limits.add_fleet_kind(crate::limits::FleetKind::Sync, bytes.len() as u64);
    let bound = who.accelerate_node();
    // (an accelerate node pushes only its report, which is no larger unpacked than it may be unpacked already)
    let most = if bound.is_some() { crate::sync::wire::MAX_REPORT } else { crate::sync::wire::MAX_UNPACKED };
    let bytes = crate::sync::wire::request_body(&headers, bytes, most).map_err(bad)?;
    let mut req: SyncPushBody = body(&bytes)?;
    if let Some(node) = bound {
        if !req.node.trim().is_empty() && !req.node.trim().eq_ignore_ascii_case(node) {
            return Err(not_its_node(node));
        }
        (req.node, req.role) = (node.to_string(), "accelerate".into());
        req.version = as_full_version(&st, &req.version).await;
    }
    if (bound.is_some() || caller_is_accelerate(&headers, Some(req.role.as_str())))
        && (req.config.is_some() || req.accounts.is_some() || !req.domains.is_empty())
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            2010,
            "accelerate nodes cannot push config, accounts, or domain state".into(),
        ));
    }
    let clock = st.sync.as_ref().map(|s| s.clock.clone()).unwrap_or_else(|| st.store.clock());
    if let Some(h) = &req.hlc {
        clock.observe(h.ms, h.seq);
    }
    let peer_node = req.node.trim().to_ascii_lowercase();
    // a full node's word on the accelerate nodes in touch with it; never an accelerate node's
    let accel_caller = bound.is_some() || caller_is_accelerate(&headers, Some(req.role.as_str()));
    if !accel_caller && !peer_node.is_empty() {
        let me = st.node();
        for vouch in req.vouched.iter().take(crate::fleet::VOUCHES_MAX) {
            st.fleet.vouched(&me, &peer_node, vouch);
        }
        // taken as by way of a peer: counted once, and not passed on again
        for report in std::mem::take(&mut req.relayed).into_iter().take(crate::reports::RELAYS_MAX) {
            if report.role == "accelerate" && !report.node.eq_ignore_ascii_case(&peer_node) && !st.fleet.known_peers().contains(&report.node.to_ascii_lowercase()) {
                st.reports.take(report, false);
            }
        }
    }
    if !peer_node.is_empty() && peer_node.len() <= 64 {
        // (the role first: it is never taken for a full node in between)
        if !req.role.is_empty() {
            st.fleet.set_role(&peer_node, &req.role);
        }
        st.fleet.seen(&peer_node, &req.version, &req.build);
        if !accel_caller {
            st.fleet.pushed(&peer_node);
        }
        if let Some(tele) = req.telemetry {
            st.reports.take(
                crate::reports::Report {
                    node: peer_node.clone(),
                    role: req.role.clone(),
                    version: req.version.clone(),
                    build: req.build.clone(),
                    boot: tele.boot,
                    seq: tele.seq,
                    at: 0,
                    stats: tele.stats,
                    events: tele.events,
                    usage: tele.usage,
                    status: tele.status,
                    rtt: tele.rtt,
                    blocks: tele.blocks,
                    rate: tele.rate,
                    scripts: tele.scripts,
                    web_analytics: tele.web_analytics,
                },
                true,
            );
        }
    }

    let mut adopted = false;
    if let Some(cfg) = req.config {
        adopted |= st.store.merge_delta_async(&cfg).await?;
    }
    if let Some(acc) = req.accounts {
        let clk = clock.clone();
        // saved before the push is answered: the sender counts this node as holding it
        adopted |= accounts_blocking(&st, move |accounts| {
            let changed = accounts.merge_delta(&acc, &clk).map_err(bad)?;
            if changed {
                accounts.flush_blocking();
            }
            Ok(changed)
        })
        .await?;
    }
    // each domain is merged even when another is not: the push is refused after all
    // (the sender sends it again), but what could be taken is here at once
    let mut failed: Option<String> = None;
    for d in req.domains {
        if let Some(p) = st.synced().into_iter().find(|p| p.domain() == d.domain) {
            let clk = clock.clone();
            let domain = p.domain();
            match tokio::task::spawn_blocking(move || p.merge_delta(&d, &clk)).await.map_err(|e| e.to_string()).and_then(|r| r) {
                Ok(changed) => adopted |= changed,
                Err(e) => failed = failed.or(Some(format!("{domain}: {e}"))),
            }
        }
    }
    if let Some(e) = failed {
        return Err(bad(e));
    }

    ok(json!({
        "node": st.node(),
        "role": st.role.as_str(),
        "version": st.store.version(),
        "build": env!("CARGO_PKG_VERSION"),
        "adopted": adopted,
        "accepted": true,
        // what was pushed is on this node's disk (crate::sync::Durability)
        "saved": true,
        // commands wait for the sender: it pulls at once rather than at its next pull
        "pull": !peer_node.is_empty() && st.fleet.has_commands(&peer_node),
    }))
}

// ------------------------------------------------------------ releases ----

/// Where this node's binary and, across peers, the roll-out stand.
async fn release_status(State(st): St) -> ApiResult {
    let peers = match st.releases.target() {
        _ if st.role.is_accelerate() => Vec::new(),
        Some((submission, sha256)) => st.fleet.rollout_views(&st.store.version(), &submission, &sha256),
        None => st.fleet.rollout_views(&st.store.version(), "", ""),
    };
    ok(st.releases.status(&st.node(), &peers))
}

/// Upload a release (the body is the binary, signed with the release key)
/// and start rolling it out.
async fn submit_release(State(st): St, Path(sha256): Path<String>, Query(q): Params, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let signature = q.get("signature").cloned().ok_or_else(|| bad("'signature' is required"))?;
    let auto = st.store.auto_update();
    if auto.enabled && !auto.is_coordinator(&st.node()) {
        // the nodes follow the coordinator's roll-outs only
        let message = format!("rolling updates from GitHub are on and {} coordinates them: upload the release there", auto.coordinator);
        return Err(ApiError(StatusCode::CONFLICT, 1005, message));
    }
    let deaf: Vec<String> =
        st.fleet.views(&st.store.version(), "", "").into_iter().filter(|p| p.online && p.exe.is_empty()).map(|p| p.name).collect();
    if !deaf.is_empty() {
        let message = format!("{} would not take the release (an older build there): install the current build by hand first", deaf.join(", "));
        return Err(ApiError(StatusCode::CONFLICT, 1005, message));
    }
    let releases = st.releases.clone();
    let submitted = tokio::task::spawn_blocking(move || releases.submit(&sha256, &signature, &bytes)).await;
    submitted.map_err(|e| bad(e.to_string()))?.map_err(bad)?;
    release_status(State(st)).await
}

/// Take the release back: the nodes that run it go back to what they ran
/// before. With forget=true it is only dropped, and the nodes stay as they are.
async fn withdraw_release(State(st): St, Path(sha256): Path<String>, Query(q): Params) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let releases = st.releases.clone();
    let forget = q.get("forget").is_some_and(|f| f == "true" || f == "1");
    tokio::task::spawn_blocking(move || releases.withdraw(&sha256, forget))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(|e| ApiError(StatusCode::NOT_FOUND, 1002, e))?;
    release_status(State(st)).await
}

/// The binary of the fleet's release, for peers.
async fn release_binary(State(st): St, Path(sha256): Path<String>, headers: axum::http::HeaderMap) -> Result<Response, ApiError> {
    let releases = st.releases.clone();
    // compressed once per release for the nodes that take it (crate::sync::wire)
    let zstd = crate::sync::wire::wants(&headers);
    let found = tokio::task::spawn_blocking(move || match zstd {
        true => releases.binary_packed(&sha256),
        false => releases.binary(&sha256).map(|b| (bytes::Bytes::from(b), false)),
    });
    let (bytes, packed) = found.await.ok().flatten().ok_or(StoreError::NotFound)?;
    st.limits.add_fleet_kind(crate::limits::FleetKind::Release, bytes.len() as u64);
    let mut resp = ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response();
    resp.headers_mut().insert(header::VARY, header::HeaderValue::from_static("accept-encoding"));
    if packed {
        resp.headers_mut().insert(header::CONTENT_ENCODING, header::HeaderValue::from_static(crate::sync::wire::ZSTD));
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct Report {
    node: String,
    version: String,
    #[serde(default)]
    build: String,
    /// One run of the replica's process, and the number of this report in it.
    #[serde(default)]
    boot: String,
    #[serde(default)]
    seq: u64,
    #[serde(default)]
    stats: HashMap<String, crate::edge::stats::Series>,
    #[serde(default)]
    events: Vec<crate::edge::waf::Event>,
    /// Where the replica stands with its traffic allowance.
    #[serde(default)]
    usage: Option<crate::limits::Usage>,
    /// What the replica says about itself (see crate::node).
    #[serde(default)]
    status: Value,
}

/// Replicas/peers deliver what they recorded: traffic counters and security events.
async fn replication_report(State(st): St, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    let report: Report = body(&bytes)?;
    let node = report.node.trim().to_ascii_lowercase();
    if node.is_empty() || node.len() > 64 {
        return Err(bad("'node' must be the name of the reporting node"));
    }
    st.fleet.seen(&node, &report.version, &report.build);
    let fresh = st.reports.take(
        crate::reports::Report {
            role: st.fleet.role(&node),
            node,
            version: report.version,
            build: report.build,
            boot: report.boot,
            seq: report.seq,
            at: 0,
            stats: report.stats,
            events: report.events,
            usage: report.usage,
            status: report.status,
            rtt: Default::default(),
            blocks: Default::default(),
            rate: Default::default(),
            scripts: Default::default(),
            web_analytics: Default::default(),
        },
        true,
    );
    ok(json!({ "accepted": fresh, "version": st.store.version() }))
}

/// `POST /replication/storage`: a request for this node as the primary of
/// a KV namespace or D1 database, or as the leader that makes them
/// (crate::sync::storage). Always 200 with `{"ok"}` or `{"err", "kind"}`
/// in `result`, so that an older build's 404 tells it apart.
///
/// Only for the fleet: its token, or an accelerate node's credential. An
/// accelerate node (by its credential, or saying so with the token) only
/// sends on its Workers' writes and reads copies, and never of the storage
/// it is not sent (crate::withheld::storage).
async fn replication_storage(State(st): St, axum::Extension(who): Who, headers: axum::http::HeaderMap, bytes: Bytes) -> ApiResult {
    if st.role.is_accelerate() {
        return Err(StoreError::ReadOnly.into());
    }
    if !matches!(who.via, Via::System | Via::Accelerate) {
        return Err(ApiError(StatusCode::FORBIDDEN, 9109, "only the fleet's nodes send storage requests".into()));
    }
    let req: Value = body(&bytes)?;
    if req["store"] == "mail" {
        let accelerate = who.via == Via::Accelerate || caller_is_accelerate(&headers, None);
        return ok(forwarded_worker_mail(&st, &req, accelerate).await);
    }
    if who.via == Via::Accelerate || caller_is_accelerate(&headers, None) {
        // an accelerate node sends on its Workers' writes, and reads copies
        let (store, op) = (req["store"].as_str(), req["op"].as_str());
        let id = match (store, op) {
            // (a get: a key it lacks, read at the primary, crate::workers::kv)
            (Some("kv"), Some("put" | "delete" | "get")) => req["ns_id"].as_str(),
            (Some("d1"), Some("run" | "snapshot")) => req["db_id"].as_str(),
            _ => return Err(ApiError(StatusCode::FORBIDDEN, 2010, "accelerate nodes only send writes on".into())),
        };
        let (kv_ids, d1_ids) = st.store.withheld_storage();
        let withheld = if store == Some("kv") { kv_ids } else { d1_ids };
        let id = id.unwrap_or_default();
        // a write (or a read at the primary) only for a namespace or
        // database bound to a Worker that accelerate nodes run
        let bound = op == Some("snapshot")
            || st.store.with_data(|d| {
                d.workers.iter().filter(|w| !crate::withheld::worker_needs_full_node(w)).any(|w| {
                    let ids = if store == Some("kv") { &w.kv_bindings } else { &w.d1_bindings };
                    ids.values().any(|v| v == id)
                })
            });
        if id.is_empty() || withheld.iter().any(|w| w == id) || !bound {
            return Err(ApiError(StatusCode::FORBIDDEN, 2010, "accelerate nodes do not reach this storage".into()));
        }
    }
    let (kv, d1) = (kv_store(&st)?, d1_store(&st)?);
    let read = req["store"] == "kv" && req["op"] == "get";
    let answer = tokio::task::spawn_blocking(move || crate::sync::storage::serve(&kv, &d1, &req))
        .await
        .map_err(|e| bad(e.to_string()))?;
    if !read {
        wake_push(&st);
    }
    ok(answer)
}

/// A Worker's `send_email` call made on an accelerate node, which holds no
/// signing keys: checked here as if it ran here, signed and sent, waited
/// for as long as the Worker waits ([`crate::workers`]).
async fn forwarded_worker_mail(st: &ApiState, req: &Value, accelerate: bool) -> Value {
    use crate::sync::storage::{answer, Fwd};
    let refused = |why: &str| answer(Err(Fwd::Refused(why.to_string())));
    let Some(out) = st.sending() else {
        return answer(Err(Fwd::Unreachable("this node sends no mail".into())));
    };
    let (script, binding) = (req["script"].as_str().unwrap_or_default(), req["binding"].as_str().unwrap_or_default());
    let to: Vec<String> = req["to"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let raw = match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, req["raw"].as_str().unwrap_or_default()) {
        Ok(raw) => raw,
        Err(_) => return refused("the message is not readable"),
    };
    let Some(worker) = st.store.with_data(|d| d.workers.iter().find(|w| w.name == script).cloned()) else {
        return refused("the Worker is gone");
    };
    // an accelerate node runs only the Workers it is sent
    if accelerate && crate::withheld::worker_needs_full_node(&worker) {
        return refused("this Worker does not run on accelerate nodes");
    }
    let Some(b) = worker.send_email_bindings.get(binding) else {
        return refused(&format!("'{binding}' is not a send_email binding of this Worker"));
    };
    let how = crate::mail_out::Sending::Binding { owner: worker.owner.as_deref(), binding: b };
    let mail = match crate::mail_out::worker_mail(&st.store, how, req["from"].as_str().unwrap_or_default(), &to, &raw, chrono::Utc::now()) {
        Ok(mail) => mail,
        Err(why) => return refused(&why),
    };
    let message_id = mail.message_id.clone();
    let sending = tokio::spawn(async move { out.send_worker_mail(mail).await });
    match tokio::time::timeout(std::time::Duration::from_secs(20), sending).await {
        Err(_) => refused("sending timed out: the message may still arrive"),
        Ok(Err(_)) => refused("sending stopped"),
        Ok(Ok(Err(why))) => refused(&why),
        Ok(Ok(Ok(()))) => answer(Ok(json!({ "message_id": message_id }))),
    }
}

/// Nodes with their health as probed from this node and what each peer last reported.
async fn list_nodes(State(st): St) -> ApiResult {
    let list = st.store.list_nodes();
    let (me, version, accel) = (st.node(), st.store.version(), st.role.is_accelerate());
    let nodes = list.iter().map(|n| {
        let mut v = serde_json::to_value(n).unwrap_or_default();
        v["healthy"] = json!(st.health.is_up_node(n));
        v["self"] = json!(n.name == me);
        v["replica"] = if accel || n.name == me { Value::Null } else { st.fleet.status(&n.name, &version).unwrap_or(Value::Null) };
        let usage = if n.name == me { Some(st.limits.usage()) } else { st.fleet.usage(&n.name) };
        v["traffic"] = serde_json::to_value(usage).unwrap_or_default();
        v
    });
    ok(Value::Array(nodes.collect()))
}

/// The DNS queries this node answered for the zone since it started, by
/// type and by answer. Every node counts its own and none tells the others;
/// with `?fleet=1` (or `?node=NAME`) every node (or that one) is asked now
/// and the counts are added up (crate::fleetview::dns_analytics).
async fn dns_analytics(State(st): St, Path(zone_id): Path<String>, Query(mut q): Params) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    let (fleet, only) = (crate::fleetview::wants_fleet(&mut q).map_err(bad)?, crate::fleetview::wants_node(&mut q));
    if !fleet && only.is_none() {
        return ok(serde_json::to_value(crate::dns::resolver::query_count(&zone_id)).unwrap_or_default());
    }
    let views = fleet_views(&st, crate::fleetview::Kind::DnsAnalytics, &[("zone".into(), zone_id)], None, only.as_deref()).await?;
    ok(crate::fleetview::dns_analytics(&views, &st.node()))
}

/// A zone's Page Shield settings (crate::edge::pageshield).
async fn get_page_shield(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(crate::edge::pageshield::view(&st.store.get_zone(&zone_id)?.settings.page_shield))
}

/// Change them: the fields given (Cloudflare's PUT takes the same body).
async fn patch_page_shield(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let b = body::<Value>(&bytes)?;
    // merged with the setting as it is at the moment of the write
    let zone = st
        .store
        .update_settings_with_async(&zone_id, move |s| {
            let next = crate::edge::pageshield::patch(&s.page_shield, &b)?;
            Ok(vec![("page_shield".into(), serde_json::to_value(&next).map_err(|e| StoreError::Invalid(e.to_string()))?)])
        })
        .await?;
    ok(crate::edge::pageshield::view(&zone.settings.page_shield))
}

/// The scripts the zone's pages load, as the fleet's reports reached this node.
async fn list_page_shield_scripts(State(st): St, Path(zone_id): Path<String>, Query(q): Params) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    let list = crate::edge::pageshield::list(&st.edge.page_shield, &zone_id, &q).map_err(bad)?;
    paginated(list, &q, 100)
}

async fn get_page_shield_script(State(st): St, Path((zone_id, script_id)): Path<(String, String)>) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    ok(crate::edge::pageshield::script(&st.edge.page_shield, &zone_id, &script_id).ok_or(StoreError::NotFound)?)
}

/// A zone's Web Analytics setting (crate::edge::webanalytics).
async fn get_web_analytics(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(crate::edge::webanalytics::view(&st.store.get_zone(&zone_id)?.settings))
}

/// Turn it on or off: `{"value": "on"}`, as `/settings/web_analytics` takes it.
async fn patch_web_analytics(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    let value = crate::edge::webanalytics::patch(&body::<Value>(&bytes)?)?;
    let zone = st.store.update_setting_async(&zone_id, "web_analytics", json!(value)).await?;
    ok(crate::edge::webanalytics::view(&zone.settings))
}

/// The zone's page views per day and their top lists, as the fleet's reports reached this node.
async fn web_analytics_summary(State(st): St, Path(zone_id): Path<String>, Query(q): Params) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    let today = crate::edge::webanalytics::day_of(crate::edge::stats::now_secs());
    ok(crate::edge::webanalytics::summary(&st.edge.web_analytics, &zone_id, &q, today).map_err(bad)?)
}

/// A zone's leaked credential checks (crate::edge::credcheck), and the size
/// of this node's table. Every node loads its own table when it starts;
/// with `?fleet=1` every node is asked now for its table (`tables`: each
/// node's `table_entries`, null without one).
async fn get_leaked_credential_checks(State(st): St, Path(zone_id): Path<String>, Query(mut q): Params) -> ApiResult {
    let settings = st.store.get_zone(&zone_id)?.settings.leaked_credential_checks;
    let mut view = crate::edge::credcheck::view(&settings, st.edge.leaked_passwords.get().map(|t| &**t));
    if crate::fleetview::wants_fleet(&mut q).map_err(bad)? {
        let me = st.node();
        let views = fleet_views(&st, crate::fleetview::Kind::LeakedPasswords, &[], None, None).await?;
        view["fleet"] = json!(true);
        view["node"] = json!(me);
        view["nodes"] = crate::fleetview::nodes(&views, &me);
        view["tables"] = json!(crate::fleetview::by_node(&views));
    }
    ok(view)
}

/// Change them: the fields given (Cloudflare's `POST` sends `enabled` alone).
async fn set_leaked_credential_checks(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let current = st.store.get_zone(&zone_id)?.settings.leaked_credential_checks;
    let next = crate::edge::credcheck::patch(&current, &body::<Value>(&bytes)?)?;
    let value = serde_json::to_value(&next).map_err(|e| bad(e.to_string()))?;
    let zone = st.store.update_setting_async(&zone_id, "leaked_credential_checks", value).await?;
    ok(crate::edge::credcheck::view(&zone.settings.leaked_credential_checks, st.edge.leaked_passwords.get().map(|t| &**t)))
}

/// A zone's Managed Transforms (crate::edge::managedheaders), as Cloudflare lists them.
async fn get_managed_headers(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(crate::edge::managedheaders::view(&st.store.get_zone(&zone_id)?.settings.managed_headers))
}

/// Turn the ones named on or off (Cloudflare's body); the others keep their state.
async fn patch_managed_headers(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let b = body::<Value>(&bytes)?;
    let zone = st
        .store
        .update_settings_with_async(&zone_id, move |s| Ok(vec![("managed_headers".into(), json!(crate::edge::managedheaders::patch(&s.managed_headers, &b)?))]))
        .await?;
    ok(crate::edge::managedheaders::view(&zone.settings.managed_headers))
}

/// Turn them all off (Cloudflare's `DELETE`).
async fn delete_managed_headers(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    let zone = st.store.update_setting_async(&zone_id, "managed_headers", json!([])).await?;
    ok(crate::edge::managedheaders::view(&zone.settings.managed_headers))
}

/// A zone's AI crawler control (crate::edge::aibots), as Cloudflare's bot management fields.
async fn get_bot_management(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    ok(crate::edge::aibots::view(&st.store.get_zone(&zone_id)?.settings))
}

/// Change the fields given (`PUT` and `PATCH` alike), all in one write or none.
async fn set_bot_management(State(st): St, Path(zone_id): Path<String>, bytes: Bytes) -> ApiResult {
    let b = body::<Value>(&bytes)?;
    // worked out from the settings as they are at the moment of the write; nothing to change, no write
    let zone = st.store.update_settings_with_async(&zone_id, move |s| crate::edge::aibots::patch(&b, s)).await?;
    ok(crate::edge::aibots::view(&zone.settings))
}

/// The AI crawlers the edge knows (the same for every zone).
async fn list_ai_crawlers(State(st): St, Path(zone_id): Path<String>) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    ok(crate::edge::aibots::crawlers())
}

/// What this node's health checks say about the zone's origins (see
/// crate::edge::origins). Every node checks for itself and keeps what it
/// finds; with `?fleet=1` (or `?node=NAME`) every node (or that one) is
/// asked now, and each origin comes with every node's result
/// (crate::fleetview::origin_health).
async fn origin_health(State(st): St, Path(zone_id): Path<String>, Query(mut q): Params) -> ApiResult {
    st.store.get_zone(&zone_id)?;
    let (fleet, only) = (crate::fleetview::wants_fleet(&mut q).map_err(bad)?, crate::fleetview::wants_node(&mut q));
    if !fleet && only.is_none() {
        return ok(st.edge.origins.report(&zone_id));
    }
    let views = fleet_views(&st, crate::fleetview::Kind::OriginHealth, &[("zone".into(), zone_id)], None, only.as_deref()).await?;
    ok(crate::fleetview::origin_health(&views, &st.node()))
}

async fn list_steering(State(st): St) -> ApiResult {
    ok(serde_json::to_value(st.store.list_steering()).unwrap_or_default())
}

/// Where a visitor at `ip` is placed, and which steering rule takes it
/// (the first enabled one by priority that matches; health and traffic
/// allowances aside).
async fn test_steering(State(st): St, Query(q): Params) -> ApiResult {
    let ip: std::net::IpAddr = q
        .get("ip")
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| StoreError::Invalid("ip must be an IPv4 or IPv6 address".into()))?;
    let geo = st.edge.geo.get().cloned().unwrap_or_default();
    let loc = geo.locate(ip);
    let snap = st.store.snapshot();
    let rule = snap.steering.iter().find(|r| r.matches(&loc));
    let continent: Vec<&str> = match &loc.continent {
        Some(c) => snap.nodes.iter().filter(|n| n.continents.contains(c)).map(|n| n.name.as_str()).collect(),
        None => Vec::new(),
    };
    ok(json!({
        "ip": ip.to_string(),
        "location": {
            "continent": loc.continent,
            "country": loc.country,
            "region": loc.region,
            "asn": loc.asn,
            "as_org": loc.as_org,
        },
        "databases": { "country": geo.has_country_db(), "cn_provinces": geo.has_cn_db(), "zx": geo.has_zx() },
        "rule": rule.map(|r| json!({ "id": r.id, "name": r.name, "action": r.action, "nodes": r.nodes, "priority": r.priority })),
        "continent_nodes": continent,
        // what a `fastest` rule goes by: the nodes that measured this visitor's network, fastest first
        "measured": st.edge.rtt.ranking(&loc, &snap.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), &st.node()).map(|(network, order)| json!({
            "network": network,
            "nodes": order.iter().map(|(name, ms)| json!({ "name": name, "ms": ms })).collect::<Vec<_>>(),
        })),
        "reputation": st.edge.reputation.get().map(|r| json!({
            "assessment": r.assess(ip, loc.asn.unwrap_or(0) as i64, loc.as_org.as_deref().unwrap_or(""), q.get("ua").map(String::as_str).unwrap_or("")),
            "lists": r.loaded().into_iter().map(|(name, n)| json!({ "name": name, "networks": n })).collect::<Vec<_>>(),
        })),
    }))
}

/// The round trips the nodes measured with their visitors, per network
/// (`CN-JS/4134`, `CN/4134`, `CN-JS`, `CN`) and node: what `fastest` steering rules go by.
async fn measured_steering(State(st): St) -> ApiResult {
    ok(st.edge.rtt.table(&st.node()))
}

async fn create_steering(State(st): St, bytes: Bytes) -> ApiResult {
    ok(serde_json::to_value(st.store.save_steering_async(None, body(&bytes)?).await?).unwrap_or_default())
}

async fn update_steering(State(st): St, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(serde_json::to_value(st.store.save_steering_async(Some(&id), body(&bytes)?).await?).unwrap_or_default())
}

async fn delete_steering(State(st): St, Path(id): Path<String>) -> ApiResult {
    st.store.delete_steering_async(&id).await?;
    ok(json!({ "id": id }))
}

// ----------------------------------------------------------- alerts ----
// (what is checked and how it is sent: crate::alerts; secrets never leave masked)

async fn list_alert_channels(State(st): St) -> ApiResult {
    ok(Value::Array(st.store.list_alert_channels().iter().map(crate::alerts::AlertChannel::public).collect()))
}

async fn get_alert_channel(State(st): St, Path(id): Path<String>) -> ApiResult {
    ok(st.store.get_alert_channel(&id).ok_or(StoreError::NotFound)?.public())
}

async fn create_alert_channel(State(st): St, bytes: Bytes) -> ApiResult {
    ok(st.store.save_alert_channel_async(None, body(&bytes)?).await?.public())
}

/// PUT and PATCH alike: the fields given change; a secret sent back masked stays.
async fn update_alert_channel(State(st): St, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    ok(st.store.save_alert_channel_async(Some(&id), body(&bytes)?).await?.public())
}

async fn delete_alert_channel(State(st): St, Path(id): Path<String>) -> ApiResult {
    st.store.delete_alert_channel_async(&id).await?;
    ok(json!({ "id": id }))
}

/// Send one test message through the channel (whether it is on or not).
async fn test_alert_channel(State(st): St, Path(id): Path<String>) -> ApiResult {
    let channel = st.store.get_alert_channel(&id).ok_or(StoreError::NotFound)?;
    let node = st.node();
    crate::alerts::send_test(&st.edge, &channel, &node)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, 1100, format!("the test message was not delivered: {e}")))?;
    ok(json!({ "id": id, "sent": true }))
}

/// What fires now, on the node that checks (the panel's); elsewhere `evaluating` is false.
/// The alerts that fire: all of them for administrators; for everybody
/// else those of their own zones and their zones' certificates (the
/// fleet's nodes are the administrators').
async fn active_alerts(State(st): St, axum::Extension(who): Who) -> ApiResult {
    let mut board = crate::alerts::active();
    if who.role != Role::Admin {
        let reach = crate::tenancy::Reach::of(&who);
        let (zones, packs): (std::collections::HashSet<String>, std::collections::HashSet<String>) = st.store.with_data(|d| {
            let mine: Vec<&Zone> = d.zones.iter().filter(|z| reach.sees(z.owner.as_deref())).collect();
            let packs = d.certificate_packs.iter().filter(|p| mine.iter().any(|z| z.id == p.meta.zone_id)).map(|p| p.meta.id.clone()).collect();
            (mine.iter().map(|z| z.name.clone()).collect(), packs)
        });
        keep_alerts_of(&mut board, &zones, &packs);
    }
    ok(board)
}

/// Keep, of the alerts board (crate::alerts::active), those about the
/// zones named and the certificate packs given.
fn keep_alerts_of(board: &mut Value, zones: &std::collections::HashSet<String>, packs: &std::collections::HashSet<String>) {
    if let Some(alerts) = board.get_mut("alerts").and_then(Value::as_array_mut) {
        alerts.retain(|a| {
            let event = a["event"].as_str().unwrap_or_default();
            let id = a["key"].as_str().and_then(|k| k.split_once(':')).map_or("", |(_, id)| id);
            match event {
                "under_attack" | "origin_errors" | "new_script" | "vuln_patch_kev" => zones.contains(id),
                "certificate_failing" => packs.contains(id),
                _ => false,
            }
        });
    }
}

// ------------------------------------------------ challenge widgets ----
// (the check itself and siteverify: crate::edge::widget). Only a digest of
// a widget's secret is kept; the secret is in the answer to its creation
// and to a rotation, and nowhere else.

async fn list_challenge_widgets(State(st): St) -> ApiResult {
    ok(Value::Array(st.store.list_challenge_widgets().iter().map(crate::edge::widget::ChallengeWidget::public).collect()))
}

async fn get_challenge_widget(State(st): St, Path(sitekey): Path<String>) -> ApiResult {
    ok(st.store.get_challenge_widget(&sitekey).ok_or(StoreError::NotFound)?.public())
}

/// A fresh secret from the system's randomness, as the secret and its digest.
fn new_widget_secret() -> Result<(String, String), ApiError> {
    crate::edge::widget::new_secret().ok_or_else(|| ApiError(StatusCode::INTERNAL_SERVER_ERROR, 1000, "no randomness for a secret".into()))
}

async fn create_challenge_widget(State(st): St, bytes: Bytes) -> ApiResult {
    let request: Value = body(&bytes)?;
    let (secret, digest) = new_widget_secret()?;
    ok(st.store.save_challenge_widget_async(None, request, Some(digest)).await?.with_secret(&secret))
}

/// PUT and PATCH alike: the fields given change, the secret stays.
async fn update_challenge_widget(State(st): St, Path(sitekey): Path<String>, bytes: Bytes) -> ApiResult {
    let request: Value = body(&bytes)?;
    ok(st.store.save_challenge_widget_async(Some(&sitekey), request, None).await?.public())
}

async fn delete_challenge_widget(State(st): St, Path(sitekey): Path<String>) -> ApiResult {
    st.store.delete_challenge_widget_async(&sitekey).await?;
    ok(json!({ "id": sitekey, "sitekey": sitekey }))
}

/// A new secret; the old one stops working at once. Cloudflare keeps the
/// old one for two hours unless `invalidate_immediately` is true: here
/// only the immediate kind exists, so `false` is refused rather than
/// quietly treated as true.
async fn rotate_challenge_widget_secret(State(st): St, Path(sitekey): Path<String>, bytes: Bytes) -> ApiResult {
    st.store.get_challenge_widget(&sitekey).ok_or(StoreError::NotFound)?;
    let request: Value = if bytes.iter().all(u8::is_ascii_whitespace) { json!({}) } else { body(&bytes)? };
    let Value::Object(request) = request else { return Err(bad("request body must be a JSON object")) };
    for (key, value) in &request {
        match key.as_str() {
            "invalidate_immediately" if value == &json!(true) => {}
            "invalidate_immediately" => return Err(bad("invalidate_immediately: only true is supported (the old secret stops working at once)")),
            other => return Err(bad(format!("unknown field '{other}'"))),
        }
    }
    let (secret, digest) = new_widget_secret()?;
    ok(st.store.save_challenge_widget_async(Some(&sitekey), json!({}), Some(digest)).await?.with_secret(&secret))
}

// ------------------------------------------------------------ tunnels ----
// (crate::tunnel; the edge's side: crate::edge::tunnel). Cloudflare's
// `/accounts/{id}/cfd_tunnel` paths. A tunnel belongs to whoever made it
// (none: the administrators'): everybody else is answered as if it did not
// exist. Only a digest of its secret is kept; the token is in the answer to
// its creation and to a rotation, and nowhere else.

fn tunnel_routes() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/cfd_tunnel", get(list_tunnels).post(create_tunnel))
        .route("/cfd_tunnel/{tunnel_id}", get(get_tunnel).patch(update_tunnel).put(update_tunnel).delete(delete_tunnel))
        .route("/cfd_tunnel/{tunnel_id}/configurations", get(get_tunnel_config).put(put_tunnel_config))
        .route("/cfd_tunnel/{tunnel_id}/token", get(get_tunnel_token).post(rotate_tunnel_token))
        .route("/cfd_tunnel/{tunnel_id}/connections", get(tunnel_connections))
}

/// The tunnel, if `who` may see it; otherwise as if it did not exist.
fn own_tunnel(st: &ApiState, who: &Principal, id: &str) -> Result<crate::tunnel::Tunnel, ApiError> {
    st.store.get_tunnel(id).filter(|t| crate::tenancy::may_see(who, t.owner.as_deref())).ok_or_else(|| StoreError::NotFound.into())
}

/// A tunnel as listed: with its connections across the fleet and how it is.
fn tunnel_json(st: &ApiState, t: &crate::tunnel::Tunnel) -> Value {
    let conns = st.edge.tunnels.connections(&t.id);
    let mut v = t.public();
    v["status"] = json!(if conns.is_empty() { "inactive" } else { "healthy" });
    v["connections"] = json!(conns.iter().map(connection_json).collect::<Vec<_>>());
    v["conns_active_at"] = json!(conns.iter().map(|c| c.opened_at.clone()).min());
    // what became of the client's connect attempts at each node (the newest first), to say why it is offline
    v["attempts"] = json!(st.edge.tunnels.attempts(&t.id));
    v
}

fn connection_json(c: &crate::edge::tunnel::ConnInfo) -> Value {
    let mut v = json!({ "id": c.id, "colo_name": c.node, "opened_at": c.opened_at, "client_version": c.client_version, "origin_ip": c.origin_ip, "is_pending_reconnect": false });
    // what the client runs and how it is, as it told its node (clients before that tell nothing)
    if !c.client_exe.is_empty() {
        v["client_exe"] = json!(c.client_exe);
    }
    if let Some(status) = &c.client_status {
        v["client_status"] = status.clone();
    }
    v
}

/// The token a client connects with, for `secret`.
fn tunnel_token(t: &crate::tunnel::Tunnel, secret: &str) -> String {
    crate::tunnel::Token { tunnel: t.id.clone(), secret: secret.to_string(), host: t.connect_host.clone() }.encode()
}

async fn list_tunnels(State(st): St, axum::Extension(who): Who) -> ApiResult {
    let all = st.store.list_tunnels();
    ok(Value::Array(all.iter().filter(|t| crate::tenancy::may_see(&who, t.owner.as_deref())).map(|t| tunnel_json(&st, t)).collect()))
}

async fn get_tunnel(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    ok(tunnel_json(&st, &own_tunnel(&st, &who, &id)?))
}

/// A new tunnel of whoever asks (the administrators' when they ask). Its
/// `connect_host` is the panel's host name unless the body names another.
async fn create_tunnel(State(st): St, axum::Extension(who): Who, bytes: Bytes) -> ApiResult {
    let mut request: Value = body(&bytes)?;
    if let (Value::Object(o), Some(host)) = (&mut request, st.panel_host.as_ref()) {
        o.entry("connect_host").or_insert_with(|| json!(host));
    }
    let owner = if who.role == Role::Admin { None } else { Some(who.user_id.clone().ok_or_else(|| bad("only a user owns a tunnel"))?) };
    let (secret, digest) = crate::tunnel::new_secret();
    let t = st.store.save_tunnel_async(None, owner, request, Some(digest)).await?;
    let mut v = tunnel_json(&st, &t);
    v["token"] = json!(tunnel_token(&t, &secret));
    ok(v)
}

/// PUT and PATCH alike: the fields given change, the secret stays.
async fn update_tunnel(State(st): St, axum::Extension(who): Who, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    own_tunnel(&st, &who, &id)?;
    let t = st.store.save_tunnel_async(Some(&id), None, body(&bytes)?, None).await?;
    ok(tunnel_json(&st, &t))
}

async fn delete_tunnel(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    own_tunnel(&st, &who, &id)?;
    st.store.delete_tunnel_async(&id).await?;
    st.edge.tunnels.close(&id, None);
    ok(json!({ "id": id }))
}

async fn get_tunnel_config(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    ok(own_tunnel(&st, &who, &id)?.configuration())
}

/// Cloudflare's `{"config": {"ingress": [...]}}`; the clients get it at once.
async fn put_tunnel_config(State(st): St, axum::Extension(who): Who, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    own_tunnel(&st, &who, &id)?;
    let request: Value = body(&bytes)?;
    let config = request.get("config").cloned().ok_or_else(|| bad("the body is {\"config\": {\"ingress\": [...]}}"))?;
    let t = st.store.save_tunnel_async(Some(&id), None, json!({ "config": config }), None).await?;
    ok(t.configuration())
}

/// The token exists only in the answers to a creation and to a rotation.
async fn get_tunnel_token(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    own_tunnel(&st, &who, &id)?;
    Err(bad("the token is shown once, when the tunnel is made or its token rotated: POST to this path for a new one (the old one stops working)"))
}

/// A new secret: the old token stops working, and connections made with it end.
async fn rotate_tunnel_token(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    own_tunnel(&st, &who, &id)?;
    let (secret, digest) = crate::tunnel::new_secret();
    let t = st.store.save_tunnel_async(Some(&id), None, json!({}), Some(digest.clone())).await?;
    st.edge.tunnels.close(&id, Some(&digest));
    ok(json!(tunnel_token(&t, &secret)))
}

/// The connections of the tunnel on every node, as the nodes last told.
async fn tunnel_connections(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    let t = own_tunnel(&st, &who, &id)?;
    let conns = st.edge.tunnels.connections(&t.id);
    let (requests, fallbacks) = st.edge.tunnels.counts(&t.id);
    let mut v = ok(json!([{ "id": t.id, "conns": conns.iter().map(connection_json).collect::<Vec<_>>() }]))?;
    v.0["result_info"] = json!({ "requests_from_this_node": requests, "fallbacks_from_this_node": fallbacks });
    Ok(v)
}

// ------------------------------------------------ local proxy rules ----

// The local proxy rules are the administrators' (only they change them):
// their upstreams and the headers they set, secrets among them, are
// nobody else's to read. Others see none, so the panel's page stays usable.
async fn list_proxy_rules(State(st): St, axum::Extension(who): Who) -> ApiResult {
    if who.role != Role::Admin {
        return ok(json!([]));
    }
    ok(serde_json::to_value(st.store.list_proxy_rules()).unwrap_or_default())
}

async fn get_proxy_rule(State(st): St, axum::Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    if who.role != Role::Admin {
        return Err(StoreError::NotFound.into());
    }
    let rule = st.store.get_proxy_rule(&id).ok_or(StoreError::NotFound)?;
    ok(serde_json::to_value(rule).unwrap_or_default())
}

async fn create_proxy_rule(State(st): St, bytes: Bytes) -> ApiResult {
    let rule = st.store.save_proxy_rule_async(None, body(&bytes)?).await?;
    if let Some(sync) = &st.sync {
        sync.wake_push();
    }
    ok(serde_json::to_value(rule).unwrap_or_default())
}

/// A Caddyfile as proxy rules: `{caddyfile, nodes?, priority?, apply?}`.
/// Without `apply` only shows what it would make (and what it cannot carry
/// over); with it, saves them all, or none when one is refused. Neither
/// files (`import <file>`) nor this server's environment (`{$VAR}`) are read.
async fn caddy_import(State(st): St, bytes: Bytes) -> ApiResult {
    #[derive(Deserialize)]
    struct Req {
        caddyfile: String,
        #[serde(default)]
        nodes: Vec<String>,
        #[serde(default)]
        priority: Option<i32>,
        #[serde(default)]
        apply: bool,
    }
    let req: Req = body(&bytes)?;
    if req.caddyfile.len() > 1 << 20 {
        return Err(bad("the Caddyfile is larger than 1 MB"));
    }
    let opts = crate::caddyimport::Options { nodes: req.nodes, priority: req.priority.unwrap_or(100), base_dir: None, env: false };
    let out = crate::caddyimport::import(&req.caddyfile, &opts).map_err(|e| bad(format!("Caddyfile: {e}")))?;
    let mut problems = Vec::new();
    for r in &out.rules {
        match serde_json::from_value::<crate::items::LocalProxyRule>(r.clone()) {
            Ok(mut rule) => {
                if let Err(e) = rule.validate() {
                    problems.push(format!("{}: {}", rule.name, ApiError::from(e).2));
                }
            }
            Err(e) => problems.push(e.to_string()),
        }
    }
    let mut saved = Vec::new();
    if req.apply {
        if !problems.is_empty() {
            return Err(bad(format!("nothing saved: {}", problems.join("; "))));
        }
        for r in &out.rules {
            saved.push(st.store.save_proxy_rule_async(None, r.clone()).await?);
        }
        if let Some(sync) = &st.sync {
            sync.wake_push();
        }
    }
    ok(json!({ "rules": out.rules, "warnings": out.warnings, "problems": problems, "saved": saved }))
}

async fn update_proxy_rule(State(st): St, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    let rule = st.store.save_proxy_rule_async(Some(&id), body(&bytes)?).await?;
    if let Some(sync) = &st.sync {
        sync.wake_push();
    }
    ok(serde_json::to_value(rule).unwrap_or_default())
}

async fn delete_proxy_rule(State(st): St, Path(id): Path<String>) -> ApiResult {
    st.store.delete_proxy_rule_async(&id).await?;
    if let Some(sync) = &st.sync {
        sync.wake_push();
    }
    ok(json!({ "id": id }))
}

async fn create_node(State(st): St, axum::Extension(who): Who, bytes: Bytes) -> ApiResult {
    let mut node: Value = body(&bytes)?;
    if let Some(me) = who.accelerate_node() {
        accelerate_registers(&st, me, &mut node)?;
    }
    ok(serde_json::to_value(st.store.save_node_async(None, node).await?).unwrap_or_default())
}

/// What an accelerate node adds of itself with `--auto-register`
/// (crate::detect::register): its own record, new, as an accelerate node
/// waiting for the probes, with what it detected and nothing an
/// administrator sets.
fn accelerate_registers(st: &ApiState, me: &str, node: &mut Value) -> Result<(), ApiError> {
    const MAY: [&str; 10] = ["name", "dc", "enabled", "auto_registered", "awaiting_probe", "ipv4", "ipv6", "colo", "continents", "role"];
    let refused = |why: &str| ApiError(StatusCode::FORBIDDEN, 9109, format!("an accelerate credential {why}"));
    let obj = node.as_object_mut().ok_or_else(|| bad("the body must be a JSON object"))?;
    if let Some(key) = obj.keys().find(|k| !MAY.contains(&k.as_str())) {
        return Err(refused(&format!("does not set '{key}' of a node")));
    }
    if !obj.get("name").and_then(Value::as_str).is_some_and(|n| n.trim().eq_ignore_ascii_case(me)) {
        return Err(not_its_node(me));
    }
    if obj.get("role").is_some_and(|r| r != "accelerate") {
        return Err(refused("adds only an accelerate node"));
    }
    if obj.get("auto_registered") != Some(&json!(true)) || obj.get("awaiting_probe") != Some(&json!(true)) {
        return Err(refused("adds only a node that registered itself and waits for the probes"));
    }
    if st.store.list_nodes().iter().any(|n| n.name.eq_ignore_ascii_case(me)) {
        return Err(refused("adds its node once: fill in its empty fields instead"));
    }
    obj.insert("name".into(), json!(me));
    obj.insert("role".into(), json!("accelerate"));
    Ok(())
}

/// What an accelerate node fills in of its own record: colo and, on a
/// record it made itself, its addresses, where they are empty.
fn accelerate_fills(st: &ApiState, me: &str, id: &str, patch: &Value) -> Result<(), ApiError> {
    let refused = |why: String| ApiError(StatusCode::FORBIDDEN, 9109, format!("an accelerate credential {why}"));
    let node = st.store.list_nodes().into_iter().find(|n| n.id == id).ok_or(StoreError::NotFound)?;
    if !node.name.eq_ignore_ascii_case(me) {
        return Err(not_its_node(me));
    }
    let obj = patch.as_object().ok_or_else(|| bad("the body must be a JSON object"))?;
    for key in obj.keys() {
        let empty = match key.as_str() {
            "colo" => node.colo.is_none(),
            "ipv4" => node.auto_registered && node.ipv4.is_none(),
            "ipv6" => node.auto_registered && node.ipv6.is_none(),
            _ => return Err(refused(format!("does not set '{key}' of a node"))),
        };
        if !empty {
            return Err(refused(format!("fills in '{key}' only while it is empty")));
        }
    }
    Ok(())
}

async fn get_node(State(st): St, Path(id): Path<String>) -> ApiResult {
    let node = st.store.list_nodes().into_iter().find(|n| n.id == id).ok_or(StoreError::NotFound)?;
    ok(serde_json::to_value(node).unwrap_or_default())
}

async fn update_node(State(st): St, axum::Extension(who): Who, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    let patch: Value = body(&bytes)?;
    if let Some(me) = who.accelerate_node() {
        accelerate_fills(&st, me, &id, &patch)?;
    }
    ok(serde_json::to_value(st.store.save_node_async(Some(&id), patch).await?).unwrap_or_default())
}

async fn delete_node(State(st): St, Path(id): Path<String>) -> ApiResult {
    st.store.delete_node_async(&id).await?;
    ok(json!({ "id": id }))
}

// ------------------------------------------------- vulnerability patches ----
// (the feeds, the rules and how they match: crate::vulnpatch; settings and
// overrides are the administrators', see crate::tenancy::admins_only)

fn vuln_patch_routes() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/vuln_patches", get(get_vuln_patches).patch(patch_vuln_patches))
        .route("/vuln_patches/status", get(vuln_patch_status))
        .route("/vuln_patches/refresh", post(refresh_vuln_patches))
        .route("/vuln_patches/rules", get(list_vuln_patch_rules))
        .route("/vuln_patches/rules/{rule_id}", get(get_vuln_patch_rule).patch(patch_vuln_patch_rule))
}

/// The node that fetches the feeds now: the leader among the online peers.
fn vuln_fetching_node(st: &ApiState) -> String {
    crate::sync::acme_lease::preferred_leader(&st.node(), &st.fleet.online_peers())
}

/// How often each vulnerability patch hit, by CVE, in the security events
/// this node keeps, of the zones `who` may see.
fn vuln_hits(st: &ApiState, who: &Principal) -> HashMap<String, (u64, String)> {
    let zones: Vec<String> = st.store.list_zones().into_iter().filter(|z| crate::tenancy::may_see(who, z.owner.as_deref())).map(|z| z.id).collect();
    st.waf.rule_hits("vuln_patch", &zones)
}

async fn get_vuln_patches(State(st): St) -> ApiResult {
    let (cfg, set) = (st.store.vuln_config(), st.store.vuln_rule_set());
    let mut out = cfg.public();
    out["status"] = set.status.public(&set);
    out["fetching_node"] = json!(vuln_fetching_node(&st));
    ok(out)
}

async fn patch_vuln_patches(State(st): St, bytes: Bytes) -> ApiResult {
    let patch: Value = body(&bytes)?;
    let (cfg, ()) = st.store.update_vuln_config_async(move |cfg| cfg.patch(&patch)).await?;
    ok(cfg.public())
}

async fn vuln_patch_status(State(st): St) -> ApiResult {
    let set = st.store.vuln_rule_set();
    let mut out = set.status.public(&set);
    out["fetching_node"] = json!(vuln_fetching_node(&st));
    ok(out)
}

/// Ask for a fetch now: the node that fetches picks it up within a minute.
async fn refresh_vuln_patches(State(st): St) -> ApiResult {
    let now = crate::edge::stats::now_secs();
    let (cfg, ()) = st
        .store
        .update_vuln_config_async(move |cfg| {
            if !cfg.enabled {
                return Err(StoreError::Invalid("the vulnerability patches are switched off: switch them on first".into()));
            }
            cfg.refresh_requested = now;
            Ok(())
        })
        .await?;
    ok(json!({ "refresh_requested": cfg.public()["refresh_requested"], "fetching_node": vuln_fetching_node(&st) }))
}

/// `?search=` (id, CVE or description), `?cve=`, `?kev=true|false`,
/// `?action=block|log|disabled`, `?hits=true` (only rules that hit),
/// `?on_probation=true|false`, `?page=`, `?per_page=`.
async fn list_vuln_patch_rules(State(st): St, axum::Extension(who): Who, Query(q): Params) -> ApiResult {
    let (cfg, set) = (st.store.vuln_config(), st.store.vuln_rule_set());
    let hits = vuln_hits(&st, &who);
    let now = crate::edge::stats::now_secs();
    let flag = |k: &str| match q.get(k).map(String::as_str) {
        None | Some("") => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(_) => Err(bad(format!("{k} is true or false"))),
    };
    let (kev, with_hits, probation) = (flag("kev")?, flag("hits")?, flag("on_probation")?);
    let action = q.get("action").map(String::as_str).filter(|a| !a.is_empty());
    if action.is_some_and(|a| !["block", "log", "disabled"].contains(&a)) {
        return Err(bad("action is block, log or disabled"));
    }
    let search = q.get("search").map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    let cve = q.get("cve").map(|s| s.trim().to_uppercase()).filter(|s| !s.is_empty());
    if search.as_ref().is_some_and(|s| s.len() > 200) || cve.as_ref().is_some_and(|s| s.len() > 64) {
        return Err(bad("search is at most 200 bytes, cve at most 64"));
    }
    let items = set
        .rules
        .iter()
        .filter(|r| kev.is_none_or(|k| r.kev == k))
        .filter(|r| cve.as_ref().is_none_or(|c| r.cve.contains(c.as_str())))
        .filter(|r| search.as_ref().is_none_or(|s| r.id.to_lowercase().contains(s) || r.cve.to_lowercase().contains(s) || r.description.to_lowercase().contains(s)))
        .filter(|r| with_hits.is_none_or(|h| hits.contains_key(&r.cve) == h))
        .filter(|r| {
            let eff = crate::vulnpatch::effective(r, &cfg, now);
            let now_action = eff.map_or("disabled", |(a, _)| a);
            action.is_none_or(|a| a == now_action) && probation.is_none_or(|p| eff.is_some_and(|(_, on)| on) == p)
        })
        .map(|r| crate::vulnpatch::rule_json(r, &cfg, now, hits.get(&r.cve)))
        .collect();
    paginated(items, &q, 50)
}

async fn get_vuln_patch_rule(State(st): St, axum::Extension(who): Who, Path(rule_id): Path<String>) -> ApiResult {
    let (cfg, set) = (st.store.vuln_config(), st.store.vuln_rule_set());
    let rule = set.rules.iter().find(|r| r.id == rule_id).ok_or(StoreError::NotFound)?;
    let hits = vuln_hits(&st, &who);
    ok(crate::vulnpatch::rule_json(rule, &cfg, crate::edge::stats::now_secs(), hits.get(&rule.cve)))
}

/// `{"enabled": false}` disables a rule, `{"action": "block" | "log"}`
/// gives it an action of its own (at once, probation or not),
/// `{"action": "default"}` takes that back.
async fn patch_vuln_patch_rule(State(st): St, axum::Extension(who): Who, Path(rule_id): Path<String>, bytes: Bytes) -> ApiResult {
    let patch: Value = body(&bytes)?;
    let set = st.store.vuln_rule_set();
    let rule = set.rules.iter().find(|r| r.id == rule_id).ok_or(StoreError::NotFound)?.clone();
    let id = rule_id.clone();
    let (cfg, _) = st.store.update_vuln_config_async(move |cfg| cfg.set_override(&id, &patch)).await?;
    let hits = vuln_hits(&st, &who);
    ok(crate::vulnpatch::rule_json(&rule, &cfg, crate::edge::stats::now_secs(), hits.get(&rule.cve)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tower_service::Service;

    pub(crate) fn make_test_state(dir: &std::path::Path, role: crate::sync::NodeRole) -> Arc<ApiState> {
        let store = Arc::new(Store::open(&dir.join("store.json"), vec![]).unwrap());
        let cache = Arc::new(Cache::new(1 << 20));
        let waf = Arc::new(Waf::new());
        let edge_val = crate::edge::Edge::new(store.clone(), cache.clone(), waf.clone(), vec![]).unwrap();
        let kv = if role.is_accelerate() {
            crate::workers::kv::KvStore::open_ephemeral(store.clock(), "jp".into())
        } else {
            crate::workers::kv::KvStore::open(dir.join("kv"), store.clock(), "au".into()).unwrap()
        };
        let d1 = if role.is_accelerate() {
            crate::workers::db::D1Store::open_ephemeral(store.clock(), "jp".into())
        } else {
            crate::workers::db::D1Store::open(dir.join("d1"), store.clock(), "au".into()).unwrap()
        };
        let limits_of = store.clone();
        kv.set_limits(move || limits_of.worker_limits());
        let limits_of = store.clone();
        d1.set_limits(move || limits_of.worker_limits());
        let _ = edge_val.kv.set(kv);
        let _ = edge_val.d1.set(d1);
        let edge = Arc::new(edge_val);
        let stats = Arc::new(crate::edge::stats::Stats::load(&dir.join("stats.json")));
        let health = Arc::new(crate::geo::Health::default());
        let fleet = Arc::new(crate::fleet::Fleet::default());
        let limits = Arc::new(crate::limits::Limits::load(&dir.join("limits.json")));
        let gfw = Arc::new(crate::gfw::GfwMonitor::default());
        let updater = Arc::new(crate::release::Updater::new(dir, None));
        let releases = Arc::new(crate::release::Releases::new(updater.clone(), !role.is_accelerate()));
        let accounts = Arc::new(Accounts::open(dir.join("accounts.json"), None));
        let info = Arc::new(crate::node::NodeInfo {
            started: std::time::Instant::now(),
            started_at: "2026-01-01T00:00:00Z".into(),
            listeners: vec![],
            cache: cache.clone(),
            limits: limits.clone(),
            gfw,
            updater,
            front: None,
            detected: Arc::default(),
        });
        let auto_update =
            crate::autoupdate::AutoUpdater::new(store.clone(), fleet.clone(), releases.clone(), Arc::new(crate::autoupdate::EdgeHttp { edge: edge.clone() }), dir);
        let zone_check = Arc::new(crate::zonecheck::ZoneCheck::new(store.clone(), Arc::new(crate::zonecheck::tests::Told::default())));
        Arc::new(ApiState {
            zone_check,
            reports: Arc::new(crate::reports::Reports::new(stats.clone(), waf.clone(), fleet.clone(), edge.rtt.clone(), edge.page_shield.clone(), || "au".to_string())),
            store,
            token: "test-token".into(),
            cache,
            waf,
            stats,
            cname_base: None,
            panel_host: None,
            health,
            fleet,
            limits,
            edge_ips: vec![],
            node_name: Some("au".into()),
            started_at: "2026-01-01T00:00:00Z".into(),
            auto_update,
            releases,
            accounts,
            info,
            password_checks: tokio::sync::Semaphore::new(4),
            mail: None,
            outbound: None,
            role,
            sync: None,
            providers: vec![edge.kv.get().unwrap().clone(), edge.d1.get().unwrap().clone()],
            edge,
            views: Default::default(),
        })
    }

    async fn call(app: &mut Router, method: &str, uri: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
        let req = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", "Bearer test-token")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        let resp = app.call(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
        (status, bytes)
    }

    #[tokio::test]
    async fn a_purge_says_what_it_took_on_every_node_as_they_tell_it() {
        use crate::edge::cache::Entry;
        let dir = std::env::temp_dir().join(format!("fucf-api-purge-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let zone = st.store.create_zone("example.com").unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let entry = |url: &str| Entry {
            status: StatusCode::OK,
            headers: axum::http::HeaderMap::new(),
            body: Bytes::from_static(b"x"),
            stored: std::time::Instant::now(),
            ttl: std::time::Duration::from_secs(600),
            zone_id: zone.id.clone(),
            url: url.into(),
            piece: None,
        };
        st.cache.put("https|example.com/a.css|ae=".into(), entry("example.com/a.css"));
        st.cache.put("https|example.com/b.css|ae=".into(), entry("example.com/b.css"));
        // two other nodes: eu has applied it (as its status tells), us not yet
        let version = st.store.version();
        for node in ["eu", "us"] {
            st.fleet.seen(node, &version, "b");
        }
        let base = format!("/client/v4/zones/{}/purge_cache", zone.id);
        let (sc, b) = call(&mut app, "POST", &base, json!({ "purge_everything": true }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = json_of(&b)["result"].clone();
        let id = r["purge_id"].as_str().unwrap().to_string();
        assert_eq!(r["purged"], json!(2));
        assert_eq!(st.cache.purged(&id), Some(2), "noted here, so the node does not apply it twice");
        st.fleet.set_status("eu", json!({ "purges": [{ "id": id, "objects": 5, "at": 1 }] }));
        st.fleet.set_status("us", json!({ "purges": [{ "id": "another", "objects": 9, "at": 1 }] }));

        let (sc, b) = call(&mut app, "GET", &format!("{base}/{id}"), vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let p = json_of(&b)["result"].clone();
        assert_eq!((p["objects"].clone(), p["applied"].clone(), p["waiting"].clone()), (json!(7), json!(2), json!(1)), "{p}");
        let us = p["nodes"].as_array().unwrap().iter().find(|n| n["node"] == "us").unwrap().clone();
        assert_eq!((us["online"].clone(), us["purged"].clone()), (json!(true), Value::Null));
        // a purge of another zone, or none at all, is not found here
        let other = st.store.create_zone("example.net").unwrap();
        let (sc, _) = call(&mut app, "GET", &format!("/client/v4/zones/{}/purge_cache/{id}", other.id), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _) = call(&mut app, "GET", &format!("{base}/nothing"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn system_settings_are_for_administrators_and_a_typo_in_the_name_servers_is_refused() {
        let dir = std::env::temp_dir().join(format!("fucf-api-sysset-{}", uuid::Uuid::new_v4().simple()));
        let mut st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        // a node started without a name works it out from the configuration (as nodes usually are)
        Arc::get_mut(&mut st).unwrap().node_name = None;
        st.accounts.create_user("editor@example.com", Role::Editor, Some("strong-pass-123"), "editor@example.com", &Client::default()).unwrap();
        let editor = match st.accounts.login("editor@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let zone = st.store.create_zone("example.com").unwrap();
        let launch = zone.name_servers.clone();
        st.store.save_node(None, json!({ "name": "au", "ipv4": "192.0.2.1" })).unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        const URI: &str = "/client/v4/system/settings";

        let (sc, b) = call(&mut app, "GET", URI, vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["brand"].clone(), r["name_servers_from"].clone()), (json!("fucloudflare"), json!("launch")));
        assert_eq!(r["launch_name_servers"], json!(launch));
        assert_eq!(r["zones"]["differ"], json!(0));

        // not for anybody else, not even to read
        for (method, body) in [("GET", ""), ("PATCH", r#"{"brand": "x"}"#)] {
            let (sc, _, _) = call_raw(&mut app, method, URI, vec![("authorization", &editor), ("content-type", "application/json")], body.as_bytes().to_vec()).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "{method}");
        }
        let (sc, _, _) = call_raw(&mut app, "POST", "/client/v4/system/settings/apply_name_servers", vec![("authorization", &editor)], vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);

        // a name in a zone with nothing to answer it, a node that is not there, a brand with markup: refused, nothing changes
        for bad in [
            json!({ "name_servers": ["ns9.example.com"] }),
            json!({ "name_servers": [{ "host": "ns1.example.com", "node": "eu" }] }),
            json!({ "name_servers": [] }),
            json!({ "brand": "<script>" }),
            json!({ "brand": "ok", "name_servers": ["ns1"] }),
        ] {
            let (sc, b) = call(&mut app, "PATCH", URI, bad.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }
        assert!(st.store.with_data(|d| d.deployment.is_none()), "a refused change writes nothing");

        let body = json!({ "brand": "My Edge", "name_servers": [{ "host": "NS1.example.com", "node": "au" }, "ns2.example.org"], "apply_to_zones": true });
        let (sc, b) = call(&mut app, "PATCH", URI, body.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["zones_changed"].clone(), r["name_servers_from"].clone()), (json!(1), json!("settings")));
        assert_eq!(r["name_servers"][0]["resolves"], json!("node"));
        assert_eq!(r["name_servers"][0]["ipv4"], json!(["192.0.2.1"]));
        assert_eq!(r["name_servers"][1]["resolves"], json!("outside"));
        assert_eq!(st.store.get_zone(&zone.id).unwrap().name_servers, ["ns1.example.com", "ns2.example.org"]);

        // shown where the panel looks: the node's own page, and the sign-in page before anybody signs in
        let (_, b) = call(&mut app, "GET", "/client/v4/system", vec![]).await;
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["brand"].clone(), r["name_servers"].clone()), (json!("My Edge"), json!(["ns1.example.com", "ns2.example.org"])));
        let (_, _, b) = call_raw(&mut app, "GET", "/client/v4/auth/status", vec![], vec![]).await;
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["brand"].clone(), r["oauth"].clone()), (json!("My Edge"), json!({ "enabled": false, "host": "" })));

        // a brand alone leaves the name servers; nothing more to apply
        let (sc, _) = call(&mut app, "PATCH", URI, br#"{"brand": ""}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(st.store.name_servers(), ["ns1.example.com", "ns2.example.org"]);
        let (_, b) = call(&mut app, "POST", "/client/v4/system/settings/apply_name_servers", vec![]).await;
        assert_eq!(json_of(&b)["result"]["zones_changed"], json!(0));
        // the check before a sign-in: on until told otherwise, kept beside the rest, and said so where the page looks
        let (sc, _) = call(&mut app, "PATCH", URI, br#"{"sign_in_check": false}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        for value in ["off", "on"] {
            let (sc, b) = call(&mut app, "PATCH", URI, json!({ "sign_in_check": value }).to_string().into_bytes()).await;
            let r = json_of(&b)["result"].clone();
            assert_eq!((sc, r["sign_in_check"].clone(), r["name_servers_from"].clone()), (StatusCode::OK, json!(value), json!("settings")));
            assert_eq!(st.store.with_data(|d| d.deployment.as_ref().unwrap().sign_in_check_off), value == "off");
        }
        // back to the launch parameters
        let (_, b) = call(&mut app, "PATCH", URI, br#"{"name_servers": null}"#.to_vec()).await;
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["brand"].clone(), r["name_servers_from"].clone(), r["zones"]["differ"].clone()), (json!("fucloudflare"), json!("launch"), json!(1)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_sign_in_page_names_the_host_of_the_single_sign_on_only() {
        let cfg = |issuer: &str| crate::auth::OAuthConfig { enabled: true, issuer_url: issuer.into(), client_id: "c".into(), ..Default::default() };
        assert_eq!(oauth_sign_in(&cfg("https://auth.example.com/realms/x")), json!({ "enabled": true, "host": "auth.example.com" }));
        assert_eq!(oauth_sign_in(&cfg("https://u:p@auth.example.com:8443")), json!({ "enabled": true, "host": "auth.example.com" }));
        assert_eq!(oauth_sign_in(&cfg("https://[2001:db8::1]:8443/")), json!({ "enabled": true, "host": "[2001:db8::1]" }));
        assert_eq!(oauth_sign_in(&crate::auth::OAuthConfig { enabled: false, ..cfg("https://auth.example.com") }), json!({ "enabled": false, "host": "" }));
    }

    #[tokio::test]
    async fn leaked_credential_checks_change_through_the_api_per_zone_and_need_the_firewall_permission() {
        let dir = std::env::temp_dir().join(format!("fucf-api-lcc-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.accounts.create_user("viewer@example.com", Role::Viewer, Some("strong-pass-123"), "viewer@example.com", &Client::default()).unwrap();
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let (admin, viewer) = (session("admin@example.com"), session("viewer@example.com"));
        let zone = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.net").unwrap();
        let z = zone.id.clone();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let base = format!("/client/v4/zones/{z}/leaked-credential-checks");

        let (sc, b) = call(&mut app, "GET", &base, vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["enabled"].clone(), r["table_entries"].clone()), (json!(false), Value::Null), "off, and no table on this node");
        assert_eq!(r["password_fields"], json!(["password", "pass", "passwd"]));

        // Cloudflare's body, then fucf's fields; a trailing slash is the same path
        let (sc, b) = call(&mut app, "POST", &base, br#"{"enabled": true}"#.to_vec()).await;
        assert_eq!((sc, json_of(&b)["result"]["enabled"].clone()), (StatusCode::OK, json!(true)));
        let (sc, b) = call(&mut app, "PATCH", &format!("{base}/"), br#"{"paths": ["/login", "/api/auth/*"], "username_fields": ["account"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let kept = st.store.get_zone(&z).unwrap().settings.leaked_credential_checks;
        assert!(kept.enabled, "kept as a zone setting");
        assert_eq!((kept.paths.len(), kept.username_fields.clone()), (2, vec!["account".to_string()]));
        assert!(!st.store.get_zone(&other.id).unwrap().settings.leaked_credential_checks.enabled, "the other zone is untouched");
        for bad in [&br#"{"enabled": "on"}"#[..], br#"{"paths": ["login"]}"#, br#"{"password_fields": []}"#, br#"{"detections": []}"#, br#"[]"#, b"not json"] {
            let (sc, _) = call(&mut app, "POST", &base, bad.to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(st.store.get_zone(&z).unwrap().settings.leaked_credential_checks, kept, "a refused change changes nothing");
        let (sc, _) = call(&mut app, "GET", "/client/v4/zones/0123456789abcdef0123456789abcdef/leaked-credential-checks", vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // the size of this node's table, never its entries
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("leaked.txt");
        std::fs::write(&path, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8\n").unwrap();
        st.edge.leaked_passwords.set(crate::edge::credcheck::LeakedPasswords::open(&path).unwrap()).unwrap();
        let (_, b) = call(&mut app, "GET", &base, vec![]).await;
        assert_eq!(json_of(&b)["result"]["table_entries"], 1);
        assert!(!String::from_utf8_lossy(&b).to_ascii_uppercase().contains("5BAA61E4"));

        // panel roles: a viewer reads, does not write
        give(&st, &z, "viewer@example.com").await;
        let h = vec![("authorization", viewer.as_str()), ("content-type", "application/json")];
        let (sc, _, _) = call_raw(&mut app, "GET", &base, h.clone(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "POST", &base, h, br#"{"enabled": false}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);

        // tokens: Firewall Services, as Cloudflare's Zone WAF; zone settings will not do; one zone is not another
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let h = vec![("authorization", admin.as_str()), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", h, spec.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let zone_settings = token("Zone Settings Read").await;
        let read = token("Firewall Services Read").await;
        let write = token("Firewall Services Write").await;
        let mut as_token = async |bearer: &str, method: &str, path: &str, body: Vec<u8>| {
            call_raw(&mut app, method, path, vec![("authorization", bearer), ("content-type", "application/json")], body).await.0
        };
        assert_eq!(as_token(&zone_settings, "GET", &base, vec![]).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&read, "GET", &base, vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "POST", &base, br#"{"enabled": false}"#.to_vec()).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&write, "GET", &format!("/client/v4/zones/{}/leaked-credential-checks", other.id), vec![]).await, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(as_token(&write, "POST", &base, br#"{"enabled": false}"#.to_vec()).await, StatusCode::OK);
        assert!(!st.store.get_zone(&z).unwrap().settings.leaked_credential_checks.enabled);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn managed_transforms_change_through_cloudflares_endpoint_per_zone_and_need_the_transform_rules_permission() {
        let dir = std::env::temp_dir().join(format!("fucf-api-mh-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.accounts.create_user("viewer@example.com", Role::Viewer, Some("strong-pass-123"), "viewer@example.com", &Client::default()).unwrap();
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let (admin, viewer) = (session("admin@example.com"), session("viewer@example.com"));
        let zone = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.net").unwrap();
        let z = zone.id.clone();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let base = format!("/client/v4/zones/{z}/managed_headers");
        let enabled = |st: &ApiState, id: &str| st.store.get_zone(id).unwrap().settings.managed_headers;

        let (sc, b) = call(&mut app, "GET", &base, vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["managed_request_headers"].as_array().unwrap().len(), r["managed_response_headers"].as_array().unwrap().len()), (4, 2));
        assert!(r["managed_request_headers"].as_array().unwrap().iter().all(|t| t["enabled"] == false), "all off at first");

        let body = json!({
            "managed_request_headers": [{"id": "add_true_client_ip_headers", "enabled": true}, {"id": "add_visitor_location_headers", "enabled": true}],
            "managed_response_headers": [{"id": "remove_x-powered-by_header", "enabled": true}],
        });
        let (sc, b) = call(&mut app, "PATCH", &base, body.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = json_of(&b)["result"].clone();
        let remove_ip = r["managed_request_headers"].as_array().unwrap().iter().find(|t| t["id"] == "remove_visitor_ip_headers").unwrap().clone();
        assert_eq!((remove_ip["enabled"].clone(), remove_ip["has_conflict"].clone()), (json!(false), json!(true)));
        let kept = enabled(&st, &z);
        assert_eq!(kept, vec!["add_true_client_ip_headers", "add_visitor_location_headers", "remove_x-powered-by_header"], "kept as a zone setting");
        assert!(enabled(&st, &other.id).is_empty(), "the other zone is untouched");
        // a later PATCH names one; the others stay
        let (sc, _) = call(&mut app, "PATCH", &base, br#"{"managed_response_headers": [{"id": "add_security_headers", "enabled": true}]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let kept = enabled(&st, &z);
        assert_eq!(kept.len(), 4);

        for bad in [
            &br#"{"managed_request_headers": [{"id": "remove_visitor_ip_headers", "enabled": true}]}"#[..],
            br#"{"managed_request_headers": [{"id": "add_bot_protection_headers", "enabled": true}]}"#,
            br#"{"managed_response_headers": [{"id": "add_true_client_ip_headers", "enabled": true}]}"#,
            br#"{"managed_request_headers": [{"id": "add_true_client_ip_headers", "enabled": "false"}]}"#,
            br#"{"enabled": true}"#,
            br#"[]"#,
            b"not json",
        ] {
            let (sc, _) = call(&mut app, "PATCH", &base, bad.to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(bad));
        }
        // the generic settings path goes through the same validation
        for bad in [json!(["add_true_client_ip_headers", "remove_visitor_ip_headers"]), json!(["nope"]), json!("add_security_headers"), json!(["add_security_headers", "add_security_headers"])] {
            let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/zones/{z}/settings/managed_headers"), json!({ "value": bad }).to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}");
        }
        assert_eq!(enabled(&st, &z), kept, "a refused change changes nothing");
        let (sc, _) = call(&mut app, "GET", "/client/v4/zones/0123456789abcdef0123456789abcdef/managed_headers", vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _) = call(&mut app, "DELETE", "/client/v4/zones/0123456789abcdef0123456789abcdef/managed_headers", vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // panel roles: a viewer reads, does not write
        give(&st, &z, "viewer@example.com").await;
        let h = vec![("authorization", viewer.as_str()), ("content-type", "application/json")];
        let (sc, _, _) = call_raw(&mut app, "GET", &base, h.clone(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "DELETE", &base, h, vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        assert_eq!(enabled(&st, &z), kept);

        // tokens: Transform Rules, as for the transform rules; zone settings read will not do; one zone is not another
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let h = vec![("authorization", admin.as_str()), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", h, spec.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let zone_settings = token("Zone Settings Read").await;
        let read = token("Transform Rules Read").await;
        let write = token("Transform Rules Write").await;
        let mut as_token = async |bearer: &str, method: &str, path: &str, body: Vec<u8>| {
            call_raw(&mut app, method, path, vec![("authorization", bearer), ("content-type", "application/json")], body).await.0
        };
        let off = br#"{"managed_response_headers": [{"id": "add_security_headers", "enabled": false}]}"#.to_vec();
        assert_eq!(as_token(&zone_settings, "GET", &base, vec![]).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&read, "GET", &base, vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "PATCH", &base, off.clone()).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&read, "DELETE", &base, vec![]).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&write, "GET", &format!("/client/v4/zones/{}/managed_headers", other.id), vec![]).await, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(as_token(&write, "PATCH", &base, off).await, StatusCode::OK);
        assert!(!enabled(&st, &z).contains(&"add_security_headers".to_string()));
        assert_eq!(as_token(&write, "DELETE", &base, vec![]).await, StatusCode::OK);
        assert!(enabled(&st, &z).is_empty(), "DELETE turns every one off");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn cache_reserve_is_a_zone_setting_off_by_default_also_at_cloudflares_path_and_needs_zone_settings_write() {
        let dir = std::env::temp_dir().join(format!("fucf-api-cr-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let admin = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let zone = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.net").unwrap();
        let z = zone.id.clone();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let base = format!("/client/v4/zones/{z}/cache/cache_reserve");
        let value = |st: &ApiState, id: &str| st.store.get_zone(id).unwrap().settings.cache_reserve;

        let (sc, b) = call(&mut app, "GET", &base, vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["id"].clone(), r["value"].clone(), r["editable"].clone()), (json!("cache_reserve"), json!("off"), json!(true)));
        let (sc, b) = call(&mut app, "PATCH", &base, br#"{"value": "on"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["value"], "on");
        assert_eq!((value(&st, &z).as_str(), value(&st, &other.id).as_str()), ("on", "off"), "the other zone is untouched");
        let (sc, b) = call(&mut app, "GET", &format!("/client/v4/zones/{z}/settings/cache_reserve"), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["value"].clone()), (StatusCode::OK, json!("on")), "the same setting at the generic path");

        for bad in [&br#"{"value": true}"#[..], br#"{"value": "ON"}"#, br#"{"value": "yes"}"#, br#"{"value": ""}"#, br#"{"value": null}"#, br#"{}"#, b"not json"] {
            let (sc, _) = call(&mut app, "PATCH", &base, bad.to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(bad));
        }
        let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/zones/{z}/settings/cache_reserve"), br#"{"value": "maybe"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "the generic path checks it too");
        assert_eq!(value(&st, &z), "on", "a refused change changes nothing");
        for method in ["GET", "PATCH"] {
            let (sc, _) = call(&mut app, method, "/client/v4/zones/0123456789abcdef0123456789abcdef/cache/cache_reserve", br#"{"value": "off"}"#.to_vec()).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method}");
        }

        // tokens: Zone Settings, as for every zone setting; one zone is not another
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let h = vec![("authorization", admin.as_str()), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", h, spec.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let purge = token("Cache Purge").await;
        let read = token("Zone Settings Read").await;
        let write = token("Zone Settings Write").await;
        let mut as_token = async |bearer: &str, method: &str, path: &str, body: Vec<u8>| {
            call_raw(&mut app, method, path, vec![("authorization", bearer), ("content-type", "application/json")], body).await.0
        };
        let off = br#"{"value": "off"}"#.to_vec();
        assert_eq!(as_token(&purge, "GET", &base, vec![]).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&read, "GET", &base, vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "PATCH", &base, off.clone()).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&write, "GET", &format!("/client/v4/zones/{}/cache/cache_reserve", other.id), vec![]).await, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(as_token(&write, "PATCH", &base, off).await, StatusCode::OK);
        assert_eq!(value(&st, &z), "off");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ai_crawler_control_changes_through_bot_management_in_one_write_and_needs_the_zone_settings_permission() {
        let dir = std::env::temp_dir().join(format!("fucf-api-ai-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.accounts.create_user("viewer@example.com", Role::Viewer, Some("strong-pass-123"), "viewer@example.com", &Client::default()).unwrap();
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let (admin, viewer) = (session("admin@example.com"), session("viewer@example.com"));
        let zone = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.net").unwrap();
        let z = zone.id.clone();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let base = format!("/client/v4/zones/{z}/bot_management");
        let now = |st: &ApiState, id: &str| {
            let s = st.store.get_zone(id).unwrap().settings;
            (s.ai_bots_protection, s.ai_bots_scope, s.is_robots_txt_managed)
        };

        let (sc, b) = call(&mut app, "GET", &base, vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json_of(&b)["result"], json!({ "ai_bots_protection": "disabled", "is_robots_txt_managed": false, "ai_bots_scope": "all", "fight_mode": true, "bot_fight_mode": "low" }));
        let (sc, b) = call(&mut app, "PUT", &base, br#"{"ai_bots_protection": "block", "is_robots_txt_managed": true, "fight_mode": null}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["ai_bots_protection"], "block");
        assert_eq!(now(&st, &z), ("block".into(), "all".into(), true));
        assert_eq!(now(&st, &other.id), ("disabled".into(), "all".into(), false), "the other zone is untouched");
        // a later PATCH names one field; the others stay
        let (sc, _) = call(&mut app, "PATCH", &base, br#"{"ai_bots_scope": "training"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(now(&st, &z), ("block".into(), "training".into(), true));
        let (sc, b) = call(&mut app, "PATCH", &base, b"{}".to_vec()).await;
        assert_eq!((sc, json_of(&b)["result"]["ai_bots_scope"].clone()), (StatusCode::OK, json!("training")));

        // one bad field refuses the whole body, the good ones with it
        for bad in [
            &br#"{"ai_bots_protection": "disabled", "ai_bots_scope": "search"}"#[..],
            br#"{"ai_bots_protection": "only_on_ad_pages"}"#,
            br#"{"is_robots_txt_managed": false, "fight_mode": "yes"}"#,
            br#"{"bot_fight_mode": "max"}"#,
            br#"{"is_robots_txt_managed": "yes"}"#,
            br#"{"ai_bots_protection": null, "enable_js": false}"#,
            br#"[]"#,
            b"not json",
        ] {
            let (sc, _) = call(&mut app, "PUT", &base, bad.to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(now(&st, &z), ("block".into(), "training".into(), true), "a refused change changes nothing");
        // the generic settings path checks the same values
        for (name, bad) in [("ai_bots_protection", json!("on")), ("ai_bots_scope", json!(["training"])), ("is_robots_txt_managed", json!(1))] {
            let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/zones/{z}/settings/{name}"), json!({ "value": bad }).to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{name} = {bad}");
        }
        let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/zones/{z}/settings/is_robots_txt_managed"), br#"{"value": "off"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(!now(&st, &z).2);

        // Cloudflare's fight_mode is bot fight mode: off, back on at the mode it had
        let mode = |st: &ApiState| st.store.get_zone(&z).unwrap().settings.bot_fight_mode;
        for (body, expected) in [(r#"{"fight_mode": false}"#, "off"), (r#"{"fight_mode": true}"#, "low"), (r#"{"bot_fight_mode": "high"}"#, "high"), (r#"{"fight_mode": true}"#, "high")] {
            let (sc, b) = call(&mut app, "PATCH", &base, body.as_bytes().to_vec()).await;
            assert_eq!((sc, mode(&st)), (StatusCode::OK, expected.to_string()), "{body}");
            assert_eq!(json_of(&b)["result"]["fight_mode"], json!(expected != "off"), "{body}");
        }

        let (sc, b) = call(&mut app, "GET", &format!("{base}/ai_crawlers"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let list = json_of(&b)["result"].as_array().unwrap().clone();
        assert_eq!(list.len(), crate::edge::aibots::AI_CRAWLERS.len());
        assert!(list.iter().any(|c| c["token"] == "GPTBot" && c["purpose"] == "training"));
        for path in ["/client/v4/zones/0123456789abcdef0123456789abcdef/bot_management", "/client/v4/zones/0123456789abcdef0123456789abcdef/bot_management/ai_crawlers"] {
            let (sc, _) = call(&mut app, "GET", path, vec![]).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{path}");
        }
        let (sc, _) = call(&mut app, "PUT", "/client/v4/zones/0123456789abcdef0123456789abcdef/bot_management", br#"{"ai_bots_protection": "block"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // panel roles: a viewer reads, does not write
        give(&st, &z, "viewer@example.com").await;
        let h = vec![("authorization", viewer.as_str()), ("content-type", "application/json")];
        let (sc, _, _) = call_raw(&mut app, "GET", &base, h.clone(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "PUT", &base, h, br#"{"ai_bots_protection": "disabled"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        assert_eq!(now(&st, &z).0, "block");

        // tokens: Zone Settings, as for the settings themselves; one zone is not another
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let h = vec![("authorization", admin.as_str()), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", h, spec.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let firewall = token("Firewall Services Write").await;
        let read = token("Zone Settings Read").await;
        let write = token("Zone Settings Write").await;
        let mut as_token = async |bearer: &str, method: &str, path: &str, body: Vec<u8>| {
            call_raw(&mut app, method, path, vec![("authorization", bearer), ("content-type", "application/json")], body).await.0
        };
        let off = br#"{"ai_bots_protection": "disabled"}"#.to_vec();
        assert_eq!(as_token(&firewall, "GET", &base, vec![]).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&read, "GET", &base, vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "GET", &format!("{base}/ai_crawlers"), vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "PUT", &base, off.clone()).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&write, "GET", &format!("/client/v4/zones/{}/bot_management", other.id), vec![]).await, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(as_token(&write, "PUT", &base, off).await, StatusCode::OK);
        assert_eq!(now(&st, &z).0, "disabled");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn page_shield_settings_change_through_the_api_and_its_scripts_are_listed_per_zone() {
        let dir = std::env::temp_dir().join(format!("fucf-api-ps-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let zone = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.net").unwrap();
        let mut app = router(st.clone());
        let base = format!("/client/v4/zones/{}/page_shield", zone.id);
        let json = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();

        let (sc, b) = call(&mut app, "GET", &base, vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json(&b)["result"]["enabled"], false);
        assert_eq!(json(&b)["result"]["header"], "content-security-policy-report-only");

        let (sc, b) = call(&mut app, "PATCH", &base, br#"{"enabled": true, "alerts": true, "use_cloudflare_reporting_endpoint": true}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!((json(&b)["result"]["enabled"].clone(), json(&b)["result"]["alerts"].clone()), (json!(true), json!(true)));
        assert!(st.store.get_zone(&zone.id).unwrap().settings.page_shield.enabled, "kept as a zone setting");
        for bad in [&br#"{"mode": "block"}"#[..], br#"{"policy": "script-src 'self'; report-uri /x"}"#, br#"{"surprise": 1}"#, br#"[]"#] {
            let (sc, _) = call(&mut app, "PATCH", &base, bad.to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(bad));
        }
        assert!(st.store.get_zone(&zone.id).unwrap().settings.page_shield.alerts, "a refused change changes nothing");

        let now = 1_800_000_000;
        st.edge.page_shield.record_at(&zone.id, "https://cdn.example.net/a.js", now);
        st.edge.page_shield.record_at(&zone.id, "https://cdn.example.net/a.js", now + 5);
        st.edge.page_shield.record_at(&zone.id, "https://static.example.com/b.js", now + 1);
        st.edge.page_shield.record_at(&other.id, "https://cdn.example.net/other.js", now);
        let (sc, b) = call(&mut app, "GET", &format!("{base}/scripts?per_page=1"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let page = json(&b);
        assert_eq!(page["result_info"]["total_count"], 2, "only this zone's");
        let first = &page["result"][0];
        assert_eq!((first["url"].as_str(), first["count"].as_u64()), (Some("https://cdn.example.net/a.js"), Some(2)), "the latest seen first");
        let id = first["id"].as_str().unwrap().to_string();
        let (sc, b) = call(&mut app, "GET", &format!("{base}/scripts/{id}"), vec![]).await;
        assert_eq!((sc, json(&b)["result"]["url"].clone()), (StatusCode::OK, json!("https://cdn.example.net/a.js")));
        let (sc, _) = call(&mut app, "GET", &format!("/client/v4/zones/{}/page_shield/scripts/{id}", other.id), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "an id of one zone opens nothing in another");
        let (sc, _) = call(&mut app, "GET", &format!("{base}/scripts?sort=url"), vec![]).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, _) = call(&mut app, "GET", "/client/v4/zones/0123456789abcdef0123456789abcdef/page_shield/scripts", vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn web_analytics_is_turned_on_through_the_api_and_its_summary_is_per_zone_owner_and_token() {
        use crate::edge::webanalytics::{date, day_of, Beacon};
        let dir = std::env::temp_dir().join(format!("fucf-api-wa-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        for (email, role) in [("admin@example.com", Role::Admin), ("alice@example.com", Role::Editor), ("bob@example.com", Role::Editor)] {
            st.accounts.create_user(email, role, Some("strong-pass-123"), email, &Client::default()).unwrap();
        }
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let zone = st.store.create_zone("example.com").unwrap().id;
        let other = st.store.create_zone("example.net").unwrap().id;
        give(&st, &zone, "alice@example.com").await;
        let (admin, alice, bob) = (session("admin@example.com"), session("alice@example.com"), session("bob@example.com"));
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let mut ask = async |bearer: &str, method: &str, path: &str, body: &[u8]| {
            let (sc, _, b) = call_raw(&mut app, method, &format!("/client/v4{path}"), vec![("authorization", bearer), ("content-type", "application/json")], body.to_vec()).await;
            (sc, b)
        };
        let base = format!("/zones/{zone}/web_analytics");

        let (sc, b) = ask(&alice, "GET", &base, b"").await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json_of(&b)["result"]["value"], "off", "off by default");
        assert_eq!(json_of(&b)["result"]["endpoint"], "/cdn-cgi/rum");
        let (sc, b) = ask(&alice, "PATCH", &base, br#"{"value": "on"}"#).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["value"], "on");
        assert_eq!(st.store.get_zone(&zone).unwrap().settings.web_analytics, "on", "kept as a zone setting");
        assert_eq!(st.store.get_zone(&other).unwrap().settings.web_analytics, "off", "the other zone is untouched");
        for bad in [&br#"{"value": true}"#[..], br#"{"value": "ON"}"#, br#"{"enabled": true}"#, br#"{}"#, b"[]", b"not json"] {
            let (sc, _) = ask(&alice, "PATCH", &base, bad).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(bad));
        }
        let (sc, _) = ask(&alice, "PATCH", &format!("/zones/{zone}/settings/web_analytics"), br#"{"value": "maybe"}"#).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "the generic path checks it too");
        assert_eq!(st.store.get_zone(&zone).unwrap().settings.web_analytics, "on", "a refused change changes nothing");

        // what the fleet counted, as it reached this node
        let now = crate::edge::stats::now_secs();
        let view = |path: &str| Beacon { path: path.into(), referrer: "search.example.net".into(), load_ms: Some(300) };
        st.edge.web_analytics.record_at(&zone, &view("/"), "desktop", "JP", now);
        st.edge.web_analytics.record_at(&zone, &view("/a"), "mobile", "JP", now);
        st.edge.web_analytics.record_at(&other, &view("/elsewhere"), "desktop", "DE", now);
        let (sc, b) = ask(&alice, "GET", &format!("{base}/summary"), b"").await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let s = json_of(&b)["result"].clone();
        assert_eq!((s["views"].clone(), s["until"].clone()), (json!(2), json!(date(day_of(now)))), "only this zone's");
        assert_eq!(s["days"].as_array().unwrap().len(), 7);
        assert_eq!(s["referrers"]["top"][0], json!({ "value": "search.example.net", "views": 2 }));
        let one_day = date(day_of(now));
        let (sc, b) = ask(&alice, "GET", &format!("{base}/summary?since={one_day}&until={one_day}&limit=1"), b"").await;
        assert_eq!((sc, json_of(&b)["result"]["paths"]["other"].clone()), (StatusCode::OK, json!(1)));
        for bad in ["since=yesterday", "until=2027-02-30", "limit=0", "zone=x", "since=2020-01-01&until=2027-01-01"] {
            let (sc, _) = ask(&alice, "GET", &format!("{base}/summary?{bad}"), b"").await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}");
        }

        // another user sees neither the zone nor its counts; an unknown zone is not there
        for (method, path) in [("GET", base.clone()), ("PATCH", base.clone()), ("GET", format!("{base}/summary"))] {
            let (sc, _) = ask(&bob, method, &path, br#"{"value": "off"}"#).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }
        let (sc, _) = ask(&admin, "GET", "/zones/0123456789abcdef0123456789abcdef/web_analytics/summary", b"").await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // tokens: Web Analytics Read reads, Write turns it off; Analytics Read is not enough; one zone is not another
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{zone}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let (sc, b) = ask(&admin, "POST", "/user/tokens", spec.to_string().as_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let analytics = token("Analytics Read").await;
        let read = token("Web Analytics Read").await;
        let write = token("Web Analytics Write").await;
        let off = br#"{"value": "off"}"#;
        assert_eq!(ask(&analytics, "GET", &format!("{base}/summary"), b"").await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&read, "GET", &format!("{base}/summary"), b"").await.0, StatusCode::OK);
        assert_eq!(ask(&read, "GET", &base, b"").await.0, StatusCode::OK);
        assert_eq!(ask(&read, "PATCH", &base, off).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&write, "GET", &format!("/zones/{other}/web_analytics/summary"), b"").await.0, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(ask(&write, "PATCH", &base, off).await.0, StatusCode::OK);
        assert_eq!(st.store.get_zone(&zone).unwrap().settings.web_analytics, "off");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn kv_d1_and_scheduled_http_api_routes() {
        let dir = std::env::temp_dir().join(format!("fucf-api-m2-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st);

        // 1. KV namespace + CRUD routes
        let (sc, b) = call(&mut app, "POST", "/client/v4/kv/namespaces", br#"{"title":"sessions"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let ns_id = serde_json::from_slice::<Value>(&b).unwrap()["result"]["id"].as_str().unwrap().to_string();

        let (sc, _) = call(&mut app, "PUT", &format!("/client/v4/kv/namespaces/{ns_id}/values/k1?expiration_ttl=120"), b"hello-kv".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);

        let (sc, b) = call(&mut app, "GET", &format!("/client/v4/kv/namespaces/{ns_id}/values/k1"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(b, b"hello-kv");

        let (sc, b) = call(&mut app, "GET", &format!("/client/v4/kv/namespaces/{ns_id}/keys?prefix=k"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["result"]["keys"].as_array().unwrap().len(), 1);

        let (sc, _) = call(&mut app, "DELETE", &format!("/client/v4/kv/namespaces/{ns_id}/values/k1"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app, "GET", &format!("/client/v4/kv/namespaces/{ns_id}/values/k1"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // 2. D1 database + query/raw routes
        let (sc, b) = call(&mut app, "POST", "/client/v4/d1/database", br#"{"name":"appdb"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let db_id = serde_json::from_slice::<Value>(&b).unwrap()["result"]["id"].as_str().unwrap().to_string();

        let (sc, _) = call(&mut app, "POST", &format!("/client/v4/d1/database/{db_id}/query"), br#"{"sql":"CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app, "POST", &format!("/client/v4/d1/database/{db_id}/query"), br#"{"sql":"INSERT INTO items (id, name) VALUES (?, ?)","params":[1,"alpha"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, b) = call(&mut app, "POST", &format!("/client/v4/d1/database/{db_id}/raw"), br#"{"sql":"SELECT id, name FROM items"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["result"], json!([["id", "name"], [1, "alpha"]]));
        // rows as objects: the columns are named in the order the statement has them
        let (sc, b) = call(&mut app, "POST", &format!("/client/v4/d1/database/{db_id}/query"), br#"{"sql":"SELECT name, id FROM items"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let r = &serde_json::from_slice::<Value>(&b).unwrap()["result"][0];
        assert_eq!((&r["columns"], &r["results"]), (&json!(["name", "id"]), &json!([{ "id": 1, "name": "alpha" }])));

        // 3. Worker upload + bindings + scheduled trigger route
        let worker_js = br#"export default { async scheduled(ctrl, env, ctx) { await env.KV.put("ran", ctrl.cron); } }"#.to_vec();
        let (sc, _) = call(&mut app, "PUT", "/client/v4/workers/scripts/cronw", worker_js).await;
        assert_eq!(sc, StatusCode::OK);
        let patch = serde_json::to_vec(&json!({
            "kv_bindings": { "KV": ns_id },
            "d1_bindings": { "DB": db_id },
            "crons": ["*/5 * * * *"]
        })).unwrap();
        let (sc, _) = call(&mut app, "PATCH", "/client/v4/workers/scripts/cronw/settings", patch).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app, "POST", "/client/v4/workers/scripts/cronw/scheduled", br#"{"cron":"*/5 * * * *"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, b) = call(&mut app, "GET", &format!("/client/v4/kv/namespaces/{ns_id}/values/ran"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(b, b"*/5 * * * *");

        // 4. Accelerate node rejects KV/D1 writes with 409 Conflict
        let dir_acc = std::env::temp_dir().join(format!("fucf-api-acc-{}", uuid::Uuid::new_v4().simple()));
        let mut acc_app = router(make_test_state(&dir_acc, crate::sync::NodeRole::Accelerate));
        let (sc, _) = call(&mut acc_app, "POST", "/client/v4/kv/namespaces", br#"{"title":"ro"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        let (sc, _) = call(&mut acc_app, "POST", "/client/v4/d1/database", br#"{"name":"ro"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::CONFLICT);

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir_acc);
    }

    #[tokio::test]
    async fn a_wrangler_multipart_upload_stores_its_one_module_and_anything_more_is_refused() {
        let dir = std::env::temp_dir().join(format!("fucf-api-wup-{}", uuid::Uuid::new_v4().simple()));
        let mut app = router(make_test_state(&dir, crate::sync::NodeRole::Peer));
        let url = format!("/client/v4/accounts/{}/workers/scripts/wup?excludeScript=true&bindings_inherit=strict", crate::tokens::account_id());
        let ct = "multipart/form-data; boundary=----formdata-undici-042";
        let module = "var worker_default = {\n  async fetch() { return new Response(\"bundled ok\"); }\n};\nexport {\n  worker_default as default\n};\n";
        let form = |meta: &str, parts: &[(&str, &str, &str)]| {
            let mut out = format!("------formdata-undici-042\r\nContent-Disposition: form-data; name=\"metadata\"\r\n\r\n{meta}\r\n");
            for (name, ty, data) in parts {
                out += &format!("------formdata-undici-042\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{name}\"\r\nContent-Type: {ty}\r\n\r\n{data}\r\n");
            }
            out + "------formdata-undici-042--\r\n"
        };
        let meta = r#"{"main_module":"worker.js","bindings":[],"compatibility_date":"2025-01-01"}"#;
        let headers = vec![("authorization", "Bearer test-token"), ("content-type", ct)];

        let body = form(meta, &[("worker.js", "application/javascript+module", module)]);
        let (sc, _, b) = call_raw(&mut app, "PUT", &url, headers.clone(), body.into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!((v["success"].clone(), v["result"]["id"].clone()), (json!(true), json!("wup")));
        let (sc, b) = call(&mut app, "GET", "/client/v4/workers/scripts/wup", vec![]).await;
        assert_eq!((sc, String::from_utf8(b).unwrap()), (StatusCode::OK, module.to_string()));

        // refused uploads leave the stored script as it was
        let refused = [
            form(meta, &[("worker.js", "application/javascript+module", module), ("chunk.js", "application/javascript+module", "export const x = 1;")]),
            form(meta, &[("worker.js", "application/javascript+module", "import x from './chunk.js'; export default x;")]),
            form(r#"{"main_module":"worker.js","bindings":[{"type":"plain_text","name":"A","text":"b"}]}"#, &[("worker.js", "application/javascript+module", module)]),
            form(r#"{"main_module":"a.wasm"}"#, &[("a.wasm", "application/wasm", "asm")]),
            "not a form".to_string(),
        ];
        for body in refused {
            let (sc, _, b) = call_raw(&mut app, "PUT", &url, headers.clone(), body.clone().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}: {}", String::from_utf8_lossy(&b));
            assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["success"], json!(false));
        }
        let (_, b) = call(&mut app, "GET", "/client/v4/workers/scripts/wup", vec![]).await;
        assert_eq!(String::from_utf8(b).unwrap(), module);

        // a raw body is still the script itself
        let (sc, _, _) = call_raw(&mut app, "PUT", &url, vec![("authorization", "Bearer test-token"), ("content-type", "application/javascript")], b"export default {}".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let (_, b) = call(&mut app, "GET", "/client/v4/workers/scripts/wup", vec![]).await;
        assert_eq!(b, b"export default {}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn proxy_rules_api_crud_and_sync() {
        let dir_a = std::env::temp_dir().join(format!("fucf-api-proxy-a-{}", uuid::Uuid::new_v4().simple()));
        let dir_b = std::env::temp_dir().join(format!("fucf-api-proxy-b-{}", uuid::Uuid::new_v4().simple()));
        let st_a = make_test_state(&dir_a, crate::sync::NodeRole::Peer);
        let st_b = make_test_state(&dir_b, crate::sync::NodeRole::Peer);
        let mut app_a = router(st_a.clone());

        let body = serde_json::to_vec(&json!({
            "name": "caddy-app",
            "hosts": ["app.example.com"],
            "upstreams": [{"url": "h2c://127.0.0.1:10002", "weight": 2}]
        })).unwrap();
        let (sc, b) = call(&mut app_a, "POST", "/client/v4/proxy/rules", body).await;
        assert_eq!(sc, StatusCode::OK);
        let rule_id = serde_json::from_slice::<Value>(&b).unwrap()["result"]["id"].as_str().unwrap().to_string();

        let (sc, b) = call(&mut app_a, "GET", &format!("/client/v4/proxy/rules/{rule_id}"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["result"]["name"], "caddy-app");

        // Replicate from A to B via delta sync
        let delta = st_a.store.export_since_async(0, None).await.unwrap();
        assert!(st_b.store.merge_delta_async(&delta).await.unwrap());
        assert_eq!(st_b.store.list_proxy_rules().len(), 1);

        // Update + delete on A
        let patch = serde_json::to_vec(&json!({"name": "caddy-app-v2"})).unwrap();
        let (sc, _) = call(&mut app_a, "PUT", &format!("/client/v4/proxy/rules/{rule_id}"), patch).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app_a, "DELETE", &format!("/client/v4/proxy/rules/{rule_id}"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let delta2 = st_a.store.export_since_async(delta.to_rev, Some(&delta.epoch)).await.unwrap();
        assert!(st_b.store.merge_delta_async(&delta2).await.unwrap());
        assert!(st_b.store.list_proxy_rules().is_empty());

        // a Caddyfile: shown first, then saved
        let caddy = "a.example.com {\n  reverse_proxy /api/* 127.0.0.1:9000\n  respond \"ok {$HOME}\"\n  php_fastcgi x:9000\n}\n";
        let req = |apply: bool| serde_json::to_vec(&json!({"caddyfile": caddy, "priority": 10, "apply": apply})).unwrap();
        let (sc, b) = call(&mut app_a, "POST", "/client/v4/proxy/rules/caddy_import", req(false)).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["result"]["rules"].as_array().unwrap().len(), 2);
        assert_eq!(v["result"]["rules"][0]["respond"]["body"], "ok ", "the server's environment is never read");
        assert!(v["result"]["warnings"].to_string().contains("php_fastcgi"));
        assert!(st_a.store.list_proxy_rules().is_empty());
        let (sc, b) = call(&mut app_a, "POST", "/client/v4/proxy/rules/caddy_import", req(true)).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let mut saved = st_a.store.list_proxy_rules();
        saved.sort_by_key(|r| r.priority);
        assert_eq!(saved.iter().map(|r| r.priority).collect::<Vec<_>>(), vec![10, 11]);
        assert_eq!(saved[1].path_prefix, "/api/");

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    /// Give a test zone to the user with this e-mail (crate::tenancy), so
    /// their role, not ownership, is what a test looks at.
    pub(crate) async fn give(st: &ApiState, zone_id: &str, email: &str) {
        let id = st.accounts.users().iter().find(|u| u["email"] == email).unwrap()["id"].as_str().unwrap().to_string();
        let restricted = !admin_ids(st).contains(&id);
        st.store.set_zone_owner_async(zone_id, Some(id), restricted).await.unwrap();
    }

    pub(crate) async fn call_raw(
        app: &mut Router,
        method: &str,
        uri: &str,
        extra_headers: Vec<(&str, &str)>,
        body: Vec<u8>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        use http_body_util::BodyExt;
        use tower_service::Service;
        let mut builder = axum::http::Request::builder().method(method).uri(uri);
        for (k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        let req = builder.body(axum::body::Body::from(body)).unwrap();
        let resp = app.call(req).await.unwrap();
        let status = resp.status();
        let hdrs = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
        (status, hdrs, bytes)
    }

    #[tokio::test]
    async fn oauth_sso_flow_and_cross_node_cookie() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req_str.starts_with("POST /token") {
                        let body = r#"{"access_token":"tok123","token_type":"Bearer"}"#;
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    } else if req_str.starts_with("GET /userinfo") {
                        let body = r#"{"sub":"u1","email":"sso@example.com","email_verified":true}"#;
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    };
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir_a = std::env::temp_dir().join(format!("fucf-oauth-a-{}", uuid::Uuid::new_v4().simple()));
        let dir_b = std::env::temp_dir().join(format!("fucf-oauth-b-{}", uuid::Uuid::new_v4().simple()));
        let st_a = make_test_state(&dir_a, crate::sync::NodeRole::Peer);
        let st_b = make_test_state(&dir_b, crate::sync::NodeRole::Peer);
        let mut app_a = router(st_a.clone());
        let mut app_b = router(st_b.clone());

        let cfg = serde_json::to_vec(&json!({
            "enabled": true,
            "issuer_url": format!("http://127.0.0.1:{idp_port}"),
            "client_id": "panel-cid",
            "client_secret": "panel-sec",
            "auto_provision": true,
            "default_role": "editor",
        })).unwrap();
        let (sc, b) = call(&mut app_a, "PUT", "/client/v4/oauth/config", cfg).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["result"]["client_secret"], "***");

        // Initiate /login on Node A (creates ClusterSecret if not yet set)
        let (sc, hdrs, _) = call_raw(&mut app_a, "GET", "/client/v4/auth/oauth/login", vec![("host", "127.0.0.1:8080")], vec![]).await;
        assert_eq!(sc, StatusCode::FOUND);

        // Replicate accounts (ClusterSecret + OAuthConfig) from A to B
        let acc_delta = st_a.accounts.export_since(0, None).unwrap();
        let clk_b = st_b.store.clock();
        assert!(st_b.accounts.merge_delta(&acc_delta, &clk_b).unwrap());
        let loc = hdrs.get(header::LOCATION).unwrap().to_str().unwrap().to_string();
        assert!(loc.contains("code_challenge_method=S256"), "{loc}");
        let state_param = loc.split("state=").nth(1).unwrap().split('&').next().unwrap().to_string();
        let cookie_hdr = hdrs.get(header::SET_COOKIE).unwrap().to_str().unwrap().split(';').next().unwrap().to_string();

        // Complete /callback on Node B (stateless cross-node cookie!)
        let cb_uri = format!("/client/v4/auth/oauth/callback?code=authcode1&state={state_param}");
        let (sc, hdrs, _) = call_raw(
            &mut app_b,
            "GET",
            &cb_uri,
            vec![("host", "127.0.0.1:8080"), ("cookie", &cookie_hdr)],
            vec![],
        ).await;
        assert_eq!(sc, StatusCode::FOUND);
        let redir = hdrs.get(header::LOCATION).unwrap().to_str().unwrap().to_string();
        assert_eq!(redir, "/#/?oauth_handoff=1", "nothing worth stealing in the address bar");
        let set_cookies: Vec<String> = hdrs.get_all(header::SET_COOKIE).iter().map(|v| v.to_str().unwrap().to_string()).collect();
        assert!(set_cookies.iter().all(|c| !c.contains("fucf_s_")), "no session token in a cookie either: {set_cookies:?}");
        let handoff_cookie = set_cookies.iter().find(|c| c.starts_with("fucf_handoff=")).expect("the handoff cookie").clone();
        for part in ["HttpOnly", "SameSite=Lax", "Path=/client/v4/auth/oauth/handoff", "Max-Age=60"] {
            assert!(handoff_cookie.contains(part), "{part} in {handoff_cookie}");
        }
        let cookie = handoff_cookie.split(';').next().unwrap().to_string();

        // the user was made on B; the panel may trade the code on A once that reached A
        let acc_delta = st_b.accounts.export_since(0, None).unwrap();
        let clk_a = st_a.store.clock();
        st_a.accounts.merge_delta(&acc_delta, &clk_a).unwrap();
        let with_cookie = vec![("content-type", "application/json"), ("cookie", cookie.as_str())];
        let (sc, hdrs, b) = call_raw(&mut app_a, "POST", "/client/v4/auth/oauth/handoff", with_cookie.clone(), b"{}".to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let tok = serde_json::from_slice::<Value>(&b).unwrap()["result"]["token"].as_str().unwrap().to_string();
        assert!(tok.starts_with("fucf_s_"));
        assert!(hdrs.get_all(header::SET_COOKIE).iter().any(|v| v.to_str().unwrap().starts_with("fucf_handoff=; ")), "the cookie is cleared");
        // and only once, on either node
        for app in [&mut app_a, &mut app_b] {
            let (sc, _, b) = call_raw(app, "POST", "/client/v4/auth/oauth/handoff", with_cookie.clone(), b"{}".to_vec()).await;
            assert_eq!(sc, StatusCode::UNAUTHORIZED);
            assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["errors"][0]["code"], 2004);
            let acc_delta = st_a.accounts.export_since(0, None).unwrap();
            let clk_b = st_b.store.clock();
            st_b.accounts.merge_delta(&acc_delta, &clk_b).unwrap();
        }
        let (sc, _, me_body) = call_raw(&mut app_b, "GET", "/client/v4/account", vec![("authorization", &format!("Bearer {tok}"))], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let me: Value = serde_json::from_slice(&me_body).unwrap();
        assert_eq!(me["result"]["email"], "sso@example.com");
        assert_eq!(me["result"]["role"], "editor");

        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    /// A stand-in OAuth issuer on 127.0.0.1: `answer` gets each request's
    /// first line and body and says what to send back. It also keeps the
    /// requests for the test to look at.
    async fn fake_issuer(
        answer: impl Fn(usize, &str, &str) -> (u16, String) + Send + Sync + 'static,
    ) -> (u16, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<std::sync::Mutex<Vec<(String, String)>>> = Arc::default();
        let (answer, log) = (Arc::new(answer), seen.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { break };
                let (answer, log) = (answer.clone(), log.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head, body) = loop {
                        let n = s.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let len = head
                                .lines()
                                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                                .unwrap_or(0);
                            if body.len() >= len {
                                break (head.to_string(), body.to_string());
                            }
                        }
                    };
                    let line = head.lines().next().unwrap_or_default().to_string();
                    let n = {
                        let mut seen = log.lock().unwrap();
                        seen.push((line.clone(), body.clone()));
                        seen.len()
                    };
                    let (status, reply) = answer(n, &line, &body);
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        (port, seen)
    }

    /// Start an OAuth sign-in on `app` and come back from the issuer with
    /// `code`: the callback's `Location`, and the authorize URL it began with.
    async fn oauth_round(app: &mut Router, st: &Arc<ApiState>, issuer: &str, redirect_base: &str) -> (String, String) {
        let cfg = serde_json::to_vec(&json!({
            "enabled": true,
            "issuer_url": issuer,
            "client_id": "dashboard-fucloudflare",
            "auto_provision": true,
            "default_role": "viewer",
            "redirect_base_url": redirect_base,
        }))
        .unwrap();
        let (sc, b) = call(app, "PUT", "/client/v4/oauth/config", cfg).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(st.accounts.oauth_config().issuer_url == issuer.trim_end_matches('/'));
        let (sc, hdrs, _) = call_raw(app, "GET", "/client/v4/auth/oauth/login", vec![("host", "panel.example.com")], vec![]).await;
        assert_eq!(sc, StatusCode::FOUND);
        let authorize = hdrs.get(header::LOCATION).unwrap().to_str().unwrap().to_string();
        let state = authorize.split("state=").nth(1).unwrap().split('&').next().unwrap().to_string();
        let cookie = hdrs.get(header::SET_COOKIE).unwrap().to_str().unwrap().split(';').next().unwrap().to_string();
        let cb = format!("/client/v4/auth/oauth/callback?code=test-code&state={state}");
        let (sc, hdrs, _) = call_raw(app, "GET", &cb, vec![("host", "panel.example.com"), ("cookie", &cookie)], vec![]).await;
        assert_eq!(sc, StatusCode::FOUND);
        (hdrs.get(header::LOCATION).unwrap().to_str().unwrap().to_string(), authorize)
    }

    fn form_field(form: &str, name: &str) -> Option<String> {
        form.split('&').find_map(|kv| kv.strip_prefix(&format!("{name}=")).map(|v| percent_encoding::percent_decode_str(v).decode_utf8_lossy().to_string()))
    }

    #[tokio::test]
    async fn the_token_request_is_asked_again_while_the_issuer_does_not_know_the_code_yet() {
        let dir = std::env::temp_dir().join(format!("fucf-oauth-retry-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        // the code reaches the issuer's node only after two tries, as Workers KV replication would bring it
        let (port, seen) = fake_issuer(|n, line, _| {
            if line.starts_with("POST /token") && n <= 2 {
                (400, r#"{"error":"invalid_grant","error_description":"invalid or expired code"}"#.into())
            } else if line.starts_with("POST /token") {
                (200, r#"{"access_token":"test-access","token_type":"Bearer"}"#.into())
            } else if line.starts_with("GET /userinfo") {
                (200, r#"{"sub":"u1","email":"retry@example.com","email_verified":true}"#.into())
            } else {
                (404, "{}".into())
            }
        })
        .await;
        // a trailing slash on both the issuer and the panel's address
        let (redir, authorize) = oauth_round(&mut app, &st, &format!("http://127.0.0.1:{port}/"), "https://panel.example.com/").await;
        assert_eq!(redir, "/#/?oauth_handoff=1");
        assert!(authorize.starts_with(&format!("http://127.0.0.1:{port}/authorize?")), "no doubled slash: {authorize}");
        let seen = seen.lock().unwrap().clone();
        let tokens: Vec<_> = seen.iter().filter(|(l, _)| l.starts_with("POST /token ")).collect();
        assert_eq!(tokens.len(), 3, "two refusals, then the answer: {seen:?}");
        // both steps name the same callback, the one the issuer compares
        let sent = form_field(&tokens[0].1, "redirect_uri").unwrap();
        assert_eq!(sent, "https://panel.example.com/client/v4/auth/oauth/callback");
        let asked = authorize.split("redirect_uri=").nth(1).unwrap().split('&').next().unwrap();
        assert_eq!(percent_encoding::percent_decode_str(asked).decode_utf8_lossy(), sent);
        assert!(tokens.iter().all(|(_, f)| form_field(f, "code").as_deref() == Some("test-code") && form_field(f, "code_verifier").is_some()));
        assert!(tokens.iter().all(|(_, f)| form_field(f, "client_secret").is_none()), "a public client sends no secret");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn asking_again_for_an_unknown_code_stops_after_the_last_wait() {
        let dir = std::env::temp_dir().join(format!("fucf-oauth-giveup-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let (port, seen) = fake_issuer(|_, _, _| (400, r#"{"error":"invalid_grant","error_description":"invalid or expired code"}"#.into())).await;
        let issuer = format!("http://127.0.0.1:{port}");
        let x = crate::oauth::Exchange {
            issuer: &issuer,
            client_id: "dashboard-fucloudflare",
            client_secret: "",
            code: "test-code",
            redirect_uri: "https://panel.example.com/client/v4/auth/oauth/callback",
            code_verifier: "test-verifier",
        };
        let err = crate::oauth::exchange(&st.edge, &x, &[5, 5]).await.unwrap_err();
        assert_eq!(err, "token_exchange_rejected:invalid_grant:expired");
        assert_eq!(seen.lock().unwrap().len(), 3, "the first try and one per wait");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_issuer_that_answers_without_end_is_not_read_into_memory() {
        let dir = std::env::temp_dir().join(format!("fucf-oauth-huge-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let (port, _) = fake_issuer(|_, _, _| (200, "x".repeat(crate::oauth::MAX_ANSWER + 1))).await;
        let url = format!("http://127.0.0.1:{port}/token");
        let got = crate::oauth::send(&st.edge, &url, axum::http::Method::POST, vec![], Bytes::new()).await;
        assert!(matches!(got, Err(crate::oauth::Trouble::Transport("read", _))), "an answer over the cap is refused: {:?}", got.map(|(s, b)| (s, b.len())));
        let (port, _) = fake_issuer(|_, _, _| (200, r#"{"access_token":"t"}"#.into())).await;
        let (status, body) = crate::oauth::send(&st.edge, &format!("http://127.0.0.1:{port}/token"), axum::http::Method::POST, vec![], Bytes::new()).await.unwrap();
        assert_eq!((status, &body[..]), (StatusCode::OK, &br#"{"access_token":"t"}"#[..]));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_refused_token_request_tells_the_panel_why_in_one_short_code() {
        let dir = std::env::temp_dir().join(format!("fucf-oauth-refused-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let (port, seen) = fake_issuer(|_, _, _| (400, r#"{"error":"invalid_grant","error_description":"redirect_uri mismatch"}"#.into())).await;
        let (redir, _) = oauth_round(&mut app, &st, &format!("http://127.0.0.1:{port}"), "").await;
        assert_eq!(redir, "/#/?oauth_error=token%5Fexchange%5Frejected%3Ainvalid%5Fgrant%3Aredirect%5Furi");
        assert_eq!(seen.lock().unwrap().len(), 1, "a refusal that spent the code is not asked again");

        let (port, _) = fake_issuer(|_, _, _| (502, "<html>test-secret-body</html>".into())).await;
        let (redir, _) = oauth_round(&mut app, &st, &format!("http://127.0.0.1:{port}"), "").await;
        assert_eq!(redir, "/#/?oauth_error=token%5Fexchange%5Frejected%3Ahttp%5F502", "no body in the address bar");

        // nothing listens there
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let (redir, _) = oauth_round(&mut app, &st, &format!("http://127.0.0.1:{port}"), "").await;
        assert_eq!(redir, "/#/?oauth_error=token%5Fexchange%5Ffailed%3Aconnect");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_provider_error_in_the_callback_is_passed_on_only_as_a_plain_word() {
        let dir = std::env::temp_dir().join(format!("fucf-oauth-perr-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let (sc, hdrs, _) = call_raw(&mut app, "GET", "/client/v4/auth/oauth/callback?error=access_denied", vec![], vec![]).await;
        assert_eq!(sc, StatusCode::FOUND);
        assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/#/?oauth_error=provider%3Aaccess%5Fdenied");
        let (_, hdrs, _) = call_raw(&mut app, "GET", "/client/v4/auth/oauth/callback?error=%3Cscript%3Ealert(1)%3C%2Fscript%3E", vec![], vec![]).await;
        assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/#/?oauth_error=provider%3Aprovider%5Ferror");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_handoff_takes_only_a_fresh_code_of_its_own_kind() {
        let dir = std::env::temp_dir().join(format!("fucf-oauth-handoff-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let challenge = st.accounts.passkey_login_begin();
        let passkey_challenge = format!("fucf_handoff={challenge}");
        // no cookie; junk; an empty one; a forged one; and a passkey challenge, a signed ticket of another kind
        for cookie in ["", "fucf_handoff=garbage", "fucf_handoff=", "fucf_handoff=fucf_p1.e30.AAAA", passkey_challenge.as_str()] {
            let mut h = vec![("content-type", "application/json")];
            if !cookie.is_empty() {
                h.push(("cookie", cookie));
            }
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/auth/oauth/handoff", h, b"{}".to_vec()).await;
            assert_eq!(sc, StatusCode::UNAUTHORIZED, "{cookie}: {}", String::from_utf8_lossy(&b));
            assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["errors"][0]["code"], 2004);
        }
        // the code is never taken from the body or the address
        let body = serde_json::to_vec(&json!({ "code": challenge })).unwrap();
        let (sc, _, _) = call_raw(&mut app, "POST", &format!("/client/v4/auth/oauth/handoff?code={challenge}"), vec![("content-type", "application/json")], body).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A node without peers of its own (the hub the others pull from) still
    /// serves and accepts Workers KV and D1.
    #[tokio::test]
    async fn kv_and_d1_replicate_through_a_hub_without_peers() {
        let (dir_a, dir_b) = (
            std::env::temp_dir().join(format!("fucf-api-hub-a-{}", uuid::Uuid::new_v4().simple())),
            std::env::temp_dir().join(format!("fucf-api-hub-b-{}", uuid::Uuid::new_v4().simple())),
        );
        let (a, b) = (make_test_state(&dir_a, crate::sync::NodeRole::Peer), make_test_state(&dir_b, crate::sync::NodeRole::Peer));
        assert!(a.sync.is_none() && b.sync.is_none());
        let (mut app_a, mut app_b) = (router(a.clone()), router(b.clone()));
        let (sc, body) = call(&mut app_a, "POST", "/client/v4/kv/namespaces", br#"{"title":"AUTH_KV"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let ns = serde_json::from_slice::<Value>(&body).unwrap()["result"]["id"].as_str().unwrap().to_string();
        let (sc, _) = call(&mut app_a, "PUT", &format!("/client/v4/kv/namespaces/{ns}/values/k"), b"v".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app_a, "POST", "/client/v4/d1/database", br#"{"name":"auth"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);

        let (sc, _, body) = call_raw(
            &mut app_a,
            "GET",
            "/client/v4/replication/sync?since=0&since_accounts=0&domains=%7B%7D",
            vec![("authorization", "Bearer test-token")],
            vec![],
        )
        .await;
        assert_eq!(sc, StatusCode::OK);
        let pulled: Value = serde_json::from_slice(&body).unwrap();
        let domains = pulled["result"]["domains"].as_array().cloned().unwrap_or_default();
        assert_eq!(domains.len(), 2, "both KV and D1 are served: {pulled}");

        let push = serde_json::to_vec(&json!({ "node": "a", "role": "peer", "domains": domains })).unwrap();
        let (sc, _, body) = call_raw(
            &mut app_b,
            "POST",
            "/client/v4/replication/sync",
            vec![("authorization", "Bearer test-token"), ("content-type", "application/json")],
            push,
        )
        .await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let (_, body) = call(&mut app_b, "GET", "/client/v4/kv/namespaces", vec![]).await;
        assert!(String::from_utf8_lossy(&body).contains("AUTH_KV"), "{}", String::from_utf8_lossy(&body));
        let (_, body) = call(&mut app_b, "GET", &format!("/client/v4/kv/namespaces/{ns}/values/k"), vec![]).await;
        assert_eq!(body, b"v");
        let (_, body) = call(&mut app_b, "GET", "/client/v4/d1/database", vec![]).await;
        assert!(String::from_utf8_lossy(&body).contains("\"auth\""), "{}", String::from_utf8_lossy(&body));
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[tokio::test]
    async fn accelerate_sync_secret_and_write_isolation() {
        let dir = std::env::temp_dir().join(format!("fucf-api-iso-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let mut app = router(st.clone());

        // Accelerate pull omits accounts_delta
        let (sc, _, b) = call_raw(
            &mut app,
            "GET",
            "/client/v4/replication/sync?since=0&since_accounts=0",
            vec![("authorization", "Bearer test-token"), ("x-fucf-node-role", "accelerate")],
            vec![],
        ).await;
        assert_eq!(sc, StatusCode::OK);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert!(v["result"]["accounts"].is_null(), "accelerate pull must omit accounts_delta");
        assert!(!v["result"]["config"].is_null(), "accelerate pull keeps config");

        // Accelerate push with config/accounts/domains is rejected with 403
        let push_body = serde_json::to_vec(&json!({
            "node": "accel-1",
            "role": "accelerate",
            "config": st.store.export_since_async(0, None).await.unwrap(),
        })).unwrap();
        let (sc, _, _) = call_raw(
            &mut app,
            "POST",
            "/client/v4/replication/sync",
            vec![("authorization", "Bearer test-token"), ("x-fucf-node-role", "accelerate"), ("content-type", "application/json")],
            push_body,
        ).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// An accelerate node asks for a pull that brings nothing to be held: it is
    /// answered once something it is sent changes, or when its time is up; a
    /// full node asking so is answered at once, as before.
    #[tokio::test]
    async fn an_accelerate_nodes_pull_is_held_until_something_changes() {
        let dir = std::env::temp_dir().join(format!("fucf-api-hold-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.store.create_zone("example.com").unwrap();
        let mut app = router(st.clone());
        let cred = crate::fleetkey::issue("test-token", "tyo1").unwrap();
        let bearer = format!("Bearer {cred}");
        let (sc, _, b) = call_raw(&mut app, "GET", "/client/v4/replication/sync?since=0&since_accounts=0&node=tyo1&domains=%7B%7D", vec![("authorization", bearer.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert!(v["result"]["waited"].is_null(), "said only of a held pull");
        let (rev, epoch) = (v["result"]["config"]["to_rev"].as_u64().unwrap(), v["result"]["config"]["epoch"].as_str().unwrap().to_string());
        let cursors: HashMap<String, (String, u64)> = v["result"]["domains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| (d["domain"].as_str().unwrap().to_string(), (d["epoch"].as_str().unwrap().to_string(), d["to_rev"].as_u64().unwrap())))
            .collect();
        let domains = percent_encoding::utf8_percent_encode(&serde_json::to_string(&cursors).unwrap(), percent_encoding::NON_ALPHANUMERIC).to_string();
        let uri = |wait: u64| format!("/client/v4/replication/sync?since={rev}&epoch={epoch}&since_accounts=0&node=tyo1&domains={domains}&wait={wait}");
        // nothing new: held for as long as it asked, and answered with nothing
        let started = std::time::Instant::now();
        let (sc, _, b) = call_raw(&mut app, "GET", &uri(1), vec![("authorization", bearer.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert!(started.elapsed() >= std::time::Duration::from_millis(900), "{:?}", started.elapsed());
        assert_eq!(v["result"]["waited"], true);
        assert!(v["result"]["config"].is_null(), "{v}");
        // a change while it is held: answered with it at once, not when the time is up
        let st2 = st.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            st2.store.create_zone("example.org").unwrap();
        });
        let started = std::time::Instant::now();
        let (sc, _, b) = call_raw(&mut app, "GET", &uri(15), vec![("authorization", bearer.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert!(v["result"]["config"]["to_rev"].as_u64().unwrap() > rev, "{v}");
        // commands for it end the wait too
        let fresh = st.store.current_rev();
        let uri = format!("/client/v4/replication/sync?since={fresh}&epoch={epoch}&since_accounts=0&node=tyo1&domains={domains}&wait=15");
        let fleet = st.fleet.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            fleet.command("tyo1", "purge_cache");
        });
        let started = std::time::Instant::now();
        let (_, _, b) = call_raw(&mut app, "GET", &uri, vec![("authorization", bearer.as_str())], vec![]).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["result"]["commands"], json!(["purge_cache"]));
        // so is an accelerate node that says so with the fleet token (as builds before the credential do)
        let token = "Bearer test-token".to_string();
        let st3 = st.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            st3.store.create_zone("example.net").unwrap();
        });
        let started = std::time::Instant::now();
        let fresh = st.store.current_rev();
        let uri = format!("/client/v4/replication/sync?since={fresh}&epoch={epoch}&since_accounts=0&node=osa1&role=accelerate&domains={domains}&wait=15");
        let (_, _, b) = call_raw(&mut app, "GET", &uri, vec![("authorization", token.as_str())], vec![]).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["result"]["waited"], true);
        assert!(v["result"]["config"]["to_rev"].as_u64().unwrap() > fresh, "{v}");
        // a full node is never held
        let started = std::time::Instant::now();
        let (sc, _, b) = call_raw(&mut app, "GET", &format!("/client/v4/replication/sync?since={fresh}&epoch={epoch}&since_accounts=0&node=eu&wait=15"), vec![("authorization", token.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(serde_json::from_slice::<Value>(&b).unwrap()["result"]["waited"].is_null());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An accelerate node started with its credential (crate::fleetkey), not
    /// the fleet's token: it syncs as the one node the credential names and
    /// reaches nothing else of the API, whatever role it says it has.
    #[tokio::test]
    async fn an_accelerate_credential_syncs_as_its_own_node_and_reaches_nothing_else() {
        let dir = std::env::temp_dir().join(format!("fucf-api-acc-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.store.create_zone("example.com").unwrap();
        let mut app = router(st.clone());
        let cred = crate::fleetkey::issue("test-token", "tyo1").unwrap();
        let bearer = format!("Bearer {cred}");
        let get = |uri: &str| (uri.to_string(), vec![("authorization", bearer.as_str())]);

        // its sync: the configuration, never the accounts, even when it says it is a peer
        let (uri, h) = get("/client/v4/replication/sync?since=0&since_accounts=0&node=tyo1&role=peer&version=x&domains=%7B%7D");
        let (sc, _, b) = call_raw(&mut app, "GET", &uri, h, vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert!(v["result"]["accounts"].is_null(), "no accounts for an accelerate credential");
        assert!(!v["result"]["config"].is_null(), "the configuration it serves");
        let domains: Vec<&str> = v["result"]["domains"].as_array().unwrap().iter().filter_map(|d| d["domain"].as_str()).collect();
        assert!(!domains.contains(&"reports"), "{domains:?}");
        assert_eq!(st.fleet.role("tyo1"), "accelerate", "recorded as what the credential says, not as it claims");
        // without a name it is its own; another name is refused
        let (uri, h) = get("/client/v4/replication/sync?since=0&since_accounts=0");
        assert_eq!(call_raw(&mut app, "GET", &uri, h, vec![]).await.0, StatusCode::OK);
        let (uri, h) = get("/client/v4/replication/sync?since=0&since_accounts=0&node=au&version=x");
        assert_eq!(call_raw(&mut app, "GET", &uri, h, vec![]).await.0, StatusCode::FORBIDDEN, "another node's directives are not its");
        // what an accelerate node asks besides: its address, a release's binary (none here)
        let (uri, h) = get("/client/v4/replication/whoami");
        assert_eq!(call_raw(&mut app, "GET", &uri, h, vec![]).await.0, StatusCode::OK);
        let (uri, h) = get(&format!("/client/v4/releases/{}/binary", "0".repeat(64)));
        assert_eq!(call_raw(&mut app, "GET", &uri, h, vec![]).await.0, StatusCode::NOT_FOUND);
        // nothing of the rest of the API
        for uri in ["/client/v4/zones", "/client/v4/users", "/client/v4/backup", "/client/v4/system", "/client/v4/nodes", "/client/v4/replication/state", "/client/v4/fleet/security"] {
            let (uri, h) = get(uri);
            let (sc, _, b) = call_raw(&mut app, "GET", &uri, h, vec![]).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "{uri}: {}", String::from_utf8_lossy(&b));
        }
        let mut h = vec![("authorization", bearer.as_str()), ("content-type", "application/json")];
        let (sc, _, _) = call_raw(&mut app, "POST", "/client/v4/zones", h.clone(), br#"{"name":"evil.example"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        // it pushes no state, and its reports are its own
        let push = serde_json::to_vec(&json!({ "node": "tyo1", "role": "peer", "config": st.store.export_since_async(0, None).await.unwrap() })).unwrap();
        assert_eq!(call_raw(&mut app, "POST", "/client/v4/replication/sync", h.clone(), push).await.0, StatusCode::FORBIDDEN);
        let push = serde_json::to_vec(&json!({ "node": "au", "role": "accelerate", "telemetry": { "boot": "b", "seq": 0 } })).unwrap();
        assert_eq!(call_raw(&mut app, "POST", "/client/v4/replication/sync", h.clone(), push).await.0, StatusCode::FORBIDDEN, "not as another node");
        let push = serde_json::to_vec(&json!({ "node": "tyo1", "role": "peer", "telemetry": { "boot": "b", "seq": 0 } })).unwrap();
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/replication/sync", h.clone(), push).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(st.fleet.role("tyo1"), "accelerate");
        // a credential the fleet's token did not make, or made for another name, opens nothing
        let forged = crate::fleetkey::issue("another-fleet", "tyo1").unwrap();
        let renamed = cred.replacen("tyo1", "tyo2", 1);
        for c in [forged, renamed] {
            let auth = format!("Bearer {c}");
            let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/replication/sync?since=0", vec![("authorization", auth.as_str())], vec![]).await;
            assert_eq!(sc, StatusCode::UNAUTHORIZED);
        }
        // the fleet's token can revoke it
        h[0] = ("authorization", "Bearer test-token");
        let (sc, _, b) = call_raw(&mut app, "PUT", "/client/v4/fleet/security", h.clone(), br#"{"revoked_accelerate":["tyo1"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (uri, h2) = get("/client/v4/replication/sync?since=0&since_accounts=0");
        assert_eq!(call_raw(&mut app, "GET", &uri, h2, vec![]).await.0, StatusCode::UNAUTHORIZED, "revoked");
        let other = format!("Bearer {}", crate::fleetkey::issue("test-token", "tyo2").unwrap());
        let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/replication/sync?since=0", vec![("authorization", other.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::OK, "the other nodes' credentials still work");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Rolling updates from GitHub releases: the settings, checked; the
    /// coordinator alone looks at GitHub and takes uploads.
    #[tokio::test]
    async fn rolling_updates_from_github_have_one_coordinator() {
        let dir = std::env::temp_dir().join(format!("fucf-api-autoupdate-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let h = vec![("authorization", "Bearer test-token"), ("content-type", "application/json")];
        let (sc, _, b) = call_raw(&mut app, "GET", "/client/v4/fleet/updates", h.clone(), vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!((&v["result"]["settings"]["enabled"], &v["result"]["this_node"], &v["result"]["release_key"]), (&json!(false), &json!("au"), &json!(false)));
        assert_eq!(v["result"]["settings"]["channel"], "stable");
        // this node has no release key: it cannot coordinate
        let (sc, _, b) = call_raw(&mut app, "PATCH", "/client/v4/fleet/updates", h.clone(), br#"{"enabled":true}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        assert!(!st.store.auto_update().enabled);
        let (sc, _, _) = call_raw(&mut app, "PATCH", "/client/v4/fleet/updates", h.clone(), br#"{"enabled":true,"coordinator":"sgp","channel":"pinned"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "pinned without a tag");
        let (sc, _, b) = call_raw(&mut app, "PATCH", "/client/v4/fleet/updates", h.clone(), br#"{"enabled":true,"coordinator":"SGP","order":["eu","us"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!((&v["result"]["settings"]["coordinator"], &v["result"]["is_coordinator"]), (&json!("sgp"), &json!(false)));
        // only the coordinator looks, and takes uploads
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/fleet/updates/check", h.clone(), vec![]).await;
        assert!(sc == StatusCode::CONFLICT && String::from_utf8_lossy(&b).contains("sgp"), "{sc} {}", String::from_utf8_lossy(&b));
        let uri = format!("/client/v4/releases/{}?signature=x", "0".repeat(64));
        let (sc, _, b) = call_raw(&mut app, "PUT", &uri, h.clone(), b"binary".to_vec()).await;
        assert!(sc == StatusCode::CONFLICT && String::from_utf8_lossy(&b).contains("sgp"), "{sc} {}", String::from_utf8_lossy(&b));
        let (sc, _, _) = call_raw(&mut app, "POST", "/client/v4/fleet/updates/retry", h.clone(), format!(r#"{{"sha256":"{}"}}"#, "0".repeat(64)).into_bytes()).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        // viewers read, only admins change
        assert!(permitted(Role::Viewer, &axum::http::Method::GET, "/fleet/updates"));
        assert!(!permitted(Role::Viewer, &axum::http::Method::PATCH, "/fleet/updates"));
        assert!(!permitted(Role::Editor, &axum::http::Method::POST, "/fleet/updates/check"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Sync answers go compressed to a node that asks for it, and say that
    /// this node takes compressed pushes; a compressed push is taken as the
    /// same push sent plain, and a node that does not ask gets what it got
    /// before.
    #[tokio::test]
    async fn sync_goes_compressed_between_nodes_that_take_it() {
        let dir = std::env::temp_dir().join(format!("fucf-api-zstd-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let version = st.store.version();
        let fleet = "Bearer test-token".to_string();
        let uri = "/client/v4/replication/sync?since=0&since_accounts=0&node=eu&version=x";
        let (sc, h, plain) = call_raw(&mut app, "GET", uri, vec![("authorization", fleet.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(h.get(header::CONTENT_ENCODING).is_none());
        assert_eq!(h.get(crate::sync::wire::TAKES_ZSTD).unwrap(), "1");
        let before = st.limits.usage().fleet_sync_bytes;
        let (sc, h, packed) = call_raw(&mut app, "GET", uri, vec![("authorization", fleet.as_str()), ("accept-encoding", "zstd")], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(h.get(header::CONTENT_ENCODING).unwrap(), "zstd");
        assert!(packed.len() < plain.len(), "{} of {}", packed.len(), plain.len());
        let unpacked: Value = serde_json::from_slice(&crate::sync::wire::unpack(&packed, 64 << 20).unwrap()).unwrap();
        let plain: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(unpacked["result"]["config"]["to_rev"], plain["result"]["config"]["to_rev"]);
        assert_eq!(unpacked["result"]["node"], plain["result"]["node"]);
        assert_eq!(st.limits.usage().fleet_sync_bytes - before, packed.len() as u64, "counted as it went");

        // a push, compressed
        let push = serde_json::to_vec(&json!({
            "node": "jp2", "role": "peer", "version": version, "build": "b",
            "telemetry": { "boot": "r", "seq": 0 }, "pad": "x".repeat(4000),
        }))
        .unwrap();
        let small = crate::sync::wire::pack(&push, crate::sync::wire::JSON_LEVEL).unwrap();
        let h = vec![("authorization", fleet.as_str()), ("content-type", "application/json"), ("content-encoding", "zstd")];
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/replication/sync", h.clone(), small).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(st.fleet.status("jp2", &version).is_some());
        // what is not zstd under that name is refused, not taken for something else
        let (sc, _, _) = call_raw(&mut app, "POST", "/client/v4/replication/sync", h, push).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A full node vouches with its report for the accelerate nodes in touch
    /// with it and passes on their reports, and the node it pushes to counts
    /// them online and takes the reports; an accelerate node's own word on
    /// others is not taken.
    #[tokio::test]
    async fn a_full_nodes_word_and_reports_of_its_accelerate_nodes_are_taken_and_an_accelerate_nodes_are_not() {
        let dir = std::env::temp_dir().join(format!("fucf-api-vouch-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let version = st.store.version();
        let fleet = "Bearer test-token".to_string();
        let h = vec![("authorization", fleet.as_str()), ("content-type", "application/json")];
        let push = serde_json::to_vec(&json!({
            "node": "jp2", "role": "peer", "version": version, "build": "b",
            "telemetry": { "boot": "r", "seq": 0 },
            "vouched": [{ "node": "jp", "version": version, "build": "b", "ago_ms": 2000 }],
        }))
        .unwrap();
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/replication/sync", h.clone(), push).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let jp = st.fleet.status("jp", &version).unwrap();
        assert_eq!((jp["online"].clone(), jp["role"].clone(), jp["in_sync"].clone()), (json!(true), json!("accelerate"), json!(true)));
        // and passes on the reports an accelerate node sent it, taken here once
        let relayed = |who: &str, role: &str| json!([{ "node": who, "role": role, "version": version, "boot": "r", "seq": 1, "at": crate::edge::stats::now_secs() }]);
        let push = serde_json::to_vec(&json!({ "node": "jp2", "role": "peer", "relayed": relayed("kix", "accelerate") })).unwrap();
        assert_eq!(call_raw(&mut app, "POST", "/client/v4/replication/sync", h.clone(), push.clone()).await.0, StatusCode::OK);
        assert_eq!(st.fleet.status("kix", &version).unwrap()["online"], true);
        assert!(st.fleet.fresh_report("kix", "r", 1) == false, "taken");
        // none of a full node, nor of the sender itself
        st.fleet.seen("sgp", &version, "b");
        let push = serde_json::to_vec(&json!({ "node": "jp2", "role": "peer", "relayed": [relayed("sgp", "accelerate")[0].clone(), relayed("jp2", "accelerate")[0].clone(), relayed("nrt", "peer")[0].clone()] })).unwrap();
        assert_eq!(call_raw(&mut app, "POST", "/client/v4/replication/sync", h.clone(), push).await.0, StatusCode::OK);
        assert!(st.fleet.fresh_report("sgp", "r", 1) && st.fleet.status("nrt", &version).is_none());
        // a list a build cannot read does not fail the push
        let push = serde_json::to_vec(&json!({ "node": "jp2", "role": "peer", "vouched": "nonsense", "relayed": 7 })).unwrap();
        assert_eq!(call_raw(&mut app, "POST", "/client/v4/replication/sync", h.clone(), push).await.0, StatusCode::OK);
        // an accelerate node, by its credential or by what it says it is, vouches for nobody
        let cred = format!("Bearer {}", crate::fleetkey::issue("test-token", "tyo1").unwrap());
        let vouch = |who: &str| json!([{ "node": who, "version": version, "build": "b", "ago_ms": 0 }]);
        let push = serde_json::to_vec(&json!({ "node": "tyo1", "telemetry": { "boot": "r", "seq": 0 }, "vouched": vouch("osa1"), "relayed": relayed("osa3", "accelerate") })).unwrap();
        let hc = vec![("authorization", cred.as_str()), ("content-type", "application/json")];
        assert_eq!(call_raw(&mut app, "POST", "/client/v4/replication/sync", hc, push).await.0, StatusCode::OK);
        let push = serde_json::to_vec(&json!({ "node": "kix1", "role": "accelerate", "vouched": vouch("osa2") })).unwrap();
        assert_eq!(call_raw(&mut app, "POST", "/client/v4/replication/sync", h, push).await.0, StatusCode::OK);
        assert!(st.fleet.status("osa1", &version).is_none() && st.fleet.status("osa2", &version).is_none() && st.fleet.status("osa3", &version).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What a peer sends an accelerate node started with its credential has
    /// none of the configuration's secrets (crate::withheld); one that still
    /// holds the fleet's token (not upgraded yet) gets them all, as before.
    /// The credential node's version, of its copy less the secrets, counts
    /// as the peer's own.
    #[tokio::test]
    async fn an_accelerate_credential_is_sent_no_secret_and_counts_as_in_sync() {
        let dir = std::env::temp_dir().join(format!("fucf-api-withheld-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let zone = st.store.create_zone("example.com").unwrap().id;
        st.store.put_worker("w", Some("export default { fetch() { return new Response('x'); } }".into()), Some([("API_TOKEN".to_string(), "test-only-secret-var".to_string())].into())).unwrap();
        st.store
            .save_item::<crate::items::TransformRule>(&zone, None, json!({ "expression": "", "set_request_headers": { "x-origin-auth": "test-only-secret-header" } }), true)
            .unwrap();
        let settings = crate::edge::access::keys::AccessSettings { issuer: "https://idp.example.com".into(), client_id: "fucf".into(), client_secret: "test-only-secret-access".into(), ..Default::default() };
        st.store.set_access_settings_async(move |_| Ok(settings)).await.unwrap();
        let mut app = router(st.clone());
        let sync = |auth: String, node: &str, version: &str| (format!("/client/v4/replication/sync?since=0&since_accounts=0&node={node}&role=accelerate&version={version}&domains=%7B%7D"), auth);

        // with its credential: nothing secret, private signing keys included
        let cred = format!("Bearer {}", crate::fleetkey::issue("test-token", "tyo1").unwrap());
        let (uri, auth) = sync(cred.clone(), "tyo1", "x");
        let (sc, _, b) = call_raw(&mut app, "GET", &uri, vec![("authorization", auth.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let text = String::from_utf8_lossy(&b).into_owned();
        assert!(!text.contains("test-only-secret"), "{text}");
        assert!(!text.contains("pkcs8\":\"M"), "no private Access key: {text}");
        assert!(text.contains("x-origin-auth") && text.contains("API_TOKEN"), "the rest is there: {text}");
        // with the fleet's token (an accelerate node not upgraded yet): all of it, as before
        let (uri, auth) = sync("Bearer test-token".into(), "old1", "x");
        let (sc, _, b) = call_raw(&mut app, "GET", &uri, vec![("authorization", auth.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let text = String::from_utf8_lossy(&b).into_owned();
        assert!(text.contains("test-only-secret-var") && text.contains("test-only-secret-header") && text.contains("test-only-secret-access"));
        assert!(text.contains("pkcs8\":\"M"), "the private Access key: {text}");

        // what the credential node runs counts as in step with this node; anything else does not
        let (full, withheld) = st.store.withheld_version_async().await;
        assert_ne!(full, withheld);
        assert_eq!(full, st.store.version());
        let (uri, auth) = sync(cred.clone(), "tyo1", &withheld);
        assert_eq!(call_raw(&mut app, "GET", &uri, vec![("authorization", auth.as_str())], vec![]).await.0, StatusCode::OK);
        assert_eq!(st.fleet.status("tyo1", &full).unwrap()["in_sync"], true);
        let (uri, auth) = sync(cred.clone(), "tyo1", "0123456789abcdef01234567");
        assert_eq!(call_raw(&mut app, "GET", &uri, vec![("authorization", auth.as_str())], vec![]).await.0, StatusCode::OK);
        assert_eq!(st.fleet.status("tyo1", &full).unwrap()["version"], "0123456789abcdef01234567");
        // the token's node is not translated: its copy is the full one
        let (uri, auth) = sync("Bearer test-token".into(), "old1", &withheld);
        assert_eq!(call_raw(&mut app, "GET", &uri, vec![("authorization", auth.as_str())], vec![]).await.0, StatusCode::OK);
        assert_eq!(st.fleet.status("old1", &full).unwrap()["version"], json!(withheld));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `POST /replication/storage` is the fleet's: an administrator signed in
    /// to the panel is refused; an accelerate credential sends on only puts,
    /// deletes and queries of storage bound to a Worker accelerate nodes run
    /// (never the auth service's, never making or moving anything), and
    /// copies; the fleet's token does the rest.
    #[tokio::test]
    async fn storage_requests_are_the_fleets_and_an_accelerate_credential_only_sends_its_workers_writes() {
        let dir = std::env::temp_dir().join(format!("fucf-api-storage-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let admin = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let kv = st.edge.kv.get().unwrap().clone();
        let (bound, loose) = (kv.create_namespace("bound").unwrap(), kv.create_namespace("loose").unwrap());
        st.store.put_worker_async("site", Some("export default { fetch() { return new Response('ok') } }".into()), None).await.unwrap();
        // a Worker that needs a full node: its storage stays out of reach
        st.store.put_worker_async("vault", Some("export default { fetch() { return new Response('ok') } }".into()), None).await.unwrap();
        let secret_ns = kv.create_namespace("vaulted").unwrap();
        let mut vars = std::collections::BTreeMap::new();
        vars.insert("API_SECRET".to_string(), "x".to_string());
        st.store.patch_worker_bindings_async("vault", Some(vars), Some(std::collections::BTreeMap::from([("KV".into(), secret_ns.id.clone())])), None, None, None, None).await.unwrap();
        st.store.patch_worker_bindings_async("site", None, Some(std::collections::BTreeMap::from([("KV".into(), bound.id.clone())])), None, None, None, None).await.unwrap();
        let mut app = router(st.clone());
        let cred = format!("Bearer {}", crate::fleetkey::issue("test-token", "tyo1").unwrap());
        let put = |ns: &str| serde_json::to_vec(&json!({ "store": "kv", "op": "put", "ns_id": ns, "key": "k", "value_b64": "dg==" })).unwrap();
        async fn send(app: &mut Router, auth: String, body: Vec<u8>) -> (StatusCode, Value) {
            let h = vec![("authorization", auth.as_str()), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(app, "POST", "/client/v4/replication/storage", h, body).await;
            (sc, serde_json::from_slice::<Value>(&b).unwrap_or_default())
        }
        // not for a panel session, even an administrator's
        assert_eq!(send(&mut app, admin.clone(), put(&bound.id)).await.0, StatusCode::FORBIDDEN);
        // the credential: its Workers' writes
        let (sc, v) = send(&mut app, cred.clone(), put(&bound.id)).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        assert!(v["result"]["ok"]["sync"].is_object(), "{v}");
        assert_eq!(kv.get_with_metadata(&bound.id, "k").unwrap().unwrap().0.as_ref(), b"v");
        // not storage no Worker it runs is bound to, nor a full node's Worker's
        for ns in [&loose.id, &secret_ns.id] {
            assert_eq!(send(&mut app, cred.clone(), put(ns)).await.0, StatusCode::FORBIDDEN, "{ns}");
        }
        // nothing but writes and copies
        for body in [
            json!({ "store": "kv", "op": "create_ns", "title": "mine" }),
            json!({ "store": "kv", "op": "delete_ns", "ns_id": bound.id }),
            json!({ "store": "kv", "op": "copy_ns", "from": loose.id, "to": bound.id }),
            json!({ "store": "d1", "op": "create_db", "name": "mine" }),
            json!({ "store": "d1", "op": "takeover", "db_id": "x", "force": true }),
        ] {
            assert_eq!(send(&mut app, cred.clone(), serde_json::to_vec(&body).unwrap()).await.0, StatusCode::FORBIDDEN, "{body}");
        }
        // the fleet's token: everything, here a namespace made for the leader
        let (sc, v) = send(&mut app, "Bearer test-token".into(), serde_json::to_vec(&json!({ "store": "kv", "op": "create_ns", "title": "made", "owner": "u1" })).unwrap()).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        assert_eq!(v["result"]["ok"]["namespace"]["owner"], "u1");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `--auto-register` on an accelerate node with a credential: it may add
    /// its own record, as an accelerate node, and fill in the empty fields
    /// of that record only.
    #[tokio::test]
    async fn an_accelerate_credential_registers_only_its_own_node() {
        let dir = std::env::temp_dir().join(format!("fucf-api-acc-reg-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let bearer = format!("Bearer {}", crate::fleetkey::issue("test-token", "tyo1").unwrap());
        let h = vec![("authorization", bearer.as_str()), ("content-type", "application/json")];
        let other = st.store.save_node(None, json!({ "name": "au", "ipv4": "192.0.2.1" })).unwrap();
        // not another name, not a peer, nothing an administrator sets
        for body in [
            json!({ "name": "tyo2", "enabled": true, "auto_registered": true, "awaiting_probe": true }),
            json!({ "name": "tyo1", "role": "peer", "auto_registered": true, "awaiting_probe": true }),
            json!({ "name": "tyo1", "accel_hosts": ["*"], "auto_registered": true, "awaiting_probe": true }),
            json!({ "name": "tyo1", "auto_registered": true, "awaiting_probe": false }),
        ] {
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/nodes", h.clone(), serde_json::to_vec(&body).unwrap()).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "{body}: {}", String::from_utf8_lossy(&b));
        }
        let body = json!({ "name": "tyo1", "dc": 1, "enabled": true, "auto_registered": true, "awaiting_probe": true, "ipv4": "192.0.2.9", "colo": "NRT", "continents": ["AS"], "role": "accelerate" });
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/nodes", h.clone(), serde_json::to_vec(&body).unwrap()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let mine = st.store.list_nodes().into_iter().find(|n| n.name == "tyo1").unwrap();
        assert_eq!(mine.role, "accelerate");
        // once there, not again
        assert_eq!(call_raw(&mut app, "POST", "/client/v4/nodes", h.clone(), serde_json::to_vec(&body).unwrap()).await.0, StatusCode::FORBIDDEN);
        // its own empty fields; not a field that is set, not another node's
        let (sc, _, b) = call_raw(&mut app, "PATCH", &format!("/client/v4/nodes/{}", mine.id), h.clone(), br#"{"ipv6":"2001:db8::9"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(call_raw(&mut app, "PATCH", &format!("/client/v4/nodes/{}", mine.id), h.clone(), br#"{"ipv4":"198.51.100.1"}"#.to_vec()).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call_raw(&mut app, "PATCH", &format!("/client/v4/nodes/{}", mine.id), h.clone(), br#"{"enabled":false}"#.to_vec()).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call_raw(&mut app, "PATCH", &format!("/client/v4/nodes/{}", other.id), h.clone(), br#"{"ipv6":"2001:db8::1"}"#.to_vec()).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call_raw(&mut app, "DELETE", &format!("/client/v4/nodes/{}", other.id), h.clone(), vec![]).await.0, StatusCode::FORBIDDEN);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn rulesets_answer_on_cloudflare_paths_and_tokens_need_the_phase_permission() {
        let dir = std::env::temp_dir().join(format!("fucf-api-rulesets-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let session = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => token,
            _ => panic!("expected signed in"),
        };
        let zone = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.net").unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let as_session = format!("Bearer {session}");
        let z = zone.id.clone();
        let base = format!("/client/v4/zones/{z}/rulesets");

        // the fleet's own token can do everything
        let fw = json!({ "phase": "http_request_firewall_custom", "kind": "zone", "name": "default",
            "rules": [{ "action": "block", "expression": "ip.src eq 192.0.2.1" }] });
        let (sc, b) = call(&mut app, "POST", &base, fw.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let fw_id = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let rule_id = json_of(&b)["result"]["rules"][0]["id"].as_str().unwrap().to_string();
        assert_eq!(st.store.items::<FirewallRule>(&z).unwrap()[0].meta.id, rule_id);
        let (sc, b) = call(&mut app, "GET", &base, vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json_of(&b)["result"][0]["id"], json!(fw_id));
        let (sc, b) = call(&mut app, "GET", &format!("{base}/phases/http_request_firewall_custom/entrypoint"), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["id"].clone()), (StatusCode::OK, json!(fw_id)));
        let (sc, b) = call(&mut app, "PATCH", &format!("{base}/{fw_id}/rules/{rule_id}"), br#"{"action":"log"}"#.to_vec()).await;
        assert_eq!((sc, json_of(&b)["result"]["rules"][0]["action"].clone()), (StatusCode::OK, json!("log")));
        let (sc, b) = call(&mut app, "GET", &format!("{base}/phases/http_request_firewall_managed/entrypoint"), vec![]).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        let (sc, _) = call(&mut app, "GET", &format!("/client/v4/zones/{}/rulesets/{fw_id}", other.id), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "a ruleset id belongs to one zone");
        let (sc, b) = call(&mut app, "PUT", &format!("{base}/{fw_id}"), br#"{"rules":[{"action":"nonsense","expression":"true"}]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        assert!(json_of(&b)["errors"][0]["message"].as_str().unwrap().contains("rules[0].action"));
        let (sc, _) = call(&mut app, "PUT", &format!("{base}/{fw_id}"), b"not json".to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);

        // a token for the firewall of this zone only
        let spec = json!({
            "name": "firewall only",
            "policies": [{
                "effect": "allow",
                "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" },
                "permission_groups": [{ "name": "Firewall Services Write" }],
            }],
        });
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", &as_session), ("content-type", "application/json")], spec.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let bearer = format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap());
        let auth = || vec![("authorization", bearer.as_str()), ("content-type", "application/json")];
        let transform = json!({ "phase": "http_request_late_transform",
            "rules": [{ "action": "rewrite", "expression": "true", "action_parameters": { "headers": { "x-a": { "operation": "set", "value": "1" } } } }] });

        let (sc, _, _) = call_raw(&mut app, "GET", &base, auth(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "DELETE", &format!("{base}/{fw_id}/rules/{rule_id}"), auth(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "POST", &base, auth(), transform.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "creating a transform ruleset needs the transform permission too");
        let (sc, _, _) = call_raw(&mut app, "PUT", &format!("{base}/phases/http_request_late_transform/entrypoint"), auth(), json!({ "rules": [] }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        let late = crate::rulesets::ruleset_id(&z, "http_request_late_transform");
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("{base}/{late}"), auth(), vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "by id too");
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("/client/v4/zones/{}/rulesets", other.id), auth(), vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "another zone");
        assert!(st.store.items::<TransformRule>(&z).unwrap().is_empty());

        // a token for transform rules only: its phase yes, creating through the firewall-only path no
        let spec = json!({
            "name": "transform only",
            "policies": [{
                "effect": "allow",
                "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" },
                "permission_groups": [{ "name": "Transform Rules Write" }],
            }],
        });
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", &as_session), ("content-type", "application/json")], spec.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        let bearer2 = format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap());
        let auth2 = || vec![("authorization", bearer2.as_str()), ("content-type", "application/json")];
        let (sc, _, _) = call_raw(&mut app, "POST", &base, auth2(), transform.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        let (sc, _, b) = call_raw(&mut app, "PUT", &format!("{base}/phases/http_request_late_transform/entrypoint"), auth2(), transform.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("{base}/{fw_id}"), auth2(), vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        assert_eq!(st.store.items::<TransformRule>(&z).unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn waiting_rooms_are_managed_per_zone_and_need_their_own_permission() {
        let dir = std::env::temp_dir().join(format!("fucf-api-waiting-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.accounts.create_user("viewer@example.com", Role::Viewer, Some("strong-pass-123"), "viewer@example.com", &Client::default()).unwrap();
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let (admin, viewer) = (session("admin@example.com"), session("viewer@example.com"));
        let zone = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.net").unwrap();
        let z = zone.id.clone();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let rooms = format!("/client/v4/zones/{z}/waiting_rooms");
        let room = json!({ "name": "shop", "host": "www.example.com", "path_prefix": "/shop", "total_active_users": 100, "new_users_per_minute": 20, "session_minutes": 10 });

        let (sc, b) = call(&mut app, "POST", &rooms, room.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = json_of(&b)["result"].clone();
        let id = r["id"].as_str().unwrap().to_string();
        assert_eq!((r["zone_id"].clone(), r["enabled"].clone(), r["session_minutes"].clone()), (json!(z), json!(true), json!(10)));
        assert!(r.get("sync").is_none());
        let (sc, b) = call(&mut app, "POST", &rooms, room.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::CONFLICT, "one enabled room per host and path: {}", String::from_utf8_lossy(&b));
        for bad in [
            b"not json".to_vec(),
            json!({ "name": "x", "host": "www.example.net", "total_active_users": 1, "new_users_per_minute": 1 }).to_string().into_bytes(),
            json!({ "name": "x", "host": "example.com", "path_prefix": "x", "total_active_users": 1, "new_users_per_minute": 1 }).to_string().into_bytes(),
            json!({ "name": "x", "host": "example.com", "total_active_users": 1, "new_users_per_minute": 2 }).to_string().into_bytes(),
        ] {
            let (sc, b) = call(&mut app, "POST", &rooms, bad).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        }
        let (_, b) = call(&mut app, "GET", &rooms, vec![]).await;
        assert_eq!(json_of(&b)["result"].as_array().unwrap().len(), 1);
        let (sc, b) = call(&mut app, "PATCH", &format!("{rooms}/{id}"), br#"{"enabled":false}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!((json_of(&b)["result"]["enabled"].clone(), json_of(&b)["result"]["path_prefix"].clone()), (json!(false), json!("/shop")));
        assert!(st.store.snapshot().zones["example.com"].waiting_rooms.is_empty(), "a disabled room is not served");
        let (sc, _) = call(&mut app, "PUT", &format!("{rooms}/{id}"), json!({ "name": "only a name" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "a replace needs the limits again");
        let (sc, _) = call(&mut app, "GET", &format!("/client/v4/zones/{}/waiting_rooms/{id}", other.id), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "a room belongs to one zone");
        let (sc, _) = call(&mut app, "DELETE", &format!("/client/v4/zones/{}/waiting_rooms/{id}", other.id), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _) = call(&mut app, "GET", &format!("{rooms}/no-such-room"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _) = call(&mut app, "GET", "/client/v4/zones/no-such-zone/waiting_rooms", vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // panel roles: a viewer reads, does not write
        give(&st, &z, "viewer@example.com").await;
        let h = vec![("authorization", viewer.as_str()), ("content-type", "application/json")];
        let (sc, _, _) = call_raw(&mut app, "GET", &rooms, h.clone(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "DELETE", &format!("{rooms}/{id}"), h, vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);

        // tokens: neither firewall nor zone settings will do; reading is not writing; one zone is not another
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let h = vec![("authorization", admin.as_str()), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", h, spec.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let firewall = token("Firewall Services Write").await;
        let settings = token("Zone Settings Write").await;
        let read = token("Waiting Rooms Read").await;
        let write = token("Waiting Rooms Write").await;
        let mut as_token = async |bearer: &str, method: &str, path: &str, body: Vec<u8>| {
            call_raw(&mut app, method, path, vec![("authorization", bearer), ("content-type", "application/json")], body).await.0
        };
        let new_room = json!({ "name": "blog", "host": "example.com", "path_prefix": "/blog", "total_active_users": 5, "new_users_per_minute": 5 }).to_string();
        for bearer in [&firewall, &settings] {
            assert_eq!(as_token(bearer, "GET", &rooms, vec![]).await, StatusCode::FORBIDDEN);
            assert_eq!(as_token(bearer, "POST", &rooms, new_room.clone().into_bytes()).await, StatusCode::FORBIDDEN);
        }
        assert_eq!(as_token(&read, "GET", &rooms, vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "GET", &format!("{rooms}/{id}"), vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "POST", &rooms, new_room.clone().into_bytes()).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&read, "PATCH", &format!("{rooms}/{id}"), br#"{"enabled":true}"#.to_vec()).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&read, "DELETE", &format!("{rooms}/{id}"), vec![]).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&write, "GET", &format!("/client/v4/zones/{}/waiting_rooms", other.id), vec![]).await, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(as_token(&write, "POST", &rooms, new_room.clone().into_bytes()).await, StatusCode::OK);
        assert_eq!(as_token(&write, "DELETE", &format!("{rooms}/{id}"), vec![]).await, StatusCode::OK);
        assert_eq!(st.store.items::<crate::edge::waiting::WaitingRoom>(&z).unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_zones_owner_writes_its_snippets_another_user_sees_none_and_a_viewer_only_reads() {
        use crate::workers::snippets::Snippet;
        let dir = std::env::temp_dir().join(format!("fucf-api-snippets-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        for (email, role) in [("admin@example.com", Role::Admin), ("alice@example.com", Role::Editor), ("bob@example.com", Role::Editor), ("viewer@example.com", Role::Viewer)] {
            st.accounts.create_user(email, role, Some("strong-pass-123"), email, &Client::default()).unwrap();
        }
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let alice_zone = st.store.create_zone("example.com").unwrap().id;
        let bob_zone = st.store.create_zone("example.org").unwrap().id;
        give(&st, &alice_zone, "alice@example.com").await;
        give(&st, &bob_zone, "bob@example.com").await;
        let (alice, bob, admin, viewer) = (session("alice@example.com"), session("bob@example.com"), session("admin@example.com"), session("viewer@example.com"));
        let mut ask = async |bearer: &str, method: &str, path: &str, body: Value| {
            let body = if body.is_null() { vec![] } else { body.to_string().into_bytes() };
            let (sc, _, b) = call_raw(&mut app, method, &format!("/client/v4{path}"), vec![("authorization", bearer), ("content-type", "application/json")], body).await;
            (sc, b)
        };
        let list = format!("/zones/{alice_zone}/snippets");
        let script = "export default { request(r) { r.headers.set('x-from-edge', '1'); } };";

        // the owner, who is no administrator, writes them
        let (sc, b) = ask(&alice, "POST", &list, json!({ "name": "tag", "expression": "http.host eq \"www.example.com\"", "script": script })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let s = json_of(&b)["result"].clone();
        let id = s["id"].as_str().unwrap().to_string();
        assert_eq!((s["zone_id"].clone(), s["enabled"].clone(), s["on_error"].clone()), (json!(alice_zone), json!(true), json!("fail")));
        assert!(s.get("sync").is_none());
        let (sc, _) = ask(&alice, "POST", &list, json!({ "name": "tag", "script": script })).await;
        assert_eq!(sc, StatusCode::CONFLICT, "names are unique in the zone");
        for bad in [
            json!({ "name": "Bad Name", "script": script }),
            json!({ "name": "x", "script": "" }),
            json!({ "name": "x", "script": "export default {" }),
            json!({ "name": "x", "script": "x".repeat(32 * 1024 + 1) }),
            json!({ "name": "x", "script": script, "expression": "http.nope eq 1" }),
            json!({ "name": "x", "script": script, "on_error": "ignore" }),
        ] {
            let (sc, b) = ask(&alice, "POST", &list, bad.clone()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, b) = ask(&alice, "PATCH", &format!("{list}/{id}"), json!({ "on_error": "continue", "enabled": false })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["on_error"], json!("continue"));
        assert!(st.store.snapshot().zones["example.com"].snippets.is_empty(), "a disabled snippet does not run");
        let (sc, _) = ask(&alice, "PATCH", &format!("{list}/{id}"), json!({ "enabled": true })).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(st.store.snapshot().zones["example.com"].snippets.len(), 1);
        let (sc, b) = ask(&alice, "GET", &list, Value::Null).await;
        assert_eq!((sc, json_of(&b)["result"].as_array().unwrap().len()), (StatusCode::OK, 1));
        let (sc, _) = ask(&alice, "GET", &format!("{list}/no-such-snippet"), Value::Null).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        // unlike a route to the administrators' Worker, which is not there for her
        let (sc, _) = ask(&alice, "POST", &format!("/zones/{alice_zone}/workers/routes"), json!({ "pattern": "example.com/*", "script": "w" })).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // another user: neither the zone nor its snippets are there, under any id
        for (method, path) in [("GET", list.clone()), ("POST", list.clone()), ("GET", format!("{list}/{id}")), ("PATCH", format!("{list}/{id}")), ("DELETE", format!("{list}/{id}"))] {
            let (sc, _) = ask(&bob, method, &path, json!({ "name": "bob", "script": script })).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }
        for method in ["GET", "PATCH", "DELETE"] {
            let (sc, _) = ask(&bob, method, &format!("/zones/{bob_zone}/snippets/{id}"), json!({ "enabled": false })).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "an id of another zone in one's own: {method}");
        }
        let (sc, _) = ask(&bob, "POST", &format!("/zones/{bob_zone}/snippets"), json!({ "name": "bob", "script": script })).await;
        assert_eq!(sc, StatusCode::OK, "in their own zone they may");

        // a viewer of the zone reads and does not write
        give(&st, &alice_zone, "viewer@example.com").await;
        let (sc, _) = ask(&viewer, "GET", &list, Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        for (method, path) in [("POST", list.clone()), ("PATCH", format!("{list}/{id}")), ("PUT", format!("{list}/{id}")), ("DELETE", format!("{list}/{id}"))] {
            let (sc, _) = ask(&viewer, method, &path, json!({ "name": "v", "script": script })).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "{method}");
        }
        give(&st, &alice_zone, "alice@example.com").await;

        // tokens: their own permission, read is not write, one zone is not another
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{alice_zone}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let (sc, b) = ask(&admin, "POST", "/user/tokens", spec).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let transform = token("Transform Rules Write").await;
        let workers = token("Workers Routes Write").await;
        let read = token("Snippets Read").await;
        let write = token("Snippets Write").await;
        let new = json!({ "name": "other", "script": script });
        for bearer in [&transform, &workers] {
            assert_eq!(ask(bearer, "GET", &list, Value::Null).await.0, StatusCode::FORBIDDEN);
            assert_eq!(ask(bearer, "POST", &list, new.clone()).await.0, StatusCode::FORBIDDEN);
        }
        assert_eq!(ask(&read, "GET", &list, Value::Null).await.0, StatusCode::OK);
        assert_eq!(ask(&read, "GET", &format!("{list}/{id}"), Value::Null).await.0, StatusCode::OK);
        assert_eq!(ask(&read, "POST", &list, new.clone()).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&read, "DELETE", &format!("{list}/{id}"), Value::Null).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&write, "GET", &format!("/zones/{bob_zone}/snippets"), Value::Null).await.0, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(ask(&write, "POST", &list, new).await.0, StatusCode::OK);
        assert_eq!(ask(&write, "DELETE", &format!("{list}/{id}"), Value::Null).await.0, StatusCode::OK);
        let left: Vec<String> = st.store.items::<Snippet>(&alice_zone).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(left, ["other"]);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_sending_node_takes_mail_from_the_fleet_only() {
        let dir = std::env::temp_dir().join(format!("fucf-api-mailout-{}", uuid::Uuid::new_v4().simple()));
        let (mx, taken) = crate::mail::tests::exchanger().await;
        let mut inner = Arc::try_unwrap(make_test_state(&dir, crate::sync::NodeRole::Peer)).ok().unwrap();
        inner.outbound = Some(Arc::new(crate::mail_out::Outbound::new(inner.store.clone(), vec![], None).unwrap().named("au").sending_to(mx)));
        let st = Arc::new(inner);
        st.store.create_zone("example.com").unwrap();
        let au = st.store.save_node(None, json!({ "name": "au", "ipv4": "192.0.2.1" })).unwrap();
        let mut app = router(st.clone());
        let path = "/client/v4/replication/mail?from=noreply%40example.com&to=a%40dest.example";
        let message = b"From: noreply@example.com\r\nSubject: hi\r\n\r\nhi\r\n".to_vec();
        // not marked to send the fleet's mail: it says so, and sends nothing
        let (sc, _) = call(&mut app, "POST", path, message.clone()).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        st.store.save_node(Some(&au.id), json!({ "mail_send": true })).unwrap();
        let (sc, b) = call(&mut app, "POST", path, message.clone()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!((r["result"]["node"].as_str(), r["result"]["sent"].as_bool()), (Some("au"), Some(true)));
        assert_eq!(taken.lock().unwrap().len(), 1);
        // not from an address of the fleet's zones: refused
        let (sc, _) = call(&mut app, "POST", "/client/v4/replication/mail?from=x%40elsewhere.example&to=a%40dest.example", message.clone()).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        // nobody but the fleet's nodes hands mail over
        let (sc, _, _) = call_raw(&mut app, "POST", path, vec![], message).await;
        assert!(sc == StatusCode::UNAUTHORIZED || sc == StatusCode::FORBIDDEN, "{sc}");
        assert_eq!(taken.lock().unwrap().len(), 1);
        // the zone's mail settings suggest the sending node's address in its SPF
        let zone = st.store.list_zones().into_iter().find(|z| z.name == "example.com").unwrap().id;
        let (_, b) = call(&mut app, "GET", &format!("/client/v4/zones/{zone}/email"), vec![]).await;
        let v: Value = serde_json::from_slice::<Value>(&b).unwrap()["result"].clone();
        assert!(v["needed_records"].as_array().unwrap().iter().any(|r| r["content"] == "v=spf1 mx ip4:192.0.2.1 -all"), "{v}");
        assert!(v["needed_records"].as_array().unwrap().iter().any(|r| r["name"] == "_dmarc.example.com"), "{v}");
        let rec = json!({ "type": "TXT", "name": "example.com", "content": "v=spf1 mx ~all" });
        call(&mut app, "POST", &format!("/client/v4/zones/{zone}/dns_records"), rec.to_string().into_bytes()).await;
        let (_, b) = call(&mut app, "GET", &format!("/client/v4/zones/{zone}/email"), vec![]).await;
        let v: Value = serde_json::from_slice::<Value>(&b).unwrap()["result"].clone();
        assert_eq!((v["spf_suggested"].as_str(), v["spf_missing_senders"][0].as_str()), (Some("v=spf1 mx ip4:192.0.2.1 ~all"), Some("au")), "{v}");
        let (_, b) = call(&mut app, "GET", "/client/v4/email/status", vec![]).await;
        let v: Value = serde_json::from_slice::<Value>(&b).unwrap()["result"].clone();
        assert_eq!((v["outbound"]["way"].as_str(), v["senders"][0]["name"].as_str()), (Some("direct"), Some("au")), "{v}");
        // a test message: says why it cannot go, then goes signed by the administrators' zone
        let (sc, b) = call(&mut app, "POST", "/client/v4/email/test", br#"{"to":"Me@Dest.example"}"#.to_vec()).await;
        assert!(sc == StatusCode::BAD_REQUEST && String::from_utf8_lossy(&b).contains("DKIM"), "{sc} {}", String::from_utf8_lossy(&b));
        let body = json!({ "dkim_selector": "fucf", "dkim_private_key": crate::dkim::test_keys::rsa_2048() });
        crate::dkim::patch(&st.store, &zone, &body).await.unwrap();
        let (_, b) = call(&mut app, "POST", "/client/v4/email/test", br#"{"to":"Me@Dest.example"}"#.to_vec()).await;
        let v: Value = serde_json::from_slice::<Value>(&b).unwrap()["result"].clone();
        assert_eq!((v["sent"].as_bool(), v["from"].as_str(), v["to"].as_str()), (Some(true), Some("test@example.com"), Some("me@dest.example")), "{v}");
        let (_, to, data) = taken.lock().unwrap().pop().unwrap();
        assert_eq!(to, ["me@dest.example"]);
        assert!(crate::mail_out::text_of(&data).contains("测试信") || data.contains("Subject: =?UTF-8?B?"), "{data}");
        let (sc, _) = call(&mut app, "POST", "/client/v4/email/test", br#"{"to":"not an address"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_destination_is_verified_by_the_link_mailed_to_it_and_users_see_only_theirs() {
        let dir = std::env::temp_dir().join(format!("fucf-api-dest-{}", uuid::Uuid::new_v4().simple()));
        let (mx, taken) = crate::mail::tests::exchanger().await;
        let mut inner = Arc::try_unwrap(make_test_state(&dir, crate::sync::NodeRole::Peer)).ok().unwrap();
        inner.panel_host = Some("panel.example.com".into());
        inner.mail = Some(Arc::new(crate::mail::Mail::new(inner.store.clone(), b"secret", vec!["mx.example.com".into()], None).unwrap().sending_to(mx)));
        let st = Arc::new(inner);
        for (email, role) in [("admin@example.com", Role::Admin), ("alice@example.com", Role::Editor), ("bob@example.com", Role::Editor)] {
            st.accounts.create_user(email, role, Some("strong-pass-123"), email, &Client::default()).unwrap();
        }
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let admins_zone = st.store.create_zone("example.com").unwrap().id;
        let alice_zone = st.store.create_zone("alice.example").unwrap().id;
        give(&st, &alice_zone, "alice@example.com").await;
        let (alice, bob, admin) = (session("alice@example.com"), session("bob@example.com"), session("admin@example.com"));
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let mut ask = async |bearer: &str, method: &str, path: &str, body: Value| {
            let body = if body.is_null() { vec![] } else { body.to_string().into_bytes() };
            let headers = if bearer.is_empty() { vec![] } else { vec![("authorization", bearer), ("content-type", "application/json")] };
            let (sc, _, b) = call_raw(&mut app, method, path, headers, body).await;
            (sc, b)
        };
        let base = format!("/client/v4/accounts/{}/email/routing/addresses", crate::tokens::account_id());

        // with no key to sign it, no mail goes: the address waits, and the answer says why
        let (sc, b) = ask(&alice, "POST", &base, json!({ "email": "Alice@Home.example" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["status"].clone(), r["verified"].clone(), r["verification"]["sent"].clone()), (json!("pending"), Value::Null, json!(false)));
        assert!(r["verification"]["reason"].as_str().unwrap().contains("DKIM"), "{r}");
        assert!(r.get("token_sha256").is_none() && taken.lock().unwrap().is_empty());
        let body = json!({ "dkim_selector": "fucf", "dkim_private_key": crate::dkim::test_keys::rsa_2048() });
        crate::dkim::patch(&st.store, &admins_zone, &body).await.unwrap();
        // asking again sends it at once (the link that could not go was forgotten)
        let (sc, b) = ask(&alice, "POST", &base, json!({ "email": "alice@home.example" })).await;
        let r = json_of(&b)["result"].clone();
        assert_eq!((sc, r["verification"]["sent"].clone(), r["verification"]["from"].clone()), (StatusCode::OK, json!(true), json!("verify@example.com")), "{r}");
        let id = r["id"].as_str().unwrap().to_string();
        let (_, to, data) = taken.lock().unwrap().pop().unwrap();
        assert_eq!(to, ["Alice@home.example"]);
        let link = crate::mail_out::text_of(&data).lines().find(|l| l.starts_with("https://panel.example.com/client/v4/email/verify?")).unwrap().to_string();
        let path = link.strip_prefix("https://panel.example.com").unwrap().to_string();
        // and not again right away
        let (_, b) = ask(&alice, "POST", &base, json!({ "email": "alice@home.example" })).await;
        assert_eq!(json_of(&b)["result"]["verification"]["sent"], json!(false));

        // only the owner sees it; nobody but an administrator sets it verified by saying so
        let (_, b) = ask(&bob, "GET", &base, Value::Null).await;
        assert_eq!(json_of(&b)["result"], json!([]));
        for (method, body) in [("GET", Value::Null), ("DELETE", Value::Null), ("PATCH", json!({ "verified": true }))] {
            assert_eq!(ask(&bob, method, &format!("{base}/{id}"), body).await.0, StatusCode::NOT_FOUND, "{method}");
        }
        assert_eq!(ask(&alice, "PATCH", &format!("{base}/{id}"), json!({ "verified": true })).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&alice, "POST", &base, json!({ "email": "x@y.example", "verified": true })).await.0, StatusCode::BAD_REQUEST);
        assert!(!st.store.is_verified_destination(st.store.get_email_address(&id).unwrap().owner.as_deref(), "alice@home.example"));

        // opening the link only shows a button; pressing it verifies; a wrong secret does nothing
        let (sc, b) = ask("", "GET", &path, Value::Null).await;
        let page = String::from_utf8_lossy(&b).to_string();
        assert!(sc == StatusCode::OK && page.contains("method=\"post\"") && page.contains("Alice@home.example"), "{page}");
        assert_eq!(st.store.get_email_address(&id).unwrap().verified, None);
        let wrong = path.rsplit_once("token=").map(|(a, _)| format!("{a}token=wrong")).unwrap();
        assert_eq!(ask("", "POST", &wrong, Value::Null).await.0, StatusCode::NOT_FOUND);
        let (sc, b) = ask("", "POST", &path, Value::Null).await;
        assert!(sc == StatusCode::OK && String::from_utf8_lossy(&b).contains("is confirmed"));
        let (_, b) = ask(&alice, "GET", &format!("{base}/{id}"), Value::Null).await;
        assert_eq!(json_of(&b)["result"]["status"], json!("verified"));

        // a rule to a new destination adds it and sends its link, as Cloudflare does
        let (sc, b) = ask(&alice, "POST", &format!("/client/v4/zones/{alice_zone}/email/rules"), json!({ "address": "hi", "destinations": ["alice@home.example", "friend@else.example"] })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let pending = json_of(&b)["result"]["destinations_pending"].clone();
        assert_eq!((pending[0]["email"].clone(), pending[0]["verification"]["sent"].clone(), pending.as_array().unwrap().len()), (json!("friend@else.example"), json!(true), 1));
        assert_eq!(taken.lock().unwrap().pop().unwrap().1, ["friend@else.example"]);
        let (_, b) = ask(&alice, "GET", &base, Value::Null).await;
        assert_eq!(json_of(&b)["result"].as_array().unwrap().len(), 2);

        // an administrator's own: verified by saying so, with no mail; a token for addresses alone
        let (_, b) = ask(&admin, "POST", &base, json!({ "email": "ops@else.example", "verified": true })).await;
        assert_eq!((json_of(&b)["result"]["status"].clone(), json_of(&b)["result"]["verification"].clone()), (json!("verified"), Value::Null));
        assert!(taken.lock().unwrap().is_empty());
        assert_eq!(crate::tokens::need("/email/routing/addresses/x"), crate::tokens::Need::Account(crate::tokens::Area::EmailAddresses));
        assert!(!crate::tenancy::admins_only(false, "/email/routing/addresses"));
        assert_eq!(ask(&alice, "DELETE", &format!("{base}/{id}"), Value::Null).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn tunnels_belong_to_whoever_made_them_and_their_token_is_shown_once() {
        let dir = std::env::temp_dir().join(format!("fucf-api-tunnels-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        for (email, role) in [("admin@example.com", Role::Admin), ("alice@example.com", Role::Editor), ("bob@example.com", Role::Editor), ("viewer@example.com", Role::Viewer)] {
            st.accounts.create_user(email, role, Some("strong-pass-123"), email, &Client::default()).unwrap();
        }
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let alice_zone = st.store.create_zone("example.com").unwrap().id;
        let bob_zone = st.store.create_zone("example.org").unwrap().id;
        give(&st, &alice_zone, "alice@example.com").await;
        give(&st, &bob_zone, "bob@example.com").await;
        let (alice, bob, admin, viewer) = (session("alice@example.com"), session("bob@example.com"), session("admin@example.com"), session("viewer@example.com"));
        let mut ask = async |bearer: &str, method: &str, path: &str, body: Value| {
            let body = if body.is_null() { vec![] } else { body.to_string().into_bytes() };
            let (sc, _, b) = call_raw(&mut app, method, &format!("/client/v4{path}"), vec![("authorization", bearer), ("content-type", "application/json")], body).await;
            (sc, b)
        };
        let base = format!("/accounts/{}/cfd_tunnel", crate::tokens::account_id());
        let ingress = json!([{ "hostname": "home.example.com", "service": "http://127.0.0.1:8080" }, { "service": "http_status:404" }]);

        // a user makes one: the token once, its secret's digest nowhere
        let (sc, b) = ask(&alice, "POST", &base, json!({ "name": "home", "connect_host": "edge.example.com", "ingress": ingress })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let created = json_of(&b)["result"].clone();
        let id = created["id"].as_str().unwrap().to_string();
        let token = created["token"].as_str().unwrap().to_string();
        let decoded = crate::tunnel::Token::decode(&token).unwrap();
        assert_eq!((decoded.tunnel.as_str(), decoded.host.as_str()), (id.as_str(), "edge.example.com"));
        assert_eq!(crate::tunnel::digest(&decoded.secret), st.store.get_tunnel(&id).unwrap().secret_sha256);
        assert_eq!(created["status"], json!("inactive"));
        for path in [format!("{base}/{id}"), base.clone(), format!("{base}/{id}/configurations"), format!("{base}/{id}/connections")] {
            let (sc, b) = ask(&alice, "GET", &path, Value::Null).await;
            let text = String::from_utf8_lossy(&b);
            assert_eq!(sc, StatusCode::OK, "{path}: {text}");
            assert!(!text.contains(&decoded.secret) && !text.contains(&st.store.get_tunnel(&id).unwrap().secret_sha256) && !text.contains("\"token\""), "{path}: {text}");
        }
        let (sc, b) = ask(&alice, "GET", &format!("{base}/{id}/configurations"), Value::Null).await;
        assert_eq!((sc, json_of(&b)["result"]["config"]["ingress"][0]["hostname"].clone()), (StatusCode::OK, json!("home.example.com")));
        let (sc, _) = ask(&alice, "GET", &format!("{base}/{id}/token"), Value::Null).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "shown once");
        // a rotation: a new token, the old one no longer matches
        let (sc, b) = ask(&alice, "POST", &format!("{base}/{id}/token"), Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        let rotated = crate::tunnel::Token::decode(json_of(&b)["result"].as_str().unwrap()).unwrap();
        assert_ne!(rotated.secret, decoded.secret);
        assert_eq!(crate::tunnel::digest(&rotated.secret), st.store.get_tunnel(&id).unwrap().secret_sha256);
        // the plain path works as the account path does
        let (sc, b) = ask(&alice, "GET", "/cfd_tunnel", Value::Null).await;
        assert_eq!((sc, json_of(&b)["result"].as_array().unwrap().len()), (StatusCode::OK, 1));
        let (sc, _) = ask(&alice, "GET", "/accounts/0000/cfd_tunnel", Value::Null).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "another account");

        // what a tunnel may not be
        for bad in [
            json!({ "name": "", "connect_host": "edge.example.com" }),
            json!({ "name": "home", "connect_host": "edge.example.com" }),
            json!({ "name": "x", "connect_host": "not a host" }),
            json!({ "name": "x" }),
            json!({ "name": "x", "connect_host": "edge.example.com", "tunnel_secret": "AAAA" }),
            json!({ "name": "x", "connect_host": "edge.example.com", "config_src": "local" }),
            json!({ "name": "x", "connect_host": "edge.example.com", "colour": "red" }),
            json!({ "name": "x", "connect_host": "edge.example.com", "ingress": [{ "hostname": "a.example.com", "service": "ftp://127.0.0.1" }] }),
            json!({ "name": "x", "connect_host": "edge.example.com", "ingress": [{ "hostname": "a.example.com", "path": "(", "service": "http://127.0.0.1" }] }),
            json!({ "name": "x", "connect_host": "edge.example.com", "ingress": (0..=crate::tunnel::MAX_RULES).map(|i| json!({ "hostname": format!("h{i}.example.com"), "service": "http://127.0.0.1:1" })).collect::<Vec<_>>() }),
            // a name of another user's zone
            json!({ "name": "x", "connect_host": "edge.example.com", "ingress": [{ "hostname": "www.example.org", "service": "http://127.0.0.1:1" }] }),
            json!({ "name": "x", "connect_host": "edge.example.com", "ingress": [{ "hostname": "*.example.org", "service": "http://127.0.0.1:1" }] }),
        ] {
            let (sc, b) = ask(&alice, "POST", &base, bad.clone()).await;
            assert!(sc == StatusCode::BAD_REQUEST || sc == StatusCode::CONFLICT, "{bad}: {sc} {}", String::from_utf8_lossy(&b));
        }
        let (sc, _) = ask(&alice, "PUT", &format!("{base}/{id}/configurations"), json!({ "config": { "ingress": [{ "hostname": "x.example.org", "service": "http://127.0.0.1:1" }] } })).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, b) = ask(&alice, "PUT", &format!("{base}/{id}/configurations"), json!({ "config": { "ingress": [{ "hostname": "*.example.com", "service": "https://127.0.0.1:8443", "originRequest": { "noTLSVerify": true } }] } })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));

        // another user: none of it exists; a viewer does not write
        for (method, path) in [("GET", format!("{base}/{id}")), ("PATCH", format!("{base}/{id}")), ("DELETE", format!("{base}/{id}")), ("GET", format!("{base}/{id}/configurations")), ("PUT", format!("{base}/{id}/configurations")), ("POST", format!("{base}/{id}/token")), ("GET", format!("{base}/{id}/connections"))] {
            let (sc, _) = ask(&bob, method, &path, json!({ "name": "mine", "config": { "ingress": [] } })).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }
        let (sc, b) = ask(&bob, "GET", &base, Value::Null).await;
        assert_eq!((sc, json_of(&b)["result"].as_array().unwrap().len()), (StatusCode::OK, 0));
        for (method, path) in [("POST", base.clone()), ("PATCH", format!("{base}/{id}")), ("POST", format!("{base}/{id}/token")), ("DELETE", format!("{base}/{id}"))] {
            let (sc, _) = ask(&viewer, method, &path, json!({ "name": "v", "connect_host": "edge.example.com" })).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "{method} {path}");
        }
        // the administrators see it
        let (sc, b) = ask(&admin, "GET", &base, Value::Null).await;
        assert_eq!((sc, json_of(&b)["result"].as_array().unwrap().len()), (StatusCode::OK, 1));
        assert_eq!(json_of(&b)["result"][0]["owner"]["id"], json!(st.accounts.users().iter().find(|u| u["email"] == "alice@example.com").unwrap()["id"]));

        // records: the owner's tunnel for the owner's zone only
        let record = |tunnel: &str, mode: &str| json!({ "type": "A", "name": "home", "content": "192.0.2.10", "proxied": true, "origin": { "tunnel": tunnel, "tunnel_mode": mode } });
        let (sc, b) = ask(&bob, "POST", &format!("/zones/{bob_zone}/dns_records"), record(&id, "only")).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "another user's tunnel: {}", String::from_utf8_lossy(&b));
        let (sc, b) = ask(&alice, "POST", &format!("/zones/{alice_zone}/dns_records"), record(&id, "only")).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let rec_id = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        assert_eq!(json_of(&b)["result"]["origin"]["tunnel"], json!(id));
        // a DDNS client written for Cloudflare: GET the record, set the content, PUT it back
        // with Cloudflare's fields only. The origin options (the fallback tunnel, the port) stay.
        let records = format!("/zones/{alice_zone}/dns_records");
        let (sc, b) = ask(&alice, "POST", &records, json!({ "type": "A", "name": "nas", "content": "192.0.2.20", "proxied": true, "origin": { "tunnel": id, "tunnel_mode": "fallback", "port": 5667, "scheme": "https" } })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let nas = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let kept = json!({ "tunnel": id, "tunnel_mode": "fallback", "port": 5667, "scheme": "https" });
        let (sc, b) = ask(&alice, "PUT", &format!("{records}/{nas}"), json!({ "type": "A", "name": "nas", "content": "192.0.2.21", "proxied": true, "ttl": 1, "comment": "" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!((&json_of(&b)["result"]["content"], &json_of(&b)["result"]["origin"]), (&json!("192.0.2.21"), &kept));
        let (sc, b) = ask(&alice, "POST", &format!("{records}/batch"), json!({ "puts": [{ "id": nas, "type": "A", "name": "nas", "content": "192.0.2.22", "proxied": true }] })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["puts"][0]["origin"], kept);
        // a PUT that says so, or leaves the record unproxied, or another type, has none
        let (sc, b) = ask(&alice, "PUT", &format!("{records}/{nas}"), json!({ "type": "A", "name": "nas", "content": "192.0.2.22", "proxied": false })).await;
        assert_eq!((sc, json_of(&b)["result"]["origin"].clone()), (StatusCode::OK, Value::Null));
        let (sc, b) = ask(&alice, "PUT", &format!("{records}/{nas}"), json!({ "type": "A", "name": "nas", "content": "192.0.2.22", "proxied": true, "origin": kept })).await;
        assert_eq!((sc, &json_of(&b)["result"]["origin"]), (StatusCode::OK, &kept));
        let (sc, b) = ask(&alice, "PUT", &format!("{records}/{nas}"), json!({ "type": "A", "name": "nas", "content": "192.0.2.22", "proxied": true, "origin": {} })).await;
        assert_eq!((sc, json_of(&b)["result"]["origin"].clone()), (StatusCode::OK, Value::Null));
        let (sc, b) = ask(&alice, "PUT", &format!("{records}/{nas}"), json!({ "type": "A", "name": "nas", "content": "192.0.2.22", "proxied": true, "origin": kept })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, b) = ask(&alice, "PUT", &format!("{records}/{nas}"), json!({ "type": "CNAME", "name": "nas", "content": "home.example.com", "proxied": true })).await;
        assert_eq!((sc, json_of(&b)["result"]["origin"].clone()), (StatusCode::OK, Value::Null), "{}", String::from_utf8_lossy(&b));
        let (sc, _) = ask(&alice, "DELETE", &format!("{records}/{nas}"), Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = ask(&alice, "POST", &format!("/zones/{alice_zone}/dns_records"), json!({ "type": "A", "name": "x", "content": "192.0.2.10", "proxied": true, "origin": { "tunnel": id, "tunnel_mode": "only", "tunnel_fallback_status": [502] } })).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "statuses are for fallback");
        let (sc, _) = ask(&alice, "POST", &format!("/zones/{alice_zone}/dns_records"), json!({ "type": "A", "name": "y", "content": "192.0.2.10", "proxied": true, "origin": { "tunnel": "0".repeat(32) } })).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "no such tunnel");
        // an administrators' tunnel is not for a user's zone either
        let (sc, b) = ask(&admin, "POST", &base, json!({ "name": "fleet", "connect_host": "edge.example.com" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let fleet = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        assert!(json_of(&b)["result"]["owner"].is_null());
        let (sc, _) = ask(&alice, "POST", &format!("/zones/{alice_zone}/dns_records"), record(&fleet, "fallback")).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, _) = ask(&alice, "GET", &format!("{base}/{fleet}"), Value::Null).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        // in use: not deleted; once the record is gone, it is
        let (sc, _) = ask(&alice, "DELETE", &format!("{base}/{id}"), Value::Null).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        let (sc, _) = ask(&alice, "DELETE", &format!("/zones/{alice_zone}/dns_records/{rec_id}"), Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = ask(&alice, "DELETE", &format!("{base}/{id}"), Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(st.store.get_tunnel(&id).is_none());

        // tokens: Cloudflare Tunnel Read reads, Write writes, others neither
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let (sc, b) = ask(&admin, "POST", "/user/tokens", spec).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let read = token("Cloudflare Tunnel Read").await;
        let write = token("Cloudflare Tunnel Write").await;
        let other = token("Account Filter Lists Read").await;
        let new = json!({ "name": "by-token", "connect_host": "edge.example.com" });
        assert_eq!(ask(&other, "GET", &base, Value::Null).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&read, "GET", &base, Value::Null).await.0, StatusCode::OK);
        assert_eq!(ask(&read, "POST", &base, new.clone()).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&read, "POST", &format!("{base}/{fleet}/token"), Value::Null).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&write, "POST", &base, new).await.0, StatusCode::OK);
        assert_eq!(ask(&write, "DELETE", &format!("{base}/{fleet}"), Value::Null).await.0, StatusCode::OK);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn api_shield_operations_settings_and_uploads_are_per_zone_and_need_the_api_gateway_permission() {
        use crate::edge::apishield::ApiOperation;
        let dir = std::env::temp_dir().join(format!("fucf-api-shield-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.accounts.create_user("viewer@example.com", Role::Viewer, Some("strong-pass-123"), "viewer@example.com", &Client::default()).unwrap();
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let (admin, viewer) = (session("admin@example.com"), session("viewer@example.com"));
        let zone = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.net").unwrap();
        let z = zone.id.clone();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let base = format!("/client/v4/zones/{z}/api_gateway");
        let ops = format!("{base}/operations");

        // a list in, a list out; one object in, one out; one that is there is not added twice
        let list = json!([
            { "method": "GET", "host": "api.example.com", "endpoint": "/users/{id}" },
            { "method": "POST", "host": "api.example.com", "endpoint": "/users", "request_body_schema": { "type": "object", "required": ["name"] } },
            { "method": "get", "host": "api.example.com", "endpoint": "/users/{other}/" },
        ]);
        let (sc, b) = call(&mut app, "POST", &ops, list.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let made = json_of(&b)["result"].clone();
        assert_eq!(made.as_array().unwrap().len(), 3);
        assert_eq!(made[0]["operation_id"], made[2]["operation_id"], "the duplicate is answered as the first");
        let id = made[0]["operation_id"].as_str().unwrap().to_string();
        assert!(made[0].get("sync").is_none() && made[0].get("schema_bytes").is_none());
        let (sc, b) = call(&mut app, "POST", &ops, json!({ "method": "DELETE", "host": "example.com", "endpoint": "/x" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        let single = json_of(&b)["result"]["operation_id"].as_str().unwrap().to_string();
        for bad in [
            b"not json".to_vec(),
            b"[]".to_vec(),
            b"7".to_vec(),
            json!([{ "method": "GET", "host": "api.example.net", "endpoint": "/" }]).to_string().into_bytes(),
            json!([{ "method": "GET", "host": "example.com", "endpoint": "/a" }, { "method": "GET", "host": "example.com", "endpoint": "/files/{n}.json" }]).to_string().into_bytes(),
            json!({ "method": "POST", "host": "example.com", "endpoint": "/a", "request_body_schema": { "anyOf": [] } }).to_string().into_bytes(),
        ] {
            let (sc, b) = call(&mut app, "POST", &ops, bad).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        }
        assert_eq!(st.store.items::<ApiOperation>(&z).unwrap().len(), 3, "a list with a bad entry adds nothing");
        let (sc, _) = call(&mut app, "PUT", &format!("{ops}/{single}"), json!({ "method": "GET", "host": "api.example.com", "endpoint": "/users/{x}" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::CONFLICT, "another operation matches the same requests");
        let (sc, b) = call(&mut app, "PATCH", &format!("{ops}/{single}"), json!({ "endpoint": "/y" }).to_string().into_bytes()).await;
        assert_eq!((sc, json_of(&b)["result"]["method"].clone()), (StatusCode::OK, json!("DELETE")));
        let (_, b) = call(&mut app, "GET", &ops, vec![]).await;
        assert_eq!(json_of(&b)["result"].as_array().unwrap().len(), 3);
        let (sc, _) = call(&mut app, "GET", &format!("/client/v4/zones/{}/api_gateway/operations/{id}", other.id), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "an operation belongs to one zone");
        let (sc, _) = call(&mut app, "DELETE", &format!("/client/v4/zones/{}/api_gateway/operations", other.id), json!([{ "operation_id": id }]).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _) = call(&mut app, "GET", "/client/v4/zones/no-such-zone/api_gateway/operations", vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // the two actions
        let settings = format!("{base}/settings/schema_validation");
        let (sc, b) = call(&mut app, "GET", &settings, vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json_of(&b)["result"], json!({ "validation_default_mitigation_action": "none", "fallthrough_mitigation_action": "none" }));
        let (sc, b) = call(&mut app, "PATCH", &settings, json!({ "validation_default_mitigation_action": "block" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json_of(&b)["result"]["validation_default_mitigation_action"], json!("block"));
        let (sc, _) = call(&mut app, "PUT", &settings, json!({ "fallthrough_mitigation_action": "challenge" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        assert_eq!(st.store.get_zone(&z).unwrap().settings.api_shield_schema_action, "block");

        // an OpenAPI document (JSON only)
        let upload = format!("{base}/openapi");
        let doc = json!({ "openapi": "3.0.3", "servers": [{ "url": "https://api.example.com/v2" }], "paths": { "/orders": { "post": { "requestBody": { "content": { "application/json": { "schema": { "type": "object", "x-y": 1, "oneOf": [] } } } } } } } });
        let (sc, b) = call(&mut app, "POST", &upload, doc.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["created"].clone(), r["operations"][0]["endpoint"].clone()), (json!(1), json!("/v2/orders")));
        assert!(r["upload_details"]["warnings"][0]["message"].as_str().unwrap().contains("oneOf"));
        let (sc, _) = call(&mut app, "POST", &upload, b"openapi: 3.0.0".to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "YAML is not read");
        let (sc, _) = call(&mut app, "POST", &upload, vec![b' '; crate::edge::openapi::MAX_DOCUMENT + 1]).await;
        assert_eq!(sc, StatusCode::PAYLOAD_TOO_LARGE);
        let (sc, _) = call(&mut app, "POST", &format!("{upload}?host=www.example.net"), doc.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);

        // bulk delete: all or none
        let (sc, _) = call(&mut app, "DELETE", &ops, json!([{ "operation_id": id }, { "operation_id": "no-such-op" }]).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        assert_eq!(st.store.items::<ApiOperation>(&z).unwrap().len(), 4);
        let (sc, b) = call(&mut app, "DELETE", &ops, json!([{ "operation_id": id }]).to_string().into_bytes()).await;
        assert_eq!((sc, json_of(&b)["result"].clone()), (StatusCode::OK, json!({ "deleted": 1 })));

        // panel roles: a viewer reads, does not write
        give(&st, &z, "viewer@example.com").await;
        let h = vec![("authorization", viewer.as_str()), ("content-type", "application/json")];
        let (sc, _, _) = call_raw(&mut app, "GET", &ops, h.clone(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "PATCH", &settings, h.clone(), br#"{"validation_default_mitigation_action":"none"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        let (sc, _, _) = call_raw(&mut app, "POST", &upload, h, doc.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);

        // tokens: neither firewall nor zone settings will do; reading is not writing; one zone is not another
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let h = vec![("authorization", admin.as_str()), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", h, spec.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let firewall = token("Firewall Services Write").await;
        let zone_settings = token("Zone Settings Write").await;
        let read = token("API Gateway Read").await;
        let write = token("API Gateway Write").await;
        let mut as_token = async |bearer: &str, method: &str, path: &str, body: Vec<u8>| {
            call_raw(&mut app, method, path, vec![("authorization", bearer), ("content-type", "application/json")], body).await.0
        };
        let new_op = json!({ "method": "GET", "host": "example.com", "endpoint": "/token" }).to_string();
        for bearer in [&firewall, &zone_settings] {
            assert_eq!(as_token(bearer, "GET", &ops, vec![]).await, StatusCode::FORBIDDEN);
            assert_eq!(as_token(bearer, "POST", &ops, new_op.clone().into_bytes()).await, StatusCode::FORBIDDEN);
            assert_eq!(as_token(bearer, "PUT", &settings, br#"{"fallthrough_mitigation_action":"none"}"#.to_vec()).await, StatusCode::FORBIDDEN);
        }
        assert_eq!(as_token(&read, "GET", &ops, vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "GET", &settings, vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "POST", &ops, new_op.clone().into_bytes()).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&read, "POST", &upload, doc.to_string().into_bytes()).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&read, "DELETE", &ops, b"[]".to_vec()).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&write, "GET", &format!("/client/v4/zones/{}/api_gateway/operations", other.id), vec![]).await, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(as_token(&write, "POST", &ops, new_op.clone().into_bytes()).await, StatusCode::OK);
        assert_eq!(as_token(&write, "PATCH", &settings, br#"{"fallthrough_mitigation_action":"log"}"#.to_vec()).await, StatusCode::OK);
        assert_eq!(st.store.get_zone(&z).unwrap().settings.api_shield_fallthrough_action, "log");
        assert_eq!(st.store.items::<ApiOperation>(&z).unwrap().len(), 4);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn custom_hostnames_belong_to_one_zone_of_one_user_and_need_the_ssl_permission() {
        let dir = std::env::temp_dir().join(format!("fucf-api-custom-hosts-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        for (email, role) in [("admin@example.com", Role::Admin), ("alice@example.com", Role::Editor), ("bob@example.com", Role::Editor), ("viewer@example.com", Role::Viewer)] {
            st.accounts.create_user(email, role, Some("strong-pass-123"), email, &Client::default()).unwrap();
        }
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let alice_zone = st.store.create_zone("example.com").unwrap().id;
        let bob_zone = st.store.create_zone("example.org").unwrap().id;
        let partial = st.store.create_zone_as("partial.example.net", "partial").unwrap().id;
        give(&st, &alice_zone, "alice@example.com").await;
        give(&st, &bob_zone, "bob@example.com").await;
        let (alice, bob, admin, viewer) = (session("alice@example.com"), session("bob@example.com"), session("admin@example.com"), session("viewer@example.com"));
        let mut ask = async |bearer: &str, method: &str, path: &str, body: Value| {
            let body = if body.is_null() { vec![] } else { body.to_string().into_bytes() };
            let (sc, _, b) = call_raw(&mut app, method, &format!("/client/v4{path}"), vec![("authorization", bearer), ("content-type", "application/json")], body).await;
            (sc, b)
        };
        let hosts = format!("/zones/{alice_zone}/custom_hostnames");

        let (sc, b) = ask(&alice, "POST", &hosts, json!({ "hostname": "Shop.Example.Info", "status": "active", "certificate": "x" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let h = json_of(&b)["result"].clone();
        let id = h["id"].as_str().unwrap().to_string();
        assert_eq!((h["hostname"].clone(), h["status"].clone(), h.get("certificate")), (json!("shop.example.info"), json!("pending"), None));
        let token = h["verify_txt"].as_str().unwrap();
        assert_eq!(h["dcv_delegation"], json!({ "type": "CNAME", "name": "_acme-challenge.shop.example.info", "content": format!("_acme-challenge.{token}.example.com") }));
        assert!(h.get("private_key").is_none() && h.get("sync").is_none());

        // names: one owner across zones and users, no zone's, nothing that is no public host name
        for (bearer, path, name, want) in [
            (&bob, format!("/zones/{bob_zone}/custom_hostnames"), "shop.example.info", StatusCode::CONFLICT),
            (&alice, hosts.clone(), "www.example.org", StatusCode::CONFLICT),
            (&alice, hosts.clone(), "a.partial.example.net", StatusCode::CONFLICT),
            (&alice, hosts.clone(), "example.net", StatusCode::CONFLICT),
            (&alice, hosts.clone(), "198.51.100.7", StatusCode::BAD_REQUEST),
            (&alice, hosts.clone(), "*.example.info", StatusCode::BAD_REQUEST),
            (&alice, hosts.clone(), "shop.test", StatusCode::BAD_REQUEST),
            (&admin, format!("/zones/{partial}/custom_hostnames"), "p.example.info", StatusCode::BAD_REQUEST),
        ] {
            let (sc, b) = ask(bearer, "POST", &path, json!({ "hostname": name })).await;
            assert_eq!(sc, want, "{name}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, _) = ask(&alice, "POST", &hosts, Value::Null).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "no body");

        // PATCH changes the origin only; there is no PUT
        let (sc, b) = ask(&alice, "PATCH", &format!("{hosts}/{id}"), json!({ "custom_origin_server": "www.example.com", "status": "active", "verify_txt": "mine" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!((json_of(&b)["result"]["cname_target"].clone(), json_of(&b)["result"]["status"].clone(), json_of(&b)["result"]["verify_txt"].clone()), (json!("www.example.com"), json!("pending"), json!(token)));
        let (sc, _) = ask(&alice, "PATCH", &format!("{hosts}/{id}"), json!({ "hostname": "other.example.info" })).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, _) = ask(&alice, "PUT", &format!("{hosts}/{id}"), json!({ "hostname": "shop.example.info" })).await;
        assert_eq!(sc, StatusCode::METHOD_NOT_ALLOWED);
        let (sc, b) = ask(&alice, "GET", &hosts, Value::Null).await;
        assert_eq!((sc, json_of(&b)["result"].as_array().unwrap().len()), (StatusCode::OK, 1));

        // another user's zone is not there for them, under any id
        let (sc, _) = ask(&bob, "GET", &hosts, Value::Null).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        for (method, path) in [("GET", format!("{hosts}/{id}")), ("PATCH", format!("{hosts}/{id}")), ("DELETE", format!("{hosts}/{id}")), ("POST", hosts.clone())] {
            let (sc, _) = ask(&bob, method, &path, json!({ "hostname": "bob.example.info" })).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }
        for (method, path) in [("GET", format!("/zones/{bob_zone}/custom_hostnames/{id}")), ("DELETE", format!("/zones/{bob_zone}/custom_hostnames/{id}"))] {
            let (sc, _) = ask(&bob, method, &path, Value::Null).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "an id of another zone in one's own: {method}");
        }

        // a viewer of the zone reads and does not write
        give(&st, &alice_zone, "viewer@example.com").await;
        let (sc, _) = ask(&viewer, "GET", &hosts, Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        for (method, path) in [("POST", hosts.clone()), ("PATCH", format!("{hosts}/{id}")), ("DELETE", format!("{hosts}/{id}"))] {
            let (sc, _) = ask(&viewer, method, &path, json!({ "hostname": "v.example.info" })).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "{method}");
        }

        // tokens: the SSL permission, read is not write
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{alice_zone}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let (sc, b) = ask(&admin, "POST", "/user/tokens", spec).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let dns = token("DNS Write").await;
        let read = token("SSL and Certificates Read").await;
        let write = token("SSL and Certificates Write").await;
        let new = json!({ "hostname": "api.example.info" });
        assert_eq!(ask(&dns, "GET", &hosts, Value::Null).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&read, "GET", &hosts, Value::Null).await.0, StatusCode::OK);
        assert_eq!(ask(&read, "POST", &hosts, new.clone()).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&write, "GET", &format!("/zones/{bob_zone}/custom_hostnames"), Value::Null).await.0, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(ask(&write, "POST", &hosts, new).await.0, StatusCode::OK);
        assert_eq!(ask(&write, "DELETE", &format!("{hosts}/{id}"), Value::Null).await.0, StatusCode::OK);
        assert_eq!(st.store.items::<crate::custom_hostnames::CustomHostname>(&alice_zone).unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_fleet_request_log_merges_the_nodes_and_says_which_did_not_answer() {
        use crate::edge::reqlog::sample;
        let dir = std::env::temp_dir().join(format!("fucf-api-fleetlog-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let zone = st.store.create_zone("example.com").unwrap();
        let z = zone.id.clone();
        st.edge.reqlog.push(sample(&z, 404, "/a"));
        st.edge.reqlog.push(sample("other-zone", 500, "/b"));
        st.edge.reqlog.push(sample(&z, 200, "/c"));
        st.store.save_node(None, json!({ "name": "sgp", "ipv4": "192.0.2.20" })).unwrap();
        st.store.save_node(None, json!({ "name": "off", "ipv4": "192.0.2.21", "enabled": false })).unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let logs = format!("/client/v4/zones/{z}/logs/requests");

        let (sc, b) = call(&mut app, "GET", &format!("{logs}?fleet=1"), vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = &json_of(&b)["result"];
        assert_eq!(r["entries"].as_array().unwrap().iter().map(|e| e["path"].clone()).collect::<Vec<_>>(), vec![json!("/a"), json!("/c")]);
        assert_eq!(r["cursor"], "au:3");
        assert_eq!(r["fleet"], true);
        // without the panel's name this node cannot reach the others: it says so, without how
        let nodes = r["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2, "a disabled node is not asked: {nodes:?}");
        assert_eq!((nodes[0]["name"].clone(), nodes[0]["ok"].clone()), (json!("au"), json!(true)));
        assert_eq!((nodes[1]["name"].clone(), nodes[1]["error"].clone()), (json!("sgp"), json!("not_here")));

        let (_, b) = call(&mut app, "GET", &format!("{logs}?fleet=1&since=au:2"), vec![]).await;
        let r = &json_of(&b)["result"];
        assert_eq!((r["entries"].as_array().unwrap().len(), r["cursor"].clone()), (1, json!("au:3")));
        let (_, b) = call(&mut app, "GET", &format!("{logs}?node=au&status=4xx"), vec![]).await;
        let r = &json_of(&b)["result"];
        assert_eq!((r["entries"].as_array().unwrap().len(), r["nodes"].as_array().unwrap().len()), (1, 1), "one node, filtered");
        for bad in ["fleet=2", "fleet=1&since=3", "node=nope", "fleet=1&foo=1", "fleet=1&limit=0"] {
            let (sc, b) = call(&mut app, "GET", &format!("{logs}?{bad}"), vec![]).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }

        // what a node answers the one that merges: its own page, for the fleet only
        let page = format!("/client/v4/replication/reqlog?zone={z}&since=1");
        let (sc, b) = call(&mut app, "GET", &page, vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = &json_of(&b)["result"];
        assert_eq!((r["entries"].as_array().unwrap().len(), r["node"].clone()), (1, json!("au")));
        assert_eq!(call(&mut app, "GET", "/client/v4/replication/reqlog", vec![]).await.0, StatusCode::BAD_REQUEST, "a zone is needed");
        // an accelerate credential reads only the log of the node it names (an accelerate node started with the token)
        for (name, want) in [("au", StatusCode::OK), ("tyo1", StatusCode::FORBIDDEN)] {
            let bearer = format!("Bearer {}", crate::fleetkey::issue("test-token", name).unwrap());
            let (sc, _, _) = call_raw(&mut app, "GET", &page, vec![("authorization", bearer.as_str())], vec![]).await;
            assert_eq!(sc, want, "{name}");
        }
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let Login::Session(token, _) = st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() else { panic!("signed in") };
        let bearer = format!("Bearer {token}");
        let (sc, _, _) = call_raw(&mut app, "GET", &page, vec![("authorization", bearer.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "not even an administrator's session");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_node_asks_another_for_its_page_of_the_log_over_a_real_connection() {
        use crate::edge::reqlog::{sample, NodeMiss};
        let dir = std::env::temp_dir().join(format!("fucf-api-asklog-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join("au")).unwrap();
        std::fs::create_dir_all(dir.join("sgp")).unwrap();
        let au = make_test_state(&dir.join("au"), crate::sync::NodeRole::Peer);
        let Ok(mut sgp) = Arc::try_unwrap(make_test_state(&dir.join("sgp"), crate::sync::NodeRole::Peer)) else { panic!("one owner") };
        sgp.node_name = Some("sgp".into());
        let sgp = Arc::new(sgp);
        for path in ["/x", "/y"] {
            let mut e = sample("zone-1", 200, path);
            e.node = "sgp".into();
            sgp.edge.reqlog.push(e);
        }
        sgp.edge.reqlog.push(sample("zone-2", 200, "/other"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = router(sgp.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let template = crate::edge::upstream::Target::from_url(&format!("http://127.0.0.1:{port}")).unwrap();
        let here = vec!["127.0.0.1".parse().unwrap()];
        let params = |since: Option<&str>| {
            let mut p = vec![("zone".to_string(), "zone-1".to_string()), ("limit".to_string(), "100".to_string())];
            p.extend(since.map(|s| ("since".to_string(), s.to_string())));
            p
        };

        let ask_node_log = |st: Arc<ApiState>, name: String, addrs: Vec<std::net::IpAddr>, accelerate: bool, template: crate::edge::upstream::Target, params: Vec<(String, String)>| {
            let ask = Ask { uri: format!("/client/v4/replication/reqlog?{}", query_string(&params)), sql: None, most: REQLOG_PAGE_MAX, within: crate::edge::reqlog::NODE_TIMEOUT, what: "request log" };
            let bearer = if accelerate { crate::fleetkey::issue(&st.token, &name).unwrap() } else { st.token.clone() };
            ask_node(st, Reached { name, addrs, bearer, template }, ask)
        };
        let (name, page) = ask_node_log(au.clone(), "sgp".into(), here.clone(), false, template.clone(), params(None)).await;
        let page = page.unwrap();
        assert_eq!(name, "sgp");
        assert_eq!(page["entries"].as_array().unwrap().iter().map(|e| e["path"].clone()).collect::<Vec<_>>(), vec![json!("/x"), json!("/y")], "that zone's only");
        assert_eq!((page["cursor"].clone(), page["node"].clone()), (json!(3), json!("sgp")));
        let (_, page) = ask_node_log(au.clone(), "sgp".into(), here.clone(), false, template.clone(), params(Some("1"))).await;
        assert_eq!(page.unwrap()["entries"].as_array().unwrap().len(), 1, "after its cursor");
        // an accelerate node started with the token takes the credential of its own name
        let (_, page) = ask_node_log(au.clone(), "sgp".into(), here.clone(), true, template.clone(), params(None)).await;
        assert!(page.is_ok(), "{page:?}");
        // whoever answers must be the node asked for
        let (_, page) = ask_node_log(au.clone(), "tyo".into(), here.clone(), false, template.clone(), params(None)).await;
        assert_eq!(page.unwrap_err(), NodeMiss::Mismatch);
        let (_, page) = ask_node_log(au.clone(), "tyo".into(), here.clone(), true, template.clone(), params(None)).await;
        assert_eq!(page.unwrap_err(), NodeMiss::Refused, "another node's credential opens nothing");
        // nobody there
        let closed = crate::edge::upstream::Target::from_url("http://127.0.0.1:9").unwrap();
        let (_, page) = ask_node_log(au.clone(), "sgp".into(), here.clone(), false, closed, params(None)).await;
        assert!(matches!(page, Err(NodeMiss::Unreachable | NodeMiss::Timeout)), "{page:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn what_a_node_keeps_for_itself_is_gathered_when_asked_and_given_to_the_fleet_only() {
        let dir = std::env::temp_dir().join(format!("fucf-api-views-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let zone = st.store.create_zone("example.com").unwrap();
        let z = zone.id.clone();
        crate::dns::resolver::counted_for_test(&z, "A", 3);
        st.edge.origins.settled_for_test(&z, "www.example.com", "192.0.2.1", Ok(200));
        st.store.save_node(None, json!({ "name": "sgp", "ipv4": "192.0.2.20" })).unwrap();
        st.store.save_node(None, json!({ "name": "off", "ipv4": "192.0.2.21", "enabled": false })).unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap()["result"].clone();
        // without the panel's name this node cannot reach the others: it says so, and gives its own
        let nodes_of = |r: &Value, key: &str| r[key].as_array().unwrap().iter().map(|n| (n["name"].clone(), n["ok"].clone(), n["error"].clone())).collect::<Vec<_>>();
        let alone = vec![(json!("au"), json!(true), Value::Null), (json!("sgp"), json!(false), json!("not_here"))];

        // the DNS queries: this node's as before, the fleet's when asked
        let dns = format!("/client/v4/zones/{z}/dns_analytics");
        let (sc, b) = call(&mut app, "GET", &dns, vec![]).await;
        let r = json_of(&b);
        assert_eq!((sc, r["total"].clone(), r.get("fleet")), (StatusCode::OK, json!(3), None), "{r}");
        let (sc, b) = call(&mut app, "GET", &format!("{dns}?fleet=1"), vec![]).await;
        let r = json_of(&b);
        assert_eq!((sc, r["total"].clone(), r["by_type"].clone(), r["fleet"].clone()), (StatusCode::OK, json!(3), json!({ "A": 3 }), json!(true)), "{r}");
        assert_eq!(r["by_node"], json!([{ "node": "au", "total": 3, "since": "2026-01-01T00:00:00Z" }]));
        assert_eq!(nodes_of(&r, "nodes"), alone, "a disabled node is not asked");
        // what was gathered answers the same question for a moment: the fleet is not asked twice
        let key = crate::fleetview::memo_key(crate::fleetview::Kind::DnsAnalytics, &[("zone".to_string(), z.clone())], None);
        assert_eq!(st.views.get(&key).map(|v| v.len()), Some(2));
        crate::dns::resolver::counted_for_test(&z, "A", 1);
        let (_, b) = call(&mut app, "GET", &format!("{dns}?fleet=1"), vec![]).await;
        assert_eq!(json_of(&b)["total"], 3, "the same answer within the moment");
        let (_, b) = call(&mut app, "GET", &format!("{dns}?node=au"), vec![]).await;
        let r = json_of(&b);
        assert_eq!((r["total"].clone(), r["nodes"].as_array().unwrap().len()), (json!(4), 1), "one node, asked for by name: {r}");
        for bad in ["fleet=2", "node=nope"] {
            let (sc, b) = call(&mut app, "GET", &format!("{dns}?{bad}"), vec![]).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }

        // the origins: every node's own checks
        let health = format!("/client/v4/zones/{z}/origins/health");
        let (_, b) = call(&mut app, "GET", &health, vec![]).await;
        assert_eq!(json_of(&b).as_array().unwrap().len(), 1, "this node's alone, as before");
        let (sc, b) = call(&mut app, "GET", &format!("{health}?fleet=1"), vec![]).await;
        let r = json_of(&b);
        assert_eq!(sc, StatusCode::OK, "{r}");
        assert_eq!((r["origins"][0]["name"].clone(), r["origins"][0]["healthy"].clone(), r["origins"][0]["checks"][0]["node"].clone()), (json!("www.example.com"), json!(true), json!("au")));
        assert_eq!(nodes_of(&r, "nodes"), alone);

        // the tables, the engines, the mail and the launch parameters of the nodes
        let (_, b) = call(&mut app, "GET", &format!("/client/v4/zones/{z}/leaked-credential-checks?fleet=1"), vec![]).await;
        let r = json_of(&b);
        assert_eq!((r["enabled"].clone(), r["tables"].clone()), (json!(false), json!([{ "node": "au", "table_entries": null }])), "{r}");
        assert_eq!(nodes_of(&r, "nodes"), alone);
        let (_, b) = call(&mut app, "GET", &format!("/client/v4/zones/{z}/leaked-credential-checks"), vec![]).await;
        assert!(json_of(&b).get("tables").is_none());
        let (_, b) = call(&mut app, "GET", "/client/v4/analytics_engine/status?fleet=1", vec![]).await;
        let r = json_of(&b);
        assert_eq!((r["node"].clone(), r["by_node"][0]["node"].clone(), r["by_node"][0]["enabled"].clone()), (json!("au"), json!("au"), json!(false)), "{r}");
        let (sc, b) = call(&mut app, "GET", "/client/v4/email/status?fleet=1&limit=5&domain=example.com", vec![]).await;
        let r = json_of(&b);
        assert_eq!((sc, r["activity"].clone(), r["by_node"][0]["node"].clone(), r["more"].clone()), (StatusCode::OK, json!([]), json!("au"), json!(false)), "{r}");
        assert_eq!(nodes_of(&r, "nodes"), alone);
        for bad in ["fleet=1&limit=0", "fleet=1&limit=201", "node=au&domain=not%20a%20name", "fleet=yes"] {
            let (sc, b) = call(&mut app, "GET", &format!("/client/v4/email/status?{bad}"), vec![]).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }
        let (_, b) = call(&mut app, "GET", "/client/v4/email/status", vec![]).await;
        assert!(json_of(&b).get("by_node").is_none() && json_of(&b)["senders"].is_array(), "this node's alone, as before");
        let (sc, b) = call(&mut app, "GET", "/client/v4/system/settings?fleet=1", vec![]).await;
        let r = json_of(&b);
        assert_eq!(sc, StatusCode::OK, "{r}");
        assert_eq!((r["launch"][0]["node"].clone(), r["launch"][0]["role"].clone(), r["launch"][0]["started_at"].clone()), (json!("au"), json!("peer"), json!("2026-01-01T00:00:00Z")), "{r}");
        assert_eq!((r["launch"][0]["geoip"].clone(), r["launch"][0]["release_key"].clone()), (json!(false), json!(false)));
        assert_eq!(nodes_of(&r, "fleet_nodes"), alone);
        let (_, b) = call(&mut app, "GET", "/client/v4/system/settings", vec![]).await;
        assert!(json_of(&b).get("launch").is_none());

        // what a node answers the one that gathers: its own view, named, for the fleet only
        let view = format!("/client/v4/replication/view?kind=dns_analytics&zone={z}");
        let (sc, b) = call(&mut app, "GET", &view, vec![]).await;
        let r = json_of(&b);
        assert_eq!((sc, r["node"].clone(), r["kind"].clone(), r["view"]["total"].clone()), (StatusCode::OK, json!("au"), json!("dns_analytics"), json!(4)), "{r}");
        assert!(st.limits.usage().fleet_view_bytes > 0, "counted as what somebody looked at");
        for kind in crate::fleetview::Kind::ALL.into_iter().filter(|k| !k.with_body()) {
            let (sc, b) = call(&mut app, "GET", &format!("/client/v4/replication/view?kind={}&zone={z}", kind.as_str()), vec![]).await;
            assert_eq!((sc, json_of(&b)["kind"].clone()), (StatusCode::OK, json!(kind.as_str())), "{}", String::from_utf8_lossy(&b));
        }
        let (sc, _) = call(&mut app, "GET", &format!("/client/v4/replication/view?kind=cache_prefetch&zone={z}"), br#"{"files":[]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "looking fetches nothing");
        // a query nobody can answer here says so in the node's own words (the engine is off)
        let (sc, b) = call(&mut app, "POST", "/client/v4/replication/view?kind=analytics_engine_sql", b"SELECT 1".to_vec()).await;
        let r = json_of(&b);
        assert_eq!((sc, r["view"]["status"].clone()), (StatusCode::OK, json!(503)), "{r}");
        for bad in ["kind=everything", "kind=dns_analytics", "kind=origin_health&zone=a/b", "zone=x", "kind=mail&limit=0"] {
            let (sc, b) = call(&mut app, "GET", &format!("/client/v4/replication/view?{bad}"), vec![]).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }
        // an accelerate credential reads only the views of the node it names, and asks no query
        for (name, want) in [("au", StatusCode::OK), ("tyo1", StatusCode::FORBIDDEN)] {
            let bearer = format!("Bearer {}", crate::fleetkey::issue("test-token", name).unwrap());
            let (sc, _, _) = call_raw(&mut app, "GET", &view, vec![("authorization", bearer.as_str())], vec![]).await;
            assert_eq!(sc, want, "{name}");
            let (sc, _, _) = call_raw(&mut app, "POST", "/client/v4/replication/view?kind=analytics_engine_sql", vec![("authorization", bearer.as_str())], b"SELECT 1".to_vec()).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "{name}");
            // its own cache it may be told to fill, and no other node's
            let (sc, _, _) = call_raw(&mut app, "POST", &format!("/client/v4/replication/view?kind=cache_prefetch&zone={z}"), vec![("authorization", bearer.as_str())], br#"{"files":[]}"#.to_vec()).await;
            assert_eq!(sc, want, "{name}");
        }
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let Login::Session(token, _) = st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() else { panic!("signed in") };
        let bearer = format!("Bearer {token}");
        let (sc, _, _) = call_raw(&mut app, "GET", &view, vec![("authorization", bearer.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "not even an administrator's session");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_node_gathers_what_another_keeps_over_a_real_connection() {
        use crate::fleetview::{Kind, NodeMiss};
        use crate::workers::analytics_engine::{Cell, DataPoint};
        let dir = std::env::temp_dir().join(format!("fucf-api-gather-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join("au")).unwrap();
        std::fs::create_dir_all(dir.join("sgp")).unwrap();
        let au = make_test_state(&dir.join("au"), crate::sync::NodeRole::Peer);
        let Ok(mut sgp) = Arc::try_unwrap(make_test_state(&dir.join("sgp"), crate::sync::NodeRole::Peer)) else { panic!("one owner") };
        sgp.node_name = Some("sgp".into());
        sgp.started_at = "2026-02-02T00:00:00Z".into();
        let mail = crate::mail::Mail::new(sgp.store.clone(), b"secret", vec!["mx.example.com".into()], None).unwrap();
        mail.noted_for_test("a@example.org", "x@example.com", "forwarded");
        mail.noted_for_test("b@example.org", "y@example.net", "rejected");
        sgp.mail = Some(Arc::new(mail));
        let sgp = Arc::new(sgp);
        // the same origin: fine from au, down from sgp
        let z = "zone-of-both";
        au.edge.origins.settled_for_test(z, "www.example.com", "192.0.2.1", Ok(200));
        for _ in 0..2 {
            sgp.edge.origins.settled_for_test(z, "www.example.com", "192.0.2.1", Err("timed out".into()));
        }
        sgp.edge.analytics_engine.enable(&dir.join("sgp").join("analytics-engine.sqlite"), 90, 16).unwrap();
        let now = chrono::Utc::now().timestamp();
        for path in ["/a", "/b", "/c"] {
            let p = DataPoint { dataset: "clicks".into(), timestamp: now, index: Cell::Text("example.com".into()), blobs: vec![Cell::Text(path.into())], doubles: vec![Some(1.0)] };
            sgp.edge.analytics_engine.write(p, false);
        }
        sgp.edge.analytics_engine.flush().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = router(sgp.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let template = crate::edge::upstream::Target::from_url(&format!("http://127.0.0.1:{port}")).unwrap();
        let reached = |name: &str, accelerate: bool| {
            let bearer = if accelerate { crate::fleetkey::issue(&au.token, name).unwrap() } else { au.token.clone() };
            Reached { name: name.into(), addrs: vec!["127.0.0.1".parse().unwrap()], bearer, template: template.clone() }
        };
        // sgp is asked; eu was not heard of for long, and is named without being asked
        let others = || Others { reached: vec![reached("sgp", false)], missing: vec![("eu".into(), NodeMiss::Offline)] };
        let zone = vec![("zone".to_string(), z.to_string())];

        let views = gather_views(&au, Kind::OriginHealth, &zone, None, others(), Some("au")).await;
        let r = crate::fleetview::origin_health(&views, "au");
        assert_eq!((r["origins"][0]["healthy"].clone(), r["origins"][0]["down_on"].clone()), (json!(false), json!(["sgp"])), "{r}");
        assert_eq!(r["origins"][0]["checks"].as_array().unwrap().iter().map(|c| (c["node"].clone(), c["detail"].clone())).collect::<Vec<_>>(), vec![(json!("au"), json!("HTTP 200")), (json!("sgp"), json!("timed out"))]);
        assert_eq!(
            r["nodes"],
            json!([{ "name": "au", "ok": true, "self": true }, { "name": "eu", "ok": false, "error": "offline", "self": false }, { "name": "sgp", "ok": true, "self": false }])
        );

        // what each was started with is its own
        let views = gather_views(&au, Kind::Launch, &[], None, others(), Some("au")).await;
        let launch = crate::fleetview::by_node(&views);
        assert_eq!(launch.iter().map(|n| (n["node"].clone(), n["started_at"].clone())).collect::<Vec<_>>(), vec![(json!("au"), json!("2026-01-01T00:00:00Z")), (json!("sgp"), json!("2026-02-02T00:00:00Z"))]);
        assert_eq!((launch[0]["mail_listening"].clone(), launch[1]["analytics_engine"].clone()), (Value::Null, json!(true)));

        // the mail that went through sgp, of one domain alone
        let asked = vec![("limit".to_string(), "10".to_string()), ("domain".to_string(), "example.com".to_string())];
        let views = gather_views(&au, Kind::Mail, &asked, None, others(), Some("au")).await;
        let r = crate::fleetview::mail(&views, "au", 10);
        assert_eq!(r["activity"].as_array().unwrap().iter().map(|e| (e["node"].clone(), e["to"].clone(), e["result"].clone())).collect::<Vec<_>>(), vec![(json!("sgp"), json!("x@example.com"), json!("forwarded"))], "{r}");
        assert_eq!(r["by_node"][1]["hosts"], json!(["mx.example.com"]));

        // a query: sgp answers with its own points, au (which keeps none) says why it cannot
        let count = Bytes::from_static(b"SELECT COUNT() AS n FROM clicks");
        let views = gather_views(&au, Kind::AnalyticsEngineSql, &[], Some(count.clone()), others(), Some("au")).await;
        let answers = crate::fleetview::by_node(&views);
        assert_eq!((answers[0]["node"].clone(), answers[0]["status"].clone()), (json!("au"), json!(503)), "{answers:?}");
        assert_eq!((answers[1]["node"].clone(), answers[1]["data"].clone(), answers[1]["rows"].clone()), (json!("sgp"), json!([{ "n": 3 }]), json!(1)), "{answers:?}");
        // one that is refused comes back in the node's own words
        let views = gather_views(&au, Kind::AnalyticsEngineSql, &[], Some(Bytes::from_static(b"DELETE FROM clicks")), others(), None).await;
        let answers = crate::fleetview::by_node(&views);
        assert_eq!((answers.len(), answers[0]["status"].clone()), (1, json!(400)), "{answers:?}");
        assert!(answers[0]["error"].as_str().is_some_and(|e| !e.is_empty()));

        // URLs to fetch into sgp's cache, asked with the fleet's token and with an accelerate node's own credential;
        // sgp has no such zone, and says so of each
        let body = Bytes::from_static(br#"{"files":["https://www.example.com/a.css"],"purges":[]}"#);
        for accelerate in [false, true] {
            let ask = Others { reached: vec![reached("sgp", accelerate)], missing: Vec::new() };
            let views = gather_views(&au, Kind::CachePrefetch, &zone, Some(body.clone()), ask, None).await;
            assert_eq!(views[0].1.as_ref().unwrap()["files"], json!([{ "url": "https://www.example.com/a.css", "result": "failed", "reason": "not_this_zone" }]), "{views:?}");
        }

        // what crossed is counted on both sides, as its own kind
        assert!(au.edge.limits.usage().fleet_view_bytes > 0 && sgp.limits.usage().fleet_view_bytes > 0);

        // an answer over the cap is not read; another node's answer is not taken; nobody there is said so
        let ask = |most: usize| Ask { uri: "/client/v4/replication/view?kind=launch".into(), sql: None, most, within: crate::fleetview::NODE_TIMEOUT, what: "launch" };
        assert_eq!(ask_node(au.clone(), reached("sgp", false), ask(16)).await.1, Err(NodeMiss::TooLarge));
        assert!(ask_node(au.clone(), reached("sgp", false), ask(crate::fleetview::REPLY_MAX)).await.1.is_ok());
        assert!(ask_node(au.clone(), reached("sgp", true), ask(crate::fleetview::REPLY_MAX)).await.1.is_ok(), "an accelerate node's own credential opens its views");
        assert_eq!(ask_node(au.clone(), reached("tyo", false), ask(crate::fleetview::REPLY_MAX)).await.1, Err(NodeMiss::Mismatch));
        assert_eq!(ask_node(au.clone(), reached("tyo", true), ask(crate::fleetview::REPLY_MAX)).await.1, Err(NodeMiss::Refused));
        let closed = Others { reached: vec![Reached { template: crate::edge::upstream::Target::from_url("http://127.0.0.1:9").unwrap(), ..reached("sgp", false) }], missing: Vec::new() };
        let views = gather_views(&au, Kind::Launch, &[], None, closed, Some("au")).await;
        assert!(views[0].1.is_ok() && matches!(views[1].1, Err(NodeMiss::Unreachable | NodeMiss::Timeout)), "{views:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn urls_are_fetched_into_the_cache_and_the_cache_explained_through_the_api() {
        async fn ask(app: &mut Router, method: &str, path: &str, body: Vec<u8>) -> (StatusCode, Value) {
            let (sc, bytes) = call(app, method, path, body).await;
            (sc, serde_json::from_slice(&bytes).unwrap_or_default())
        }
        let dir = std::env::temp_dir().join(format!("fucf-api-prefetch-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = Router::new().fallback(|| async { ([("cache-control", "public, max-age=60")], "body") });
        tokio::spawn(async move { axum::serve(listener, origin).await.unwrap() });
        let mut app = router(st.clone());
        let (_, z) = ask(&mut app, "POST", "/client/v4/zones", br#"{"name":"shop.test"}"#.to_vec()).await;
        let z = z["result"]["id"].as_str().unwrap().to_string();
        let (sc, r) = ask(&mut app, "POST", &format!("/client/v4/zones/{z}/dns_records"), br#"{"type":"A","name":"www","content":"127.0.0.1","proxied":true}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{r}");
        // (the origin speaks plain HTTP; new zones start with `full`)
        let (sc, r) = ask(&mut app, "PATCH", &format!("/client/v4/zones/{z}/settings/ssl"), br#"{"value":"flexible"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{r}");
        let (sc, r) = ask(&mut app, "POST", &format!("/client/v4/zones/{z}/origin_rules"), format!(r#"{{"expression":"","origin_port":{port}}}"#).into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{r}");
        let path = format!("/client/v4/zones/{z}/cache/prefetch");
        for result in ["stored", "fresh"] {
            let (sc, r) = ask(&mut app, "POST", &path, br#"{"files":["http://www.shop.test/a.css"," http://www.shop.test/a.css "]}"#.to_vec()).await;
            assert_eq!(sc, StatusCode::OK, "{r}");
            let files = r["result"]["files"].as_array().unwrap();
            assert_eq!((files.len(), files[0]["nodes"][0]["result"].clone()), (1, json!(result)), "{r}");
        }
        for (bad, says) in [
            (r#"{"files":[]}"#, "1 to 30"),
            (r#"{"files":["http://other.test/a.css"]}"#, "not a proxied name"),
            (r#"{"files":["http://www.shop.test/a.css"],"nodes":["nowhere"]}"#, "nowhere"),
            (r#"{"files":["http://www.shop.test/a.css"],"force":true}"#, "force"),
        ] {
            let (sc, r) = ask(&mut app, "POST", &path, bad.as_bytes().to_vec()).await;
            assert!(sc == StatusCode::BAD_REQUEST && r["errors"][0]["message"].as_str().unwrap().contains(says), "{bad}: {r}");
        }

        // what the log says of the cache; a prefetch is not in it
        for (path, cache, why) in [("/a.css", "HIT", ""), ("/", "DYNAMIC", "not_static"), ("/", "DYNAMIC", "not_static")] {
            st.edge.reqlog.push(crate::edge::reqlog::Entry { cache: cache.into(), cache_reason: why, ..crate::edge::reqlog::sample(&z, 200, path) });
        }
        let (_, r) = ask(&mut app, "GET", &format!("/client/v4/zones/{z}/cache/analysis"), vec![]).await;
        let r = &r["result"];
        assert_eq!((r["requests"].clone(), r["hits"].clone(), r["by_reason"].clone(), r["paths"][0]["count"].clone()), (json!(3), json!(1), json!({ "not_static": 2 }), json!(2)), "{r}");
        let (_, log) = ask(&mut app, "GET", &format!("/client/v4/zones/{z}/logs/requests"), vec![]).await;
        let reasons: Vec<Value> = log["result"]["entries"].as_array().unwrap().iter().map(|e| e["cache_reason"].clone()).collect();
        assert_eq!(reasons, vec![Value::Null, json!("not_static"), json!("not_static")]);
        let (sc, _) = ask(&mut app, "GET", "/client/v4/zones/nope/cache/analysis", vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // a Worker's cache: off until it is switched on, and an upload leaves it
        let script = b"export default { fetch() { return new Response('x') } }".to_vec();
        ask(&mut app, "PUT", "/client/v4/workers/scripts/w", script.clone()).await;
        let settings = "/client/v4/workers/scripts/w/settings";
        let (_, r) = ask(&mut app, "GET", settings, vec![]).await;
        assert_eq!(r["result"]["cache_options"], json!({ "enabled": false, "cross_version_cache": false }));
        let (sc, r) = ask(&mut app, "PATCH", settings, br#"{"cache_options":{"enabled":true}}"#.to_vec()).await;
        assert_eq!((sc, r["result"]["cache_options"].clone()), (StatusCode::OK, json!({ "enabled": true, "cross_version_cache": false })));
        ask(&mut app, "PUT", "/client/v4/workers/scripts/w", script).await;
        ask(&mut app, "PATCH", settings, br#"{"vars":{"A":"1"}}"#.to_vec()).await;
        let (_, r) = ask(&mut app, "GET", settings, vec![]).await;
        assert_eq!(r["result"]["cache_options"]["enabled"], true);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_request_log_answers_per_zone_and_needs_the_logs_permission() {
        use crate::edge::reqlog::sample;
        let dir = std::env::temp_dir().join(format!("fucf-api-reqlog-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.accounts.create_user("editor@example.com", Role::Editor, Some("strong-pass-123"), "editor@example.com", &Client::default()).unwrap();
        st.accounts.create_user("viewer@example.com", Role::Viewer, Some("strong-pass-123"), "viewer@example.com", &Client::default()).unwrap();
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let (admin, editor, viewer) = (session("admin@example.com"), session("editor@example.com"), session("viewer@example.com"));
        let zone = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.net").unwrap();
        let z = zone.id.clone();
        st.edge.reqlog.push(sample(&z, 404, "/a"));
        st.edge.reqlog.push(sample(&other.id, 500, "/b"));
        st.edge.reqlog.push(sample(&z, 200, "/c"));
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let logs = format!("/client/v4/zones/{z}/logs/requests");

        let (sc, b) = call(&mut app, "GET", &logs, vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = &json_of(&b)["result"];
        assert_eq!(r["entries"].as_array().unwrap().iter().map(|e| e["path"].clone()).collect::<Vec<_>>(), vec![json!("/a"), json!("/c")], "only this zone");
        assert_eq!((r["cursor"].clone(), r["gap"].clone()), (json!(3), json!(false)));
        assert!(r["node"].is_string());
        assert_eq!(r["entries"][0]["client_ip"], "192.0.2.10");
        let (_, b) = call(&mut app, "GET", &format!("{logs}?status=4xx"), vec![]).await;
        assert_eq!(json_of(&b)["result"]["entries"].as_array().unwrap().len(), 1);
        let (_, b) = call(&mut app, "GET", &format!("{logs}?since=1&path=/c"), vec![]).await;
        assert_eq!(json_of(&b)["result"]["entries"][0]["seq"], 3);
        for since in ["3", "99"] {
            let (sc, b) = call(&mut app, "GET", &format!("{logs}?since={since}"), vec![]).await;
            assert_eq!(sc, StatusCode::OK);
            assert_eq!((json_of(&b)["result"]["entries"].as_array().unwrap().len(), json_of(&b)["result"]["cursor"].clone()), (0, json!(3)), "since={since}");
        }
        for bad in ["limit=0", "limit=1001", "status=abc", "status=", "since=-1", "since=x", "ip=nope", "path=c", "host=a%20b", "foo=1"] {
            let (sc, b) = call(&mut app, "GET", &format!("{logs}?{bad}"), vec![]).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, _) = call(&mut app, "GET", "/client/v4/zones/no-such-zone/logs/requests", vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // log jobs
        let jobs = format!("/client/v4/zones/{z}/logpush/jobs");
        let (sc, _) = call(&mut app, "POST", &jobs, json!({ "name": "j", "destination": "http://logs.example.com/in" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "plain http is refused");
        let (sc, _) = call(&mut app, "POST", &jobs, b"not json".to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, b) = call(&mut app, "POST", &jobs, json!({ "name": "errors", "destination": "https://logs.example.com/in", "status_min": 500 }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let job_id = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        assert_eq!(json_of(&b)["result"]["zone_id"], json!(z));
        let (_, b) = call(&mut app, "GET", &jobs, vec![]).await;
        assert_eq!(json_of(&b)["result"].as_array().unwrap().len(), 1);
        let (sc, _) = call(&mut app, "GET", &format!("/client/v4/zones/{}/logpush/jobs/{job_id}", other.id), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "a job belongs to one zone");
        let (sc, _) = call(&mut app, "PATCH", &format!("{jobs}/{job_id}"), br#"{"batch_seconds":1}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);

        // panel roles: everyone who sees the zone reads the log, only admins send it elsewhere
        let with = |bearer: &str| vec![("authorization", bearer.to_string()), ("content-type", "application/json".to_string())];
        let new_job = json!({ "name": "x", "destination": "https://logs.example.com/x" }).to_string();
        for (bearer, email) in [(&viewer, "viewer@example.com"), (&editor, "editor@example.com")] {
            give(&st, &z, email).await;
            let h = with(bearer);
            let h: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let (sc, _, _) = call_raw(&mut app, "GET", &logs, h.clone(), vec![]).await;
            assert_eq!(sc, StatusCode::OK);
            let (sc, _, _) = call_raw(&mut app, "POST", &jobs, h.clone(), new_job.clone().into_bytes()).await;
            assert_eq!(sc, StatusCode::FORBIDDEN);
            let (sc, _, _) = call_raw(&mut app, "DELETE", &format!("{jobs}/{job_id}"), h, vec![]).await;
            assert_eq!(sc, StatusCode::FORBIDDEN);
        }

        // tokens: analytics is not enough, logs is per zone, writing needs Logs Write
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let h = vec![("authorization", admin.as_str()), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", h, spec.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let analytics = token("Analytics Read").await;
        let read = token("Logs Read").await;
        let write = token("Logs Write").await;
        let mut as_token = async |bearer: &str, method: &str, path: &str, body: Vec<u8>| {
            call_raw(&mut app, method, path, vec![("authorization", bearer), ("content-type", "application/json")], body).await.0
        };
        assert_eq!(as_token(&analytics, "GET", &logs, vec![]).await, StatusCode::FORBIDDEN, "visitor addresses need the logs permission");
        assert_eq!(as_token(&read, "GET", &logs, vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "GET", &jobs, vec![]).await, StatusCode::OK);
        assert_eq!(as_token(&read, "GET", &format!("/client/v4/zones/{}/logs/requests", other.id), vec![]).await, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(as_token(&read, "POST", &jobs, new_job.clone().into_bytes()).await, StatusCode::FORBIDDEN);
        assert_eq!(as_token(&write, "POST", &jobs, new_job.clone().into_bytes()).await, StatusCode::OK);
        assert_eq!(as_token(&write, "DELETE", &format!("{jobs}/{job_id}"), vec![]).await, StatusCode::OK);
        assert_eq!(st.store.items::<crate::edge::reqlog::LogJob>(&z).unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn cloudflare_style_tokens_keys_and_dns() {
        let dir = std::env::temp_dir().join(format!("fucf-api-tokens-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let session = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => token,
            _ => panic!("expected signed in"),
        };
        let one = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.org").unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let as_session = format!("Bearer {session}");

        // a token for DNS on one zone only
        let spec = json!({
            "name": "certbot",
            "policies": [{
                "effect": "allow",
                "resources": { format!("com.cloudflare.api.account.zone.{}", one.id): "*" },
                "permission_groups": [{ "name": "Zone Read" }, { "id": "4755a26eedb94da69e1066d98aa820be" }],
            }],
        });
        let (sc, _, b) = call_raw(
            &mut app,
            "POST",
            "/client/v4/user/tokens",
            vec![("authorization", &as_session), ("content-type", "application/json")],
            spec.to_string().into_bytes(),
        )
        .await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let created = json_of(&b)["result"].clone();
        let value = created["value"].as_str().unwrap().to_string();
        let token_id = created["id"].as_str().unwrap().to_string();
        let bearer = format!("Bearer {value}");
        let auth = || vec![("authorization", bearer.as_str()), ("content-type", "application/json")];

        let (sc, _, b) = call_raw(&mut app, "GET", "/client/v4/user/tokens/verify", auth(), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["id"].as_str()), (StatusCode::OK, Some(token_id.as_str())));
        let (sc, _, b) = call_raw(&mut app, "GET", "/client/v4/zones", auth(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let zones = json_of(&b)["result"].clone();
        assert_eq!(zones.as_array().unwrap().len(), 1, "only the zone the token names: {zones}");
        assert_eq!(zones[0]["account"]["id"], crate::tokens::account_id());

        let rec = json!({ "type": "TXT", "name": "_acme-challenge", "content": "\"abc\"", "ttl": 120 });
        let uri = format!("/client/v4/zones/{}/dns_records", one.id);
        let (sc, _, b) = call_raw(&mut app, "POST", &uri, auth(), rec.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let other_uri = format!("/client/v4/zones/{}/dns_records", other.id);
        let (sc, _, _) = call_raw(&mut app, "POST", &other_uri, auth(), rec.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "not on another zone");
        let (sc, _, _) = call_raw(&mut app, "POST", &format!("/client/v4/zones/{}/purge_cache", one.id), auth(), b"{}".to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "no cache purge in the token");
        let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/users", auth(), vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "users are never for tokens");
        let (sc, _, _) = call_raw(&mut app, "POST", "/client/v4/account/password", auth(), b"{}".to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);

        // proxied, with an own origin port, and SRV through `data`
        let proxied = json!({ "type": "A", "name": "www", "content": "192.0.2.10", "proxied": true, "origin": { "port": 8443, "scheme": "https" } });
        let (sc, _, b) = call_raw(&mut app, "POST", &uri, auth(), proxied.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let www = json_of(&b)["result"].clone();
        assert_eq!((www["proxied"].as_bool(), www["origin"]["port"].as_u64()), (Some(true), Some(8443)));
        let srv = json!({ "type": "SRV", "name": "_sip._tcp", "data": { "priority": 10, "weight": 5, "port": 5060, "target": "sip.example.com" } });
        let (sc, _, b) = call_raw(&mut app, "POST", &uri, auth(), srv.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["priority"], 10);

        // filters
        let (_, _, b) = call_raw(&mut app, "GET", &format!("{uri}?name.startswith=www&proxied=true"), auth(), vec![]).await;
        assert_eq!(json_of(&b)["result"].as_array().unwrap().len(), 1);
        let (_, _, b) = call_raw(&mut app, "GET", &format!("{uri}?type=TXT&type=A&match=any&name.contains=acme"), auth(), vec![]).await;
        assert!(!json_of(&b)["result"].as_array().unwrap().is_empty());
        let (_, _, b) = call_raw(&mut app, "GET", &format!("{uri}?order=type&direction=desc"), auth(), vec![]).await;
        assert_eq!(json_of(&b)["result"][0]["type"], "TXT");

        // batch: drop the TXT, move www, add one
        let txt_id = {
            let (_, _, b) = call_raw(&mut app, "GET", &format!("{uri}?type=TXT"), auth(), vec![]).await;
            json_of(&b)["result"][0]["id"].as_str().unwrap().to_string()
        };
        let batch = json!({
            "deletes": [{ "id": txt_id }],
            "patches": [{ "id": www["id"], "content": "192.0.2.11" }],
            "posts": [{ "type": "AAAA", "name": "v6", "content": "2001:db8::1" }],
        });
        let (sc, _, b) = call_raw(&mut app, "POST", &format!("{uri}/batch"), auth(), batch.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let done = json_of(&b)["result"].clone();
        assert_eq!((done["deletes"].as_array().unwrap().len(), done["patches"][0]["content"].as_str(), done["posts"].as_array().unwrap().len()), (1, Some("192.0.2.11"), 1));
        let (sc, _, b) = call_raw(&mut app, "POST", &format!("{uri}/batch"), auth(), json!({ "deletes": [{ "id": "nope" }] }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));

        // export, and import into the other zone (as the admin's session)
        let (sc, _, b) = call_raw(&mut app, "GET", &format!("{uri}/export"), auth(), vec![]).await;
        let file = String::from_utf8(b).unwrap();
        assert_eq!(sc, StatusCode::OK);
        assert!(file.contains("www.example.com.\t300\tIN\tA\t192.0.2.11 ; cf_tags=cf-proxied:true"), "{file}");
        assert!(file.contains("_sip._tcp.example.com.\t300\tIN\tSRV\t10 5 5060 sip.example.com."), "{file}");
        let imported = "$ORIGIN example.org.\n$TTL 3600\n@ IN SOA ns1 hostmaster ( 1 ; serial\n 7200 3600 1209600 300 )\nwww 300 IN A 192.0.2.20 ; cf_tags=cf-proxied:true\n  IN TXT \"a;b\" ; note\nmail IN MX 10 mx.example.net.\nx IN LOC 1 2 3\n";
        let multipart = format!("--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"z.txt\"\r\nContent-Type: text/plain\r\n\r\n{imported}\r\n--XyZ--\r\n");
        let (sc, _, b) = call_raw(
            &mut app,
            "POST",
            &format!("{other_uri}/import"),
            vec![("authorization", &as_session), ("content-type", "multipart/form-data; boundary=XyZ")],
            multipart.into_bytes(),
        )
        .await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let res = json_of(&b);
        assert_eq!((res["result"]["recs_added"].as_u64(), res["result"]["total_records_parsed"].as_u64()), (Some(3), Some(4)), "{res}");
        let (_, recs) = st.store.list_records(&other.id).unwrap();
        let www_org = recs.iter().find(|r| r.name == "www.example.org").unwrap();
        assert!(www_org.proxied && www_org.ttl == 300);
        let txt = recs.iter().find(|r| r.rtype == "TXT").unwrap();
        assert_eq!((txt.name.as_str(), txt.ttl, txt.comment.as_deref()), ("www.example.org", 3600, Some("note")));
        assert!(txt.content.contains("a;b"));

        // Cloudflare's account paths, and the account itself
        let (sc, _, b) = call_raw(&mut app, "GET", "/client/v4/accounts", auth(), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"][0]["id"].as_str()), (StatusCode::OK, Some(crate::tokens::account_id())));
        let kv = format!("/client/v4/accounts/{}/storage/kv/namespaces", crate::tokens::account_id());
        let (sc, _, _) = call_raw(&mut app, "GET", &kv, auth(), vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "no KV in the token");
        let (sc, _, b) = call_raw(&mut app, "GET", &kv, vec![("authorization", &as_session)], vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/accounts/0000/storage/kv/namespaces", vec![("authorization", &as_session)], vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _, b) = call_raw(&mut app, "GET", "/client/v4/user/tokens/permission_groups", vec![("authorization", &as_session)], vec![]).await;
        assert!(sc == StatusCode::OK && json_of(&b)["result"].as_array().unwrap().iter().any(|g| g["name"] == "DNS Write"));

        // roll: the old value stops working; deleting ends it
        let (sc, _, b) = call_raw(&mut app, "PUT", &format!("/client/v4/user/tokens/{token_id}/value"), vec![("authorization", &as_session)], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let rolled = format!("Bearer {}", json_of(&b)["result"].as_str().unwrap());
        let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/user/tokens/verify", auth(), vec![]).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);
        let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/user/tokens/verify", vec![("authorization", &rolled)], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "DELETE", &format!("/client/v4/user/tokens/{token_id}"), vec![("authorization", &as_session)], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/user/tokens/verify", vec![("authorization", &rolled)], vec![]).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);

        // the Global API Key: what the owner may do, but not the owner's credentials
        let (sc, _, b) = call_raw(
            &mut app,
            "POST",
            "/client/v4/account/api_key",
            vec![("authorization", &as_session), ("content-type", "application/json")],
            br#"{"password":"strong-pass-123"}"#.to_vec(),
        )
        .await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let key = json_of(&b)["result"]["api_key"].as_str().unwrap().to_string();
        let by_key = vec![("x-auth-email", "admin@example.com"), ("x-auth-key", key.as_str())];
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("/client/v4/zones/{}/dns_records", other.id), by_key.clone(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/account", by_key.clone(), vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/zones", vec![("x-auth-email", "admin@example.com"), ("x-auth-key", "wrong")], vec![]).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// The panel's DNS page shows a zone's ID and each record's ID for DDNS
    /// scripts (src/panel.html, "// <ddns>"): with those IDs, a token that has
    /// DNS Write on that zone alone reads the record and changes its content,
    /// the way the page's script does, and nothing else about it changes.
    #[tokio::test]
    async fn the_ids_the_dns_page_shows_are_the_ones_a_ddns_script_updates_a_record_by() {
        let dir = std::env::temp_dir().join(format!("fucf-api-ddns-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let session = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => token,
            _ => panic!("expected signed in"),
        };
        st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.org").unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let as_session = format!("Bearer {session}");
        // as the panel (signed in) or as the script (the token), through the one router
        let mut ask = async |bearer: &str, method: &str, path: &str, body: String| {
            let (sc, _, b) = call_raw(&mut app, method, &format!("/client/v4{path}"), vec![("authorization", bearer), ("content-type", "application/json")], body.into_bytes()).await;
            (sc, String::from_utf8_lossy(&b).to_string())
        };
        macro_rules! panel {
            ($method:expr, $path:expr, $body:expr) => {{
                let body: Value = $body;
                let (sc, b) = ask(&as_session, $method, &$path, if body.is_null() { String::new() } else { body.to_string() }).await;
                assert_eq!(sc, StatusCode::OK, "{} {}: {b}", $method, $path);
                json_of(b.as_bytes())["result"].clone()
            }};
        }

        // what the page shows: the zone's id from the zone list, the record's from the record list
        let zones = panel!("GET", "/zones?per_page=500".to_string(), Value::Null);
        let zone = zones.as_array().unwrap().iter().find(|z| z["name"] == "example.com").unwrap()["id"].as_str().unwrap().to_string();
        let made = panel!("POST", format!("/zones/{zone}/dns_records"), json!({ "type": "A", "name": "home", "content": "192.0.2.10", "proxied": true, "ttl": 300, "comment": "router", "origin": { "port": 8443, "scheme": "https" } }));
        let listed = panel!("GET", format!("/zones/{zone}/dns_records?per_page=5000"), Value::Null);
        let rec = listed.as_array().unwrap().iter().find(|r| r["name"] == "home.example.com").unwrap().clone();
        assert_eq!(rec["id"], made["id"]);
        assert_eq!(rec["zone_id"].as_str(), Some(zone.as_str()));
        let rec_id = rec["id"].as_str().unwrap().to_string();
        let other_rec = panel!("POST", format!("/zones/{}/dns_records", other.id), json!({ "type": "A", "name": "home", "content": "192.0.2.20" }))["id"].as_str().unwrap().to_string();

        // the token the page's "创建令牌" offers: DNS Write, on this zone alone
        let spec = json!({ "name": "DDNS home.example.com", "policies": [{ "effect": "allow",
            "resources": { format!("com.cloudflare.api.account.zone.{zone}"): "*" }, "permission_groups": [{ "id": "4755a26eedb94da69e1066d98aa820be" }] }] });
        let value = panel!("POST", "/user/tokens".to_string(), spec)["value"].as_str().unwrap().to_string();
        let bearer = format!("Bearer {value}");
        let api = format!("/zones/{zone}/dns_records/{rec_id}");

        // OLD=$(curl "$API" | sed -n 's/.*"content":"\([^"]*\)".*/\1/p'): one line of compact JSON, one "content"
        let (sc, body) = ask(&bearer, "GET", &api, String::new()).await;
        assert_eq!(sc, StatusCode::OK, "{body}");
        assert!(!body.trim_end().contains('\n'), "one line: {body}");
        assert_eq!(body.matches("\"content\":\"").count(), 1, "{body}");
        assert!(body.contains("\"content\":\"192.0.2.10\""), "{body}");

        // curl -X PATCH "$API" --data "{\"content\":\"$IP\"}"
        let (sc, body) = ask(&bearer, "PATCH", &api, r#"{"content":"203.0.113.9"}"#.into()).await;
        assert_eq!(sc, StatusCode::OK, "{body}");
        let after = panel!("GET", format!("/zones/{zone}/dns_records?per_page=5000"), Value::Null);
        assert_eq!(after.as_array().unwrap().len(), listed.as_array().unwrap().len(), "changed in place, nothing added");
        let now = after.as_array().unwrap().iter().find(|r| r["id"] == rec["id"]).unwrap();
        assert_eq!(now["content"], "203.0.113.9");
        for k in ["name", "type", "proxied", "ttl", "comment", "origin", "zone_id"] {
            assert_eq!(now[k], rec[k], "{k} stays as it was");
        }

        // the IDs must go together, and the token reaches no other zone
        assert_ne!(ask(&bearer, "PATCH", &format!("/zones/{}/dns_records/{rec_id}", other.id), r#"{"content":"203.0.113.1"}"#.into()).await.0, StatusCode::OK);
        assert_ne!(ask(&bearer, "PATCH", &format!("/zones/{zone}/dns_records/{other_rec}"), r#"{"content":"203.0.113.1"}"#.into()).await.0, StatusCode::OK);
        assert_eq!(ask(&bearer, "PATCH", &format!("/zones/{}/dns_records/{other_rec}", other.id), r#"{"content":"203.0.113.1"}"#.into()).await.0, StatusCode::FORBIDDEN);
        let theirs = panel!("GET", format!("/zones/{}/dns_records/{other_rec}", other.id), Value::Null);
        assert_eq!(theirs["content"], "192.0.2.20");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_owner_marks_which_worker_vars_are_secrets_and_names_only_guess_until_then() {
        let dir = std::env::temp_dir().join(format!("fucf-api-secretvars-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let mut app = router(st.clone());
        let (sc, _) = call(&mut app, "PUT", "/client/v4/workers/scripts/sv", b"export default { fetch() { return new Response('ok'); } }".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let settings = "/client/v4/workers/scripts/sv/settings";
        let secrets = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap()["result"]["secret_vars"].clone();
        let withheld = |st: &ApiState| {
            let mut d = st.store.with_data(|d| d.clone());
            crate::withheld::config(&mut d);
            let w = d.workers.iter().find(|w| w.name == "sv").unwrap().clone();
            (w.vars.clone(), crate::withheld::worker_needs_full_node(&w))
        };

        // nothing marked yet: the names guess, and the script is as older nodes keep it
        let (sc, b) = call(&mut app, "PATCH", settings, json!({ "vars": { "API_KEY": "test-only-k", "REGION": "test-only-r" } }).to_string().into_bytes()).await;
        assert_eq!((sc, secrets(&b)), (StatusCode::OK, json!(["API_KEY"])));
        assert!(st.store.get_worker("sv").unwrap().secret_vars.is_none());
        let (vars, full) = withheld(&st);
        assert_eq!((vars["API_KEY"].as_str(), vars["REGION"].as_str(), full), ("", "test-only-r", true));

        // marked: the marks decide, whatever the names say
        let (sc, b) = call(&mut app, "PATCH", settings, json!({ "secret_vars": ["REGION"] }).to_string().into_bytes()).await;
        assert_eq!((sc, secrets(&b)), (StatusCode::OK, json!(["REGION"])));
        let (vars, full) = withheld(&st);
        assert_eq!((vars["API_KEY"].as_str(), vars["REGION"].as_str(), full), ("test-only-k", "", true));
        let (sc, b) = call(&mut app, "PATCH", settings, json!({ "secret_vars": [] }).to_string().into_bytes()).await;
        assert_eq!((sc, secrets(&b)), (StatusCode::OK, json!([])));
        assert!(!withheld(&st).1, "no secret: the Worker runs on accelerate nodes too");

        // a name that is not a var is refused; a new var is marked as its name says; a var gone loses its mark
        let (sc, _) = call(&mut app, "PATCH", settings, json!({ "secret_vars": ["NOPE"] }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, b) = call(&mut app, "PATCH", settings, json!({ "vars": { "API_KEY": "test-only-k", "NEW_TOKEN": "test-only-t" } }).to_string().into_bytes()).await;
        assert_eq!((sc, secrets(&b)), (StatusCode::OK, json!(["NEW_TOKEN"])));
        let (sc, b) = call(&mut app, "PATCH", settings, json!({ "vars": { "PLAIN_KEY": "x" }, "secret_vars": [] }).to_string().into_bytes()).await;
        assert_eq!((sc, secrets(&b)), (StatusCode::OK, json!([])), "both in one change: the marks given win");
        let (sc, b) = call(&mut app, "GET", settings, vec![]).await;
        assert_eq!((sc, secrets(&b)), (StatusCode::OK, json!([])));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn viewer_redaction_for_workers_and_kv() {
        let dir = std::env::temp_dir().join(format!("fucf-api-viewer-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let (viewer, _) = st.accounts.create_user("view@example.com", Role::Viewer, Some("viewer-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let viewer_id = viewer["id"].as_str().unwrap().to_string();
        let viewer_tok = match st.accounts.login("view@example.com", "viewer-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => token,
            _ => panic!("expected signed in"),
        };
        let mut app = router(st.clone());

        let (sc, _) = call(&mut app, "PUT", "/client/v4/workers/scripts/secw", b"export default { fetch() { return new Response('ok'); } }".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app, "PATCH", "/client/v4/workers/scripts/secw/settings", br#"{"vars":{"API_KEY":"supersecret"}}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, b) = call(&mut app, "POST", "/client/v4/kv/namespaces", br#"{"title":"secns"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let ns_id = serde_json::from_slice::<Value>(&b).unwrap()["result"]["id"].as_str().unwrap().to_string();
        let (sc, _) = call(&mut app, "PUT", &format!("/client/v4/kv/namespaces/{ns_id}/values/tok"), b"secretval".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);

        let auth_hdr = format!("Bearer {viewer_tok}");
        let (sc, _, _) = call_raw(
            &mut app,
            "POST",
            "/client/v4/account/password",
            vec![("authorization", &auth_hdr), ("content-type", "application/json")],
            br#"{"current":"viewer-pass-123","new":"viewer-pass-456"}"#.to_vec(),
        ).await;
        assert_eq!(sc, StatusCode::OK);

        // the administrators' script and namespace are not there for the viewer at all
        for path in ["/client/v4/workers/scripts/secw".to_string(), "/client/v4/workers/scripts/secw/settings".to_string(), format!("/client/v4/kv/namespaces/{ns_id}/values/tok")] {
            let (sc, _, _) = call_raw(&mut app, "GET", &path, vec![("authorization", &auth_hdr)], vec![]).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{path}");
        }

        // their own (from when they could still write): settings with the vars hidden, no source, no values
        let change = crate::store::WorkerChange {
            script: Some("export default { fetch() { return new Response('mine'); } }".into()),
            vars: Some(std::collections::BTreeMap::from([("TOKEN".to_string(), "hidden".to_string())])),
            ..Default::default()
        };
        st.store.change_worker_async(Some(viewer_id.clone()), "vw", change).await.unwrap();
        let (sc, _, b) = call_raw(&mut app, "GET", "/client/v4/workers/scripts/vw/settings", vec![("authorization", &auth_hdr)], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["result"]["vars"]["TOKEN"], "***");
        let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/workers/scripts/vw", vec![("authorization", &auth_hdr)], vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        let (sc, _, b) = call_raw(&mut app, "GET", "/client/v4/workers/scripts", vec![("authorization", &auth_hdr)], vec![]).await;
        assert_eq!((sc, serde_json::from_slice::<Value>(&b).unwrap()["result"].as_array().unwrap().len()), (StatusCode::OK, 1), "their own only");
        let kv = st.edge.kv.get().unwrap().clone();
        let own_ns = kv.create_namespace_for("viewer-ns", Some(viewer_id.clone())).unwrap();
        kv.put(&own_ns.id, "k", b"v", None, None, None).unwrap();
        let (sc, _, b) = call_raw(&mut app, "GET", &format!("/client/v4/kv/namespaces/{}/keys", own_ns.id), vec![("authorization", &auth_hdr)], vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("/client/v4/kv/namespaces/{}/values/k", own_ns.id), vec![("authorization", &auth_hdr)], vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_users_workers_and_storage_are_their_own_bound_only_to_their_own_and_kept_to_the_quotas() {
        let dir = std::env::temp_dir().join(format!("fucf-api-accounts-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let alice = signed_in_editor(&st, &mut app, "alice").await;
        let bob = signed_in_editor(&st, &mut app, "bob").await;
        let admin = "Bearer test-token".to_string();
        let mut ask = async |bearer: &str, method: &str, path: &str, body: &[u8]| {
            let h = vec![("authorization", bearer), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, method, &format!("/client/v4{path}"), h, body.to_vec()).await;
            (sc, serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null))
        };
        let code = |v: &Value| v["errors"][0]["code"].clone();
        let id = |v: &Value| v["result"]["id"].as_str().unwrap().to_string();
        let ids = |v: &Value| v["result"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let script = b"export default { fetch() { return new Response('hi'); } }";

        // each account makes its own storage, which the others do not see
        let (sc, v) = ask(&alice, "POST", "/kv/namespaces", br#"{"title":"cache"}"#).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let alice_ns = id(&v);
        let (sc, v) = ask(&bob, "POST", "/kv/namespaces", br#"{"title":"cache"}"#).await;
        assert_eq!(sc, StatusCode::OK, "a title is the account's own: {v}");
        let bob_ns = id(&v);
        let (_, v) = ask(&admin, "POST", "/kv/namespaces", br#"{"title":"admins"}"#).await;
        let admin_ns = id(&v);
        let (_, v) = ask(&alice, "GET", "/kv/namespaces", b"").await;
        assert_eq!(ids(&v), [alice_ns.clone()]);
        let (_, v) = ask(&admin, "GET", "/kv/namespaces", b"").await;
        assert_eq!(ids(&v).len(), 3, "administrators see every account's");
        for (method, path) in [
            ("GET", format!("/kv/namespaces/{bob_ns}")),
            ("GET", format!("/kv/namespaces/{bob_ns}/keys")),
            ("PUT", format!("/kv/namespaces/{bob_ns}/values/k")),
            ("PATCH", format!("/kv/namespaces/{bob_ns}")),
            ("DELETE", format!("/kv/namespaces/{bob_ns}")),
            ("GET", format!("/kv/namespaces/{admin_ns}/keys")),
        ] {
            let (sc, _) = ask(&alice, method, &path, br#"{"title":"mine now"}"#).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }
        let (sc, v) = ask(&alice, "POST", "/d1/database", br#"{"name":"main"}"#).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let alice_db = id(&v);
        let (sc, _) = ask(&alice, "POST", &format!("/d1/database/{alice_db}/query"), br#"{"sql":"CREATE TABLE t (v TEXT)"}"#).await;
        assert_eq!(sc, StatusCode::OK);
        for (method, path) in [("GET", format!("/d1/database/{alice_db}")), ("POST", format!("/d1/database/{alice_db}/query")), ("DELETE", format!("/d1/database/{alice_db}"))] {
            let (sc, _) = ask(&bob, method, &path, br#"{"sql":"SELECT * FROM t"}"#).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }

        // a user's Worker is bound only to that user's storage, and never to Hyperdrive or Analytics Engine
        let (sc, v) = ask(&alice, "PUT", "/workers/scripts/aw", script).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let settings = "/workers/scripts/aw/settings";
        let (sc, v) = ask(&alice, "PATCH", settings, json!({ "kv_bindings": { "KV": alice_ns }, "d1_bindings": { "DB": alice_db } }).to_string().as_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        for ns in [&bob_ns, &admin_ns, &"no-such-namespace".to_string()] {
            let (sc, v) = ask(&alice, "PATCH", settings, json!({ "kv_bindings": { "KV": ns } }).to_string().as_bytes()).await;
            assert_eq!((sc, code(&v)), (StatusCode::BAD_REQUEST, json!(10041)), "{ns}");
        }
        for body in [json!({ "hyperdrive_bindings": { "HD": "0123456789abcdef0123456789abcdef" } }), json!({ "analytics_engine_bindings": { "AE": "events" } })] {
            let (sc, _) = ask(&alice, "PATCH", settings, body.to_string().as_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}");
        }
        // whoever binds it: an administrator neither
        let (sc, _) = ask(&admin, "PATCH", settings, json!({ "kv_bindings": { "KV": admin_ns } }).to_string().as_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        assert_eq!(st.store.get_worker("aw").unwrap().kv_bindings.get("KV"), Some(&alice_ns), "unchanged");
        // the administrators' own Workers may use anybody's
        let (sc, _) = ask(&admin, "PUT", "/workers/scripts/adm", script).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, v) = ask(&admin, "PATCH", "/workers/scripts/adm/settings", json!({ "kv_bindings": { "KV": alice_ns } }).to_string().as_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{v}");

        // a workflow runs only its account's script, and is bound only to its account's scripts
        let (sc, _) = ask(&alice, "PUT", "/workflows/flow", br#"{"script_name":"adm","class_name":"Flow"}"#).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "the administrators' script is not there for her");
        let (sc, v) = ask(&alice, "PUT", "/workflows/flow", br#"{"script_name":"aw","class_name":"Flow"}"#).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let (sc, _) = ask(&bob, "GET", "/workflows/flow", b"").await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _) = ask(&bob, "PUT", "/workers/scripts/bw", script).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = ask(&bob, "PATCH", "/workers/scripts/bw/settings", br#"{"workflow_bindings":{"FLOW":"flow"}}"#).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);

        // everybody reads the limits with their own usage; only administrators change them
        let (sc, v) = ask(&alice, "GET", "/workers/limits", b"").await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let r = &v["result"];
        assert_eq!((r["limited"].clone(), r["cpu_ms"].clone()), (json!(true), r["limits"]["cpu_ms"].clone()));
        assert_eq!((r["usage"]["scripts"].clone(), r["usage"]["workflows"].clone()), (json!(1), json!(1)));
        assert_eq!((r["usage"]["kv"]["namespaces"].clone(), r["usage"]["d1"]["databases"].clone()), (json!(1), json!(1)));
        let (_, v) = ask(&admin, "GET", "/workers/limits", b"").await;
        assert_eq!((v["result"]["limited"].clone(), v["result"]["cpu_ms"].clone()), (json!(false), v["result"]["limits"]["admin_cpu_ms"].clone()));
        let (sc, _) = ask(&alice, "PATCH", "/workers/limits", br#"{"scripts":100}"#).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        for bad in [r#"{"scripts":-1}"#, r#"{"cpu_ms":0}"#, r#"{"nope":1}"#] {
            let (sc, _) = ask(&admin, "PATCH", "/workers/limits", bad.as_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}");
        }
        let tight = json!({ "scripts": 2, "script_bytes": 200, "kv_namespaces": 1, "kv_keys": 1, "d1_databases": 1, "workflows": 1, "crons": 1, "routes": 1 });
        let (sc, v) = ask(&admin, "PATCH", "/workers/limits", tight.to_string().as_bytes()).await;
        assert_eq!((sc, v["result"]["limits"]["scripts"].clone()), (StatusCode::OK, json!(2)));

        // going over answers a 400 with the quota's own code
        let (sc, _) = ask(&alice, "PUT", "/workers/scripts/aw2", script).await;
        assert_eq!(sc, StatusCode::OK);
        let big = format!("export default {{ fetch() {{ return new Response('{}'); }} }}", "x".repeat(200));
        let (sc, _) = ask(&alice, "PUT", "/workers/scripts/aw2", big.as_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let over = [
            ("PUT", "/workers/scripts/aw3".to_string(), script.to_vec(), 10037),
            ("PUT", "/workers/scripts/aw2".to_string(), big.into_bytes(), 10027),
            ("POST", "/kv/namespaces".to_string(), br#"{"title":"second"}"#.to_vec(), 10053),
            ("POST", "/d1/database".to_string(), br#"{"name":"second"}"#.to_vec(), 7501),
            ("PUT", "/workflows/flow2".to_string(), br#"{"script_name":"aw","class_name":"Flow"}"#.to_vec(), 10052),
            ("PATCH", settings.to_string(), br#"{"crons":["* * * * *","0 * * * *"]}"#.to_vec(), 10049),
        ];
        for (method, path, body, want) in over {
            let (sc, v) = ask(&alice, method, &path, &body).await;
            assert_eq!((sc, code(&v)), (StatusCode::BAD_REQUEST, json!(want)), "{method} {path}: {v}");
            assert!(v["errors"][0]["message"].as_str().unwrap().contains("PATCH /workers/limits"), "{v}");
        }
        let (sc, _) = ask(&alice, "PUT", &format!("/kv/namespaces/{alice_ns}/values/one"), b"1").await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, v) = ask(&alice, "PUT", &format!("/kv/namespaces/{alice_ns}/values/two"), b"2").await;
        assert_eq!((sc, code(&v)), (StatusCode::BAD_REQUEST, json!(10057)), "{v}");
        let (sc, _) = ask(&alice, "PUT", &format!("/kv/namespaces/{alice_ns}/values/one"), b"one").await;
        assert_eq!(sc, StatusCode::OK, "a key that is there may change");
        let (sc, v) = ask(&alice, "POST", "/zones", br#"{"name":"alice.example.com"}"#).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let zone = id(&v);
        let (sc, v) = ask(&alice, "POST", &format!("/zones/{zone}/workers/routes"), br#"{"pattern":"alice.example.com/a/*","script":"aw"}"#).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let (sc, v) = ask(&alice, "POST", &format!("/zones/{zone}/workers/routes"), br#"{"pattern":"alice.example.com/b/*","script":"aw"}"#).await;
        assert_eq!((sc, code(&v)), (StatusCode::BAD_REQUEST, json!(10050)), "{v}");
        // nor the script's own routes
        let (sc, v) = ask(&alice, "PUT", "/workers/scripts/aw/routes", br#"[{"pattern":"alice.example.com/a/*"},{"pattern":"alice.example.com/b/*"}]"#).await;
        assert_eq!((sc, code(&v)), (StatusCode::BAD_REQUEST, json!(10050)), "{v}");
        // bob's quota is his own
        let (sc, _) = ask(&bob, "POST", "/d1/database", br#"{"name":"main"}"#).await;
        assert_eq!(sc, StatusCode::OK);
        // and administrators have none
        for name in ["adm2", "adm3"] {
            let (sc, _) = ask(&admin, "PUT", &format!("/workers/scripts/{name}"), script).await;
            assert_eq!(sc, StatusCode::OK, "{name}");
        }
        let (sc, _) = ask(&admin, "POST", "/kv/namespaces", br#"{"title":"more"}"#).await;
        assert_eq!(sc, StatusCode::OK);

        // a user's API token with the Workers permissions reaches what its user owns, nothing else
        let account = json!({ format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" });
        let spec = json!({ "name": "deploy", "policies": [{ "effect": "allow", "resources": account,
            "permission_groups": [{ "name": "Workers Scripts Write" }, { "name": "Workers KV Storage Write" }, { "name": "D1 Write" }] }] });
        let (sc, v) = ask(&alice, "POST", "/user/tokens", spec.to_string().as_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let token = format!("Bearer {}", v["result"]["value"].as_str().unwrap());
        let (_, v) = ask(&token, "GET", "/workers/scripts", b"").await;
        assert_eq!(ids(&v), ["aw", "aw2"]);
        let (sc, _) = ask(&token, "PUT", "/workers/scripts/aw2", script).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = ask(&token, "GET", &format!("/kv/namespaces/{alice_ns}/keys"), b"").await;
        assert_eq!(sc, StatusCode::OK);
        for path in ["/workers/scripts/adm/settings".to_string(), "/workers/scripts/bw/settings".to_string(), format!("/kv/namespaces/{bob_ns}/keys")] {
            let (sc, _) = ask(&token, "GET", &path, b"").await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{path}");
        }

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn alert_channels_through_the_api_keep_their_secrets_and_their_permissions() {
        let dir = std::env::temp_dir().join(format!("fucf-api-alerts-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        // (each made in their own name: no password change pending)
        st.accounts.create_user("edit@example.com", Role::Editor, Some("editor-pass-123"), "edit@example.com", &Client::default()).unwrap();
        st.accounts.create_user("view@example.com", Role::Viewer, Some("viewer-pass-123"), "view@example.com", &Client::default()).unwrap();
        let session = |email: &str, password: &str| match st.accounts.login(email, password, &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let admin = session("admin@example.com", "strong-pass-123");
        let editor = session("edit@example.com", "editor-pass-123");
        let viewer = session("view@example.com", "viewer-pass-123");
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let as_who = |auth: &str| -> Vec<(&'static str, String)> { vec![("authorization", auth.to_string()), ("content-type", "application/json".to_string())] };
        let bot = format!("{}:{}", 12345, "test-token-".repeat(3));
        let base = "/client/v4/alerts/channels";

        let hook = json!({ "name": "ops", "kind": "webhook", "url": "https://hooks.example.com/services/test-secret", "events": ["node_offline", "under_attack"] });
        let (sc, b) = call(&mut app, "POST", base, hook.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(!String::from_utf8_lossy(&b).contains("test-secret"));
        let hook_id = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let tg = json!({ "name": "chat", "kind": "telegram", "bot_token": bot, "chat_id": "-1001234", "events": ["traffic_limit"] });
        let (sc, b) = call(&mut app, "POST", base, tg.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["bot_token"], "***");
        let tg_id = json_of(&b)["result"]["id"].as_str().unwrap().to_string();

        // nothing that answers shows a secret
        for path in [base.to_string(), format!("{base}/{hook_id}"), format!("{base}/{tg_id}")] {
            let (sc, b) = call(&mut app, "GET", &path, vec![]).await;
            let text = String::from_utf8_lossy(&b).to_string();
            assert_eq!(sc, StatusCode::OK);
            assert!(!text.contains("test-secret") && !text.contains("test-token") && !text.contains("\"sync\""), "{text}");
        }
        // what was shown, sent back whole with a change, keeps the secret
        let (_, b) = call(&mut app, "GET", &format!("{base}/{hook_id}"), vec![]).await;
        let mut shown = json_of(&b)["result"].clone();
        shown["name"] = json!("ops renamed");
        let (sc, b) = call(&mut app, "PUT", &format!("{base}/{hook_id}"), shown.to_string().into_bytes()).await;
        assert_eq!((sc, json_of(&b)["result"]["name"].clone()), (StatusCode::OK, json!("ops renamed")));
        assert_eq!(st.store.get_alert_channel(&hook_id).unwrap().url, "https://hooks.example.com/services/test-secret");
        let (sc, _) = call(&mut app, "PATCH", &format!("{base}/{tg_id}"), br#"{"bot_token":"***","chat_id":"@example_alerts"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let kept = st.store.get_alert_channel(&tg_id).unwrap();
        assert_eq!((kept.bot_token.as_str(), kept.chat_id.as_str()), (bot.as_str(), "@example_alerts"));

        // refused, and nothing changes
        for (method, path, body) in [
            ("POST", base.to_string(), json!({ "name": "x", "kind": "webhook", "url": "http://hooks.example.com/x", "events": ["node_offline"] })),
            ("POST", base.to_string(), json!({ "name": "x", "kind": "webhook", "url": "https://hooks.example.com/x", "events": [] })),
            ("POST", base.to_string(), json!({ "name": "x", "kind": "sms", "events": ["node_offline"] })),
            ("POST", base.to_string(), json!({ "name": "x", "kind": "telegram", "bot_token": "***", "chat_id": "42", "events": ["node_offline"] })),
            ("PUT", format!("{base}/{hook_id}"), json!({ "url": "https://hooks.example.net/***" })),
            ("PATCH", format!("{base}/{hook_id}"), json!({ "events": ["node_offline", "nope"] })),
        ] {
            let (sc, b) = call(&mut app, method, &path, body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{method} {path} {body}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, _) = call(&mut app, "POST", base, b"not json".to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        assert_eq!(st.store.list_alert_channels().len(), 2);
        assert_eq!(st.store.get_alert_channel(&hook_id).unwrap().events, vec!["node_offline", "under_attack"]);
        for (method, path) in [("GET", format!("{base}/no-such-id")), ("PUT", format!("{base}/no-such-id")), ("DELETE", format!("{base}/no-such-id")), ("POST", format!("{base}/no-such-id/test"))] {
            let (sc, _) = call(&mut app, method, &path, br#"{"name":"x"}"#.to_vec()).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }

        // this test starts no checks: the route answers all the same
        let (sc, b) = call(&mut app, "GET", "/client/v4/alerts/active", vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(json_of(&b)["result"]["alerts"].is_array());

        // roles: viewers and editors read, only administrators change or test
        for who in [&viewer, &editor] {
            let h = as_who(who);
            let (sc, _, b) = call_raw(&mut app, "GET", base, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), vec![]).await;
            assert_eq!(sc, StatusCode::OK);
            assert!(!String::from_utf8_lossy(&b).contains("test-secret"));
            for (method, path) in [("POST", base.to_string()), ("PATCH", format!("{base}/{hook_id}")), ("DELETE", format!("{base}/{hook_id}")), ("POST", format!("{base}/{hook_id}/test"))] {
                let (sc, _, _) = call_raw(&mut app, method, &path, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), hook.to_string().into_bytes()).await;
                assert_eq!(sc, StatusCode::FORBIDDEN, "{method} {path}");
            }
        }
        assert_eq!(st.store.list_alert_channels().len(), 2);

        // tokens: a fleet token is not enough; Notifications Read reads, Write changes
        let token_with = |group: &str| {
            json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" }, "permission_groups": [{ "name": group }] }],
            })
        };
        let mut bearer = HashMap::new();
        for group in ["Fleet Write", "Notifications Read", "Notifications Write"] {
            let h = as_who(&admin);
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", h.iter().map(|(k, v)| (*k, v.as_str())).collect(), token_with(group).to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            bearer.insert(group, format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap()));
        }
        let expect = [
            ("Fleet Write", "GET", base.to_string(), StatusCode::FORBIDDEN),
            ("Notifications Read", "GET", "/client/v4/alerts/active".to_string(), StatusCode::OK),
            ("Notifications Read", "GET", base.to_string(), StatusCode::OK),
            ("Notifications Read", "DELETE", format!("{base}/{tg_id}"), StatusCode::FORBIDDEN),
            ("Notifications Write", "DELETE", format!("{base}/{tg_id}"), StatusCode::OK),
        ];
        for (group, method, path, status) in expect {
            let h = as_who(&bearer[group]);
            let (sc, _, b) = call_raw(&mut app, method, &path, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), vec![]).await;
            assert_eq!(sc, status, "{group}: {method} {path}");
            assert!(!String::from_utf8_lossy(&b).contains("test-secret"));
        }
        assert!(st.store.get_alert_channel(&tg_id).is_none());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn hyperdrive_configs_never_show_their_password_and_only_administrators_see_or_change_them() {
        let dir = std::env::temp_dir().join(format!("fucf-api-hd-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.accounts.create_user("edit@example.com", Role::Editor, Some("editor-pass-123"), "edit@example.com", &Client::default()).unwrap();
        st.accounts.create_user("view@example.com", Role::Viewer, Some("viewer-pass-123"), "view@example.com", &Client::default()).unwrap();
        let session = |email: &str, password: &str| match st.accounts.login(email, password, &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let admin = session("admin@example.com", "strong-pass-123");
        let editor = session("edit@example.com", "editor-pass-123");
        let viewer = session("view@example.com", "viewer-pass-123");
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let as_who = |auth: &str| -> Vec<(&'static str, String)> { vec![("authorization", auth.to_string()), ("content-type", "application/json".to_string())] };
        let base = format!("/client/v4/accounts/{}/hyperdrive/configs", crate::tokens::account_id());
        const PASSWORD: &str = "test-only-hd-password";

        // made: the answer has everything but the password
        let config = json!({
            "name": "shop-db",
            "origin": { "scheme": "postgresql", "host": "db.example.com", "port": 5432, "database": "shop", "user": "app", "password": PASSWORD },
            "caching": { "disabled": true },
        });
        let (sc, b) = call(&mut app, "POST", &base, config.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(!String::from_utf8_lossy(&b).contains(PASSWORD));
        let made = json_of(&b)["result"].clone();
        let id = made["id"].as_str().unwrap().to_string();
        assert_eq!((made["origin"]["host"].as_str(), made["origin"]["user"].as_str()), (Some("db.example.com"), Some("app")));
        assert!(made["origin"].get("password").is_none());
        assert_eq!(st.store.get_hyperdrive_config(&id).unwrap().origin.password, PASSWORD);

        // read back in every way, and changed without the password: it stays, unshown
        for path in [base.clone(), format!("{base}/{id}"), "/client/v4/hyperdrive/configs".to_string()] {
            let (sc, b) = call(&mut app, "GET", &path, vec![]).await;
            assert_eq!(sc, StatusCode::OK, "{path}");
            let text = String::from_utf8_lossy(&b).to_string();
            assert!(text.contains(&id) && !text.contains(PASSWORD) && !text.contains("\"sync\""), "{path}: {text}");
        }
        let same_place = json!({ "scheme": "postgresql", "host": "db.example.com", "port": 5432, "database": "shop2", "user": "app2" });
        let (sc, b) = call(&mut app, "PATCH", &format!("{base}/{id}"), json!({ "name": "shop-primary", "origin": same_place }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(!String::from_utf8_lossy(&b).contains(PASSWORD));
        let kept = st.store.get_hyperdrive_config(&id).unwrap();
        assert_eq!((kept.name.as_str(), kept.origin.database.as_str(), kept.origin.password.as_str()), ("shop-primary", "shop2", PASSWORD));

        // refused, and nothing changes
        for (method, path, body) in [
            ("POST", base.clone(), json!({ "name": "metadata", "origin": { "scheme": "postgres", "host": "169.254.169.254", "port": 5432, "database": "d", "user": "u", "password": "p" } })),
            ("POST", base.clone(), json!({ "name": "loop", "origin": { "scheme": "postgres", "host": "127.0.0.1", "port": 5432, "database": "d", "user": "u", "password": "p" } })),
            ("POST", base.clone(), json!({ "name": "private", "origin": { "scheme": "postgres", "host": "10.0.0.5", "port": 5432, "database": "d", "user": "u", "password": "p" } })),
            ("POST", base.clone(), json!({ "name": "local", "origin": { "scheme": "postgres", "host": "localhost", "port": 5432, "database": "d", "user": "u", "password": "p" } })),
            ("POST", base.clone(), json!({ "name": "mysql", "origin": { "scheme": "mysql", "host": "db.example.net", "port": 3306, "database": "d", "user": "u", "password": "p" } })),
            ("POST", base.clone(), json!({ "name": "no-password", "origin": { "scheme": "postgres", "host": "db.example.net", "port": 5432, "database": "d", "user": "u" } })),
            ("PATCH", format!("{base}/{id}"), json!({ "origin": { "scheme": "postgresql", "host": "db.example.net", "port": 5432, "database": "shop", "user": "app" } })),
            ("PATCH", format!("{base}/{id}"), json!({ "origin": { "scheme": "postgresql", "host": "db.example.com", "port": 6543, "database": "shop", "user": "app" } })),
            ("POST", base.clone(), json!({ "name": "plain", "origin": { "scheme": "postgres", "host": "192.0.2.10", "port": 5432, "database": "d", "user": "u", "password": "p" }, "mtls": { "sslmode": "disable" } })),
            ("PATCH", format!("{base}/{id}"), json!({ "mtls": { "sslmode": "verify-ca" } })),
            ("PUT", format!("{base}/{id}"), json!({ "name": "only-a-name" })),
        ] {
            let (sc, b) = call(&mut app, method, &path, body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{method} {path} {body}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, _) = call(&mut app, "POST", &base, b"not json".to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let twin = json!({ "name": "shop-primary", "origin": { "scheme": "postgres", "host": "db.example.net", "port": 5432, "database": "d", "user": "u", "password": "p" } });
        let (sc, _) = call(&mut app, "POST", &base, twin.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::CONFLICT, "names are unique");
        assert_eq!(st.store.list_hyperdrive_configs().len(), 1);
        assert_eq!(st.store.get_hyperdrive_config(&id).unwrap().origin.host, "db.example.com");
        for method in ["GET", "PATCH", "DELETE"] {
            let (sc, _) = call(&mut app, method, &format!("{base}/0123456789abcdef0123456789abcdef"), br#"{"name":"x"}"#.to_vec()).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method}");
        }

        // roles: viewers and editors neither read nor change them
        for who in [&viewer, &editor] {
            let h = as_who(who);
            for (method, path) in [("GET", base.clone()), ("GET", format!("{base}/{id}")), ("POST", base.clone()), ("PATCH", format!("{base}/{id}")), ("DELETE", format!("{base}/{id}"))] {
                let (sc, _, b) = call_raw(&mut app, method, &path, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), config.to_string().into_bytes()).await;
                assert_eq!(sc, StatusCode::FORBIDDEN, "{method} {path}");
                assert!(!String::from_utf8_lossy(&b).contains("db.example.com"));
            }
        }
        let h = as_who(&admin);
        let (sc, _, _) = call_raw(&mut app, "GET", &base, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(st.store.list_hyperdrive_configs().len(), 1);

        // a Worker binds it by id; a bad binding is refused, and a bound config stays
        st.store.put_worker_async("hd-worker", Some("export default { fetch() { return new Response('ok') } }".into()), None).await.unwrap();
        let settings = "/client/v4/workers/scripts/hd-worker/settings";
        for body in [
            json!({ "hyperdrive_bindings": { "DB": "0123456789abcdef0123456789abcdef" } }),
            json!({ "hyperdrive_bindings": { "not a name": id } }),
            json!({ "hyperdrive_bindings": { "DB": id }, "vars": { "DB": "x" } }),
        ] {
            let (sc, b) = call(&mut app, "PATCH", settings, body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, b) = call(&mut app, "PATCH", settings, json!({ "hyperdrive_bindings": { "DB": id } }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["hyperdrive_bindings"]["DB"], json!(id));
        let (sc, _) = call(&mut app, "PATCH", settings, json!({ "vars": { "DB": "hides the binding" } }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, b) = call(&mut app, "GET", settings, vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json_of(&b)["result"]["hyperdrive_bindings"]["DB"], json!(id));
        let (sc, b) = call(&mut app, "DELETE", &format!("{base}/{id}"), vec![]).await;
        assert_eq!(sc, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("hd-worker"));
        // the code of a bound Worker runs SQL as the database user: an editor may
        // neither change the administrators' Workers (not there for them, and
        // their names taken) nor bind a config to a Worker of their own
        st.store.put_worker_async("plain-worker", Some("export default {};".into()), None).await.unwrap();
        let eh = as_who(&editor);
        for (method, path, body, status) in [
            ("PATCH", "/client/v4/workers/scripts/plain-worker/settings".to_string(), json!({ "hyperdrive_bindings": { "DB": id } }).to_string(), StatusCode::NOT_FOUND),
            ("PATCH", settings.to_string(), json!({ "hyperdrive_bindings": {} }).to_string(), StatusCode::NOT_FOUND),
            ("PATCH", settings.to_string(), json!({ "vars": { "X": "1" } }).to_string(), StatusCode::NOT_FOUND),
            ("PUT", "/client/v4/workers/scripts/hd-worker".to_string(), "export default { fetch() { return new Response('mine') } }".to_string(), StatusCode::CONFLICT),
            ("PUT", "/client/v4/workers/scripts/editors-worker".to_string(), "export default { fetch() { return new Response('mine') } }".to_string(), StatusCode::OK),
            ("PATCH", "/client/v4/workers/scripts/editors-worker/settings".to_string(), json!({ "hyperdrive_bindings": { "DB": id } }).to_string(), StatusCode::BAD_REQUEST),
        ] {
            let (sc, _, b) = call_raw(&mut app, method, &path, eh.iter().map(|(k, v)| (*k, v.as_str())).collect(), body.into_bytes()).await;
            assert_eq!(sc, status, "{method} {path}: {}", String::from_utf8_lossy(&b));
        }
        assert!(st.store.get_worker("editors-worker").unwrap().hyperdrive_bindings.is_empty());
        assert_eq!(st.store.get_worker("hd-worker").unwrap().hyperdrive_bindings["DB"], id);
        assert!(st.store.get_worker("plain-worker").unwrap().hyperdrive_bindings.is_empty());

        // tokens: a fleet token is not enough; Hyperdrive Read reads, Write changes
        let token_with = |group: &str| {
            json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" }, "permission_groups": [{ "name": group }] }],
            })
        };
        let mut bearer = HashMap::new();
        for group in ["Fleet Write", "Hyperdrive Read", "Hyperdrive Write", "Workers Scripts Write"] {
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", h.iter().map(|(k, v)| (*k, v.as_str())).collect(), token_with(group).to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            bearer.insert(group, format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap()));
        }
        let wt = as_who(&bearer["Workers Scripts Write"]);
        let (sc, _, _) = call_raw(&mut app, "PUT", "/client/v4/workers/scripts/hd-worker", wt.iter().map(|(k, v)| (*k, v.as_str())).collect(), b"export default {};".to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "a Workers token without Hyperdrive Write");
        let (sc, _, _) = call_raw(&mut app, "PUT", "/client/v4/workers/scripts/plain-worker", wt.iter().map(|(k, v)| (*k, v.as_str())).collect(), b"export default {};".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        st.store.patch_worker_bindings_async("hd-worker", None, None, None, Some(Default::default()), None, None).await.unwrap();
        let expect = [
            ("Fleet Write", "GET", base.clone(), StatusCode::FORBIDDEN),
            ("Hyperdrive Read", "GET", format!("{base}/{id}"), StatusCode::OK),
            ("Hyperdrive Read", "PATCH", format!("{base}/{id}"), StatusCode::FORBIDDEN),
            ("Hyperdrive Read", "DELETE", format!("{base}/{id}"), StatusCode::FORBIDDEN),
            ("Hyperdrive Write", "DELETE", format!("{base}/{id}"), StatusCode::OK),
        ];
        for (group, method, path, status) in expect {
            let h = as_who(&bearer[group]);
            let (sc, _, b) = call_raw(&mut app, method, &path, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), br#"{"name":"x"}"#.to_vec()).await;
            assert_eq!(sc, status, "{group}: {method} {path}");
            assert!(!String::from_utf8_lossy(&b).contains(PASSWORD));
        }
        assert!(st.store.get_hyperdrive_config(&id).is_none());
        assert_eq!(crate::tokens::need("/hyperdrive/configs/abc"), crate::tokens::Need::Account(crate::tokens::Area::Hyperdrive));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn workflows_are_managed_through_the_account_api_and_only_administrators_change_them() {
        let dir = std::env::temp_dir().join(format!("fucf-api-workflows-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("edit@example.com", Role::Editor, Some("editor-pass-123"), "edit@example.com", &Client::default()).unwrap();
        st.accounts.create_user("view@example.com", Role::Viewer, Some("viewer-pass-123"), "view@example.com", &Client::default()).unwrap();
        let session = |email: &str, password: &str| match st.accounts.login(email, password, &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let editor = session("edit@example.com", "editor-pass-123");
        let viewer = session("view@example.com", "viewer-pass-123");
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let base = format!("/client/v4/accounts/{}/workflows", crate::tokens::account_id());
        let js = b"import { WorkflowEntrypoint } from \"cloudflare:workers\";\nexport class Orders extends WorkflowEntrypoint { async run(event, step) { return 1; } }\nexport default { fetch() { return new Response('ok'); } };\n";
        let (sc, b) = call(&mut app, "PUT", "/client/v4/workers/scripts/wfw", js.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));

        // defined, as wrangler deploy puts a [[workflows]] entry
        let (sc, b) = call(&mut app, "PUT", &format!("{base}/orders"), br#"{"script_name":"wfw","class_name":"Orders"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let made = json_of(&b)["result"].clone();
        assert_eq!((made["name"].clone(), made["class_name"].clone(), made["id"].as_str().unwrap().len()), (json!("orders"), json!("Orders"), 32));
        for (name, body) in [("orders", r#"{"script_name":"missing","class_name":"Orders"}"#), ("Bad.Name", r#"{"script_name":"wfw","class_name":"Orders"}"#), ("orders", r#"{"script_name":"wfw","class_name":"1x"}"#), ("orders", "not json")] {
            let (sc, _) = call(&mut app, "PUT", &format!("{base}/{name}"), body.as_bytes().to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{name} {body}");
        }

        // instances made, listed, read and controlled
        let (sc, b) = call(&mut app, "POST", &format!("{base}/orders/instances"), br#"{"instance_id":"o1","params":{"n":1}}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!((json_of(&b)["result"]["id"].clone(), json_of(&b)["result"]["status"].clone()), (json!("o1"), json!("queued")));
        let (sc, _) = call(&mut app, "POST", &format!("{base}/orders/instances"), br#"{"instance_id":"o1"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        let (sc, b) = call(&mut app, "POST", &format!("{base}/orders/instances"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json_of(&b)["result"]["id"].as_str().unwrap().len(), 32);
        for body in [r#"{"instance_id":"bad id"}"#, r#"{"instance_id":7}"#, r#"[1]"#] {
            let (sc, _) = call(&mut app, "POST", &format!("{base}/orders/instances"), body.as_bytes().to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}");
        }
        let (sc, b) = call(&mut app, "GET", &format!("{base}/orders/instances?status=queued"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json_of(&b)["result"].as_array().unwrap().len(), 2);
        let (sc, _) = call(&mut app, "GET", &format!("{base}/orders/instances?status=bogus"), vec![]).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (_, b) = call(&mut app, "GET", &base, vec![]).await;
        assert_eq!(json_of(&b)["result"][0]["instances"]["queued"], json!(2));
        let (sc, b) = call(&mut app, "GET", &format!("{base}/orders/instances/o1"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let shown = json_of(&b)["result"].clone();
        assert_eq!((shown["params"].clone(), shown["trigger"]["source"].clone(), shown["steps"].clone()), (json!({ "n": 1 }), json!("api"), json!([])));
        for (action, status) in [("pause", "paused"), ("resume", "queued"), ("terminate", "terminated"), ("restart", "queued")] {
            let (sc, b) = call(&mut app, "PATCH", &format!("{base}/orders/instances/o1/status"), json!({ "status": action }).to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{action}: {}", String::from_utf8_lossy(&b));
            assert_eq!(json_of(&b)["result"]["status"], json!(status));
        }
        for body in [r#"{"status":"resume"}"#, r#"{"status":"fly"}"#, "{}"] {
            let (sc, _) = call(&mut app, "PATCH", &format!("{base}/orders/instances/o1/status"), body.as_bytes().to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}");
        }
        for (method, path) in [
            ("GET", format!("{base}/nope")),
            ("GET", format!("{base}/nope/instances")),
            ("POST", format!("{base}/nope/instances")),
            ("GET", format!("{base}/orders/instances/nope")),
            ("PATCH", format!("{base}/orders/instances/nope/status")),
            ("DELETE", format!("{base}/nope")),
        ] {
            let (sc, _) = call(&mut app, method, &path, br#"{"status":"pause"}"#.to_vec()).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }

        // bindings in the script's settings
        let (sc, b) = call(&mut app, "PATCH", "/client/v4/workers/scripts/wfw/settings", br#"{"workflow_bindings":{"ORDERS":"orders"}}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (_, b) = call(&mut app, "GET", "/client/v4/workers/scripts/wfw/settings", vec![]).await;
        assert_eq!(json_of(&b)["result"]["workflow_bindings"], json!({ "ORDERS": "orders" }));
        let (sc, _) = call(&mut app, "PATCH", "/client/v4/workers/scripts/wfw/settings", br#"{"workflow_bindings":{"not ok":"orders"}}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);

        // roles: the administrators' workflow is nobody else's to read (instances carry their payloads) or change
        let with = |auth: &str| vec![("authorization", auth.to_string()), ("content-type", "application/json".to_string())];
        for (who, writes) in [(&editor, true), (&viewer, false)] {
            let h = with(who);
            let (sc, _, _) = call_raw(&mut app, "GET", &format!("{base}/orders/instances/o1"), h.iter().map(|(k, v)| (*k, v.as_str())).collect(), vec![]).await;
            assert_eq!(sc, StatusCode::NOT_FOUND);
            let (sc, _, b) = call_raw(&mut app, "GET", &base, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), vec![]).await;
            assert_eq!((sc, json_of(&b)["result"].clone()), (StatusCode::OK, json!([])), "none of theirs");
            for (method, path, body, theirs) in [
                // the name is the fleet's: taken
                ("PUT", format!("{base}/orders"), r#"{"script_name":"wfw","class_name":"Orders"}"#, StatusCode::CONFLICT),
                ("DELETE", format!("{base}/orders"), "", StatusCode::NOT_FOUND),
                ("POST", format!("{base}/orders/instances"), r#"{"instance_id":"x1"}"#, StatusCode::NOT_FOUND),
                ("PATCH", format!("{base}/orders/instances/o1/status"), r#"{"status":"terminate"}"#, StatusCode::NOT_FOUND),
            ] {
                let (sc, _, _) = call_raw(&mut app, method, &path, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), body.as_bytes().to_vec()).await;
                assert_eq!(sc, if writes { theirs } else { StatusCode::FORBIDDEN }, "{method} {path}");
            }
        }
        let all = crate::tenancy::Reach::All;
        assert_eq!(crate::workers::workflows::list_instances(&st.store, &all, "orders", None).unwrap().len(), 2);
        assert_eq!(crate::workers::workflows::get_instance(&st.store, &all, "orders", "o1", false).unwrap()["status"], json!("queued"));

        // the script stays while a workflow runs it; the workflow goes with its instances
        let (sc, _) = call(&mut app, "DELETE", "/client/v4/workers/scripts/wfw", vec![]).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        let (sc, b) = call(&mut app, "DELETE", &format!("{base}/orders"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json_of(&b)["result"]["instances_deleted"], json!(2));
        let (sc, _) = call(&mut app, "DELETE", "/client/v4/workers/scripts/wfw", vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn analytics_engine_sql_answers_administrators_with_this_node_s_points_and_refuses_anything_but_a_select() {
        use crate::workers::analytics_engine::{Cell, DataPoint};
        let dir = std::env::temp_dir().join(format!("fucf-api-ae-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.edge.analytics_engine.enable(&dir.join("analytics-engine.sqlite"), 90, 16).unwrap();
        let now = chrono::Utc::now().timestamp();
        for (path, ms) in [("/home", 12.0), ("/home", 30.0), ("/about", 7.5)] {
            let p = DataPoint { dataset: "clicks".into(), timestamp: now, index: Cell::Text("example.com".into()), blobs: vec![Cell::Text(path.into())], doubles: vec![Some(ms)] };
            st.edge.analytics_engine.write(p, false);
        }
        st.edge.analytics_engine.flush().unwrap();
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.accounts.create_user("edit@example.com", Role::Editor, Some("editor-pass-123"), "edit@example.com", &Client::default()).unwrap();
        st.accounts.create_user("view@example.com", Role::Viewer, Some("viewer-pass-123"), "view@example.com", &Client::default()).unwrap();
        let session = |email: &str, password: &str| match st.accounts.login(email, password, &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let admin = session("admin@example.com", "strong-pass-123");
        let editor = session("edit@example.com", "editor-pass-123");
        let viewer = session("view@example.com", "viewer-pass-123");
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let sql_url = format!("/client/v4/accounts/{}/analytics_engine/sql", crate::tokens::account_id());
        let status_url = format!("/client/v4/accounts/{}/analytics_engine/status", crate::tokens::account_id());

        // the answer is Cloudflare's: the SQL in the body, ClickHouse JSON back, no envelope
        let group = "SELECT blob1 AS path, SUM(_sample_interval) AS hits, AVG(double1) AS ms FROM clicks GROUP BY blob1 ORDER BY hits DESC";
        for url in [sql_url.clone(), format!("{sql_url}?node=au"), "/client/v4/analytics_engine/sql".to_string()] {
            let (sc, h, b) = call_raw(&mut app, "POST", &url, vec![("authorization", admin.as_str()), ("content-type", "text/plain")], group.as_bytes().to_vec()).await;
            assert_eq!(sc, StatusCode::OK, "{url}: {}", String::from_utf8_lossy(&b));
            assert_eq!(h.get("content-type").unwrap(), "application/json");
            let v = json_of(&b);
            assert!(v.get("success").is_none() && v.get("result").is_none());
            assert_eq!(v["meta"], json!([{ "name": "path", "type": "String" }, { "name": "hits", "type": "Int64" }, { "name": "ms", "type": "Float64" }]));
            assert_eq!(v["data"], json!([{ "path": "/home", "hits": 2, "ms": 21.0 }, { "path": "/about", "hits": 1, "ms": 7.5 }]));
            assert_eq!((v["rows"].as_u64(), v["node"].as_str()), (Some(2), Some("au")));
        }
        let (sc, h, b) = call_raw(&mut app, "POST", &sql_url, vec![("authorization", "Bearer test-token")], b"SELECT index1 FROM clicks LIMIT 1 FORMAT JSONEachRow".to_vec()).await;
        assert_eq!((sc, h.get("content-type").unwrap().to_str().unwrap()), (StatusCode::OK, "application/x-ndjson"));
        assert_eq!(b, b"{\"index1\":\"example.com\"}\n");

        // refused, and nothing changes
        for bad in [
            "INSERT INTO clicks (timestamp) VALUES ('2026-01-01 00:00:00')",
            "DELETE FROM clicks",
            "ATTACH DATABASE 'x.sqlite' AS x",
            "PRAGMA journal_mode = DELETE",
            "SELECT 1; DELETE FROM clicks",
            "SELECT load_extension('x')",
            "SELECT * FROM sqlite_master",
            "SELECT 1 FORMAT CSV",
            "",
        ] {
            let (sc, _, b) = call_raw(&mut app, "POST", &sql_url, vec![("authorization", admin.as_str())], bad.as_bytes().to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
            assert_eq!(json_of(&b)["success"], false);
        }
        let (sc, _, _) = call_raw(&mut app, "POST", &sql_url, vec![("authorization", admin.as_str())], vec![0xff, 0xfe]).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "not UTF-8");
        let (sc, _, b) = call_raw(&mut app, "POST", &format!("{sql_url}?node=other-node"), vec![("authorization", admin.as_str())], b"SELECT 1".to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "a node nobody knows answers nothing");
        assert!(String::from_utf8_lossy(&b).contains("other-node"));
        // the fleet's answers: each node's own, and here this node alone
        let (sc, h, b) = call_raw(&mut app, "POST", &format!("{sql_url}?fleet=1"), vec![("authorization", admin.as_str())], b"SELECT count(*) AS n FROM clicks FORMAT JSONEachRow".to_vec()).await;
        assert_eq!((sc, h.get("content-type").unwrap().to_str().unwrap()), (StatusCode::OK, "application/json"), "{}", String::from_utf8_lossy(&b));
        let v = json_of(&b);
        assert_eq!((v["fleet"].clone(), v["answers"][0]["node"].clone(), v["answers"][0]["data"].clone()), (json!(true), json!("au"), json!([{ "n": 3 }])), "{v}");
        assert_eq!(v["nodes"], json!([{ "name": "au", "ok": true, "self": true }]));
        let (sc, _, b) = call_raw(&mut app, "POST", &format!("{sql_url}?fleet=1"), vec![("authorization", admin.as_str())], b"DELETE FROM clicks".to_vec()).await;
        assert_eq!((sc, json_of(&b)["answers"][0]["status"].clone()), (StatusCode::OK, json!(400)), "each node says for itself why it does not answer");
        let (sc, _, _) = call_raw(&mut app, "POST", &format!("{sql_url}?fleet=1"), vec![("authorization", editor.as_str())], b"SELECT 1".to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "the fleet's points are the administrators' as this node's are");
        let (sc, _, _) = call_raw(&mut app, "POST", &sql_url, vec![("authorization", admin.as_str())], vec![b' '; crate::workers::analytics_engine::MAX_SQL_BYTES + 4096]).await;
        assert_eq!(sc, StatusCode::PAYLOAD_TOO_LARGE);
        let (sc, _, b) = call_raw(&mut app, "POST", &sql_url, vec![("authorization", admin.as_str())], b"SELECT count(*) AS n FROM clicks".to_vec()).await;
        assert_eq!((sc, json_of(&b)["data"][0]["n"].as_u64()), (StatusCode::OK, Some(3)));
        for method in ["GET", "PUT", "DELETE"] {
            let (sc, _, _) = call_raw(&mut app, method, &sql_url, vec![("authorization", admin.as_str())], b"SELECT 1".to_vec()).await;
            assert_eq!(sc, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        }

        // the status: datasets, limits and counters, in the API's envelope
        let (sc, _, b) = call_raw(&mut app, "GET", &status_url, vec![("authorization", admin.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let v = json_of(&b)["result"].clone();
        assert_eq!((v["enabled"].as_bool(), v["datasets"].clone(), v["node"].as_str(), v["retention_days"].as_u64()), (Some(true), json!(["clicks"]), Some("au"), Some(90)));
        assert_eq!(v["counters"]["written"], 3);

        // roles: only administrators
        for who in [&editor, &viewer] {
            for (method, url) in [("POST", sql_url.as_str()), ("GET", status_url.as_str()), ("POST", "/client/v4/analytics_engine/sql")] {
                let (sc, _, b) = call_raw(&mut app, method, url, vec![("authorization", who.as_str())], b"SELECT blob1 FROM clicks".to_vec()).await;
                assert_eq!(sc, StatusCode::FORBIDDEN, "{method} {url}");
                assert!(!String::from_utf8_lossy(&b).contains("/home"));
            }
        }

        // tokens: Account Analytics Read reads (the query is a POST), nothing else does
        let token_with = |group: &str| {
            json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" }, "permission_groups": [{ "name": group }] }],
            })
        };
        let mut bearer = HashMap::new();
        for group in ["Account Analytics Read", "Workers Scripts Write", "Fleet Write"] {
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", admin.as_str()), ("content-type", "application/json")], token_with(group).to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            bearer.insert(group, format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap()));
        }
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", editor.as_str()), ("content-type", "application/json")], token_with("Account Analytics Read").to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let editor_token = format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap());
        let expect = [
            (bearer["Account Analytics Read"].as_str(), "POST", sql_url.as_str(), StatusCode::OK),
            (bearer["Account Analytics Read"].as_str(), "GET", status_url.as_str(), StatusCode::OK),
            (bearer["Workers Scripts Write"].as_str(), "POST", sql_url.as_str(), StatusCode::FORBIDDEN),
            (bearer["Fleet Write"].as_str(), "POST", sql_url.as_str(), StatusCode::FORBIDDEN),
            (editor_token.as_str(), "POST", sql_url.as_str(), StatusCode::FORBIDDEN),
        ];
        for (auth, method, url, status) in expect {
            let (sc, _, b) = call_raw(&mut app, method, url, vec![("authorization", auth)], b"SELECT count(*) AS n FROM clicks".to_vec()).await;
            assert_eq!(sc, status, "{method} {url}: {}", String::from_utf8_lossy(&b));
        }

        // a Worker binds a dataset by name; bad bindings are refused
        st.store.put_worker_async("ae-worker", Some("export default { fetch() { return new Response('ok') } }".into()), None).await.unwrap();
        let settings = "/client/v4/workers/scripts/ae-worker/settings";
        for body in [
            json!({ "analytics_engine_bindings": { "AE": "Clicks" } }),
            json!({ "analytics_engine_bindings": { "AE": "sqlite_master" } }),
            json!({ "analytics_engine_bindings": { "AE": "" } }),
            json!({ "analytics_engine_bindings": { "not a name": "clicks" } }),
            json!({ "analytics_engine_bindings": { "AE": "clicks" }, "vars": { "AE": "x" } }),
            json!({ "analytics_engine_bindings": { "AE": "clicks" }, "kv_bindings": { "AE": "0123456789abcdef0123456789abcdef" } }),
        ] {
            let (sc, b) = call(&mut app, "PATCH", settings, body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}: {}", String::from_utf8_lossy(&b));
        }
        assert!(st.store.get_worker("ae-worker").unwrap().analytics_engine_bindings.is_empty());
        let (sc, b) = call(&mut app, "PATCH", settings, json!({ "analytics_engine_bindings": { "AE": "clicks" } }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["analytics_engine_bindings"]["AE"], "clicks");
        let (sc, _) = call(&mut app, "PATCH", settings, json!({ "vars": { "AE": "hides the binding" } }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (_, b) = call(&mut app, "GET", settings, vec![]).await;
        assert_eq!(json_of(&b)["result"]["analytics_engine_bindings"]["AE"], "clicks");
        let (_, b) = call(&mut app, "GET", "/client/v4/workers/scripts", vec![]).await;
        assert_eq!(json_of(&b)["result"][0]["analytics_engine_bindings"]["AE"], "clicks");
        let (sc, _, _) = call_raw(&mut app, "PATCH", settings, vec![("authorization", editor.as_str()), ("content-type", "application/json")], json!({ "analytics_engine_bindings": {} }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "the administrators' Worker is not there for an editor");
        assert_eq!(st.store.get_worker("ae-worker").unwrap().analytics_engine_bindings["AE"], "clicks");

        // a node with the engine off says so
        let accel_dir = dir.join("accel");
        let accel = make_test_state(&accel_dir, crate::sync::NodeRole::Accelerate);
        let mut accel_app = router(accel);
        let (sc, _, _) = call_raw(&mut accel_app, "POST", &sql_url, vec![("authorization", "Bearer test-token")], b"SELECT 1".to_vec()).await;
        assert_eq!(sc, StatusCode::SERVICE_UNAVAILABLE);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn challenge_widgets_show_their_secret_once_and_only_administrators_change_them() {
        let dir = std::env::temp_dir().join(format!("fucf-api-widgets-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.accounts.create_user("edit@example.com", Role::Editor, Some("editor-pass-123"), "edit@example.com", &Client::default()).unwrap();
        st.accounts.create_user("view@example.com", Role::Viewer, Some("viewer-pass-123"), "view@example.com", &Client::default()).unwrap();
        let session = |email: &str, password: &str| match st.accounts.login(email, password, &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let admin = session("admin@example.com", "strong-pass-123");
        let editor = session("edit@example.com", "editor-pass-123");
        let viewer = session("view@example.com", "viewer-pass-123");
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let as_who = |auth: &str| -> Vec<(&'static str, String)> { vec![("authorization", auth.to_string()), ("content-type", "application/json".to_string())] };
        let base = format!("/client/v4/accounts/{}/challenges/widgets", crate::tokens::account_id());

        // made: the answer holds the secret, the store only its digest
        let widget = json!({ "name": "sign-up form", "domains": ["Shop.Example.com", "www.example.net"], "mode": "managed" });
        let (sc, b) = call(&mut app, "POST", &base, widget.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let made = json_of(&b)["result"].clone();
        let sitekey = made["sitekey"].as_str().unwrap().to_string();
        let secret = made["secret"].as_str().unwrap().to_string();
        assert_eq!(made["id"], json!(sitekey));
        assert_eq!(made["domains"], json!(["shop.example.com", "www.example.net"]));
        assert!(secret.starts_with("fcfws_") && secret.len() == 6 + 64);
        let kept = st.store.get_challenge_widget(&sitekey).unwrap();
        assert_eq!(kept.secret_sha256, crate::release::sha256_hex(secret.as_bytes()));
        assert!(!serde_json::to_string(&kept).unwrap().contains(&secret));

        // read back in every way: no secret, no digest, no sync data
        let shown_nowhere = |text: &str| !text.contains(&secret) && !text.contains(&kept.secret_sha256) && !text.contains("secret") && !text.contains("\"sync\"");
        for path in [base.clone(), format!("{base}/{sitekey}"), "/client/v4/challenges/widgets".to_string()] {
            let (sc, b) = call(&mut app, "GET", &path, vec![]).await;
            let text = String::from_utf8_lossy(&b).to_string();
            assert_eq!(sc, StatusCode::OK, "{path}");
            assert!(shown_nowhere(&text), "{path}: {text}");
        }
        // changed: the secret stays, and is not shown
        let (sc, b) = call(&mut app, "PUT", &format!("{base}/{sitekey}"), json!({ "name": "renamed", "sitekey": sitekey }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(shown_nowhere(&String::from_utf8_lossy(&b)));
        assert_eq!(st.store.get_challenge_widget(&sitekey).unwrap().secret_sha256, kept.secret_sha256);

        // rotated: a new secret, once; the old digest is gone
        let (sc, b) = call(&mut app, "POST", &format!("{base}/{sitekey}/rotate_secret"), br#"{"invalidate_immediately":true}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let rotated = json_of(&b)["result"]["secret"].as_str().unwrap().to_string();
        assert_ne!(rotated, secret);
        assert_eq!(st.store.get_challenge_widget(&sitekey).unwrap().secret_sha256, crate::release::sha256_hex(rotated.as_bytes()));
        let (sc, _) = call(&mut app, "POST", &format!("{base}/{sitekey}/rotate_secret"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (_, b) = call(&mut app, "GET", &base, vec![]).await;
        assert!(!String::from_utf8_lossy(&b).contains(&rotated));

        // refused, and nothing changes
        let before = st.store.get_challenge_widget(&sitekey).unwrap();
        for (method, path, body) in [
            ("POST", base.clone(), json!({ "name": "x", "domains": [] })),
            ("POST", base.clone(), json!({ "name": "x", "domains": ["*.example.com"] })),
            ("POST", base.clone(), json!({ "name": "x", "domains": ["192.0.2.1"] })),
            ("POST", base.clone(), json!({ "name": "x", "domains": ["example.com"], "mode": "invisible" })),
            ("POST", base.clone(), json!({ "name": "x", "domains": ["example.com"], "secret": "test-secret" })),
            ("POST", base.clone(), json!({ "name": "x", "domains": ["example.com"], "sitekey": "0123456789abcdef0123456789abcdef" })),
            ("POST", base.clone(), json!({ "name": "", "domains": ["example.com"] })),
            ("POST", base.clone(), json!(["not", "an", "object"])),
            ("PATCH", format!("{base}/{sitekey}"), json!({ "secret_sha256": "00".repeat(32) })),
            ("PATCH", format!("{base}/{sitekey}"), json!({ "sitekey": "0123456789abcdef0123456789abcdef" })),
            ("PATCH", format!("{base}/{sitekey}"), json!({ "clearance_level": "managed" })),
            ("POST", format!("{base}/{sitekey}/rotate_secret"), json!({ "invalidate_immediately": false })),
            ("POST", format!("{base}/{sitekey}/rotate_secret"), json!({ "keep_old": true })),
        ] {
            let (sc, b) = call(&mut app, method, &path, body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{method} {path} {body}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, _) = call(&mut app, "POST", &base, b"not json".to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let after = st.store.get_challenge_widget(&sitekey).unwrap();
        assert_eq!((&after.secret_sha256, &after.domains, st.store.list_challenge_widgets().len()), (&before.secret_sha256, &before.domains, 1));
        for (method, path) in [
            ("GET", format!("{base}/0123456789abcdef0123456789abcdef")),
            ("PUT", format!("{base}/0123456789abcdef0123456789abcdef")),
            ("DELETE", format!("{base}/0123456789abcdef0123456789abcdef")),
            ("POST", format!("{base}/0123456789abcdef0123456789abcdef/rotate_secret")),
        ] {
            let (sc, _) = call(&mut app, method, &path, br#"{"name":"x"}"#.to_vec()).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }

        // roles: viewers and editors read, only administrators change, rotate or delete
        for who in [&viewer, &editor] {
            let h = as_who(who);
            let (sc, _, b) = call_raw(&mut app, "GET", &base, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), vec![]).await;
            assert_eq!(sc, StatusCode::OK);
            assert!(String::from_utf8_lossy(&b).contains(&sitekey));
            for (method, path) in [("POST", base.clone()), ("PATCH", format!("{base}/{sitekey}")), ("POST", format!("{base}/{sitekey}/rotate_secret")), ("DELETE", format!("{base}/{sitekey}"))] {
                let (sc, _, b) = call_raw(&mut app, method, &path, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), widget.to_string().into_bytes()).await;
                assert_eq!(sc, StatusCode::FORBIDDEN, "{method} {path}");
                assert!(!String::from_utf8_lossy(&b).contains("fcfws_"));
            }
        }
        assert_eq!(st.store.get_challenge_widget(&sitekey).unwrap().secret_sha256, after.secret_sha256);
        assert_eq!(st.store.list_challenge_widgets().len(), 1);

        // tokens: a fleet token is not enough; Turnstile Sites Read reads, Write changes
        let token_with = |group: &str| {
            json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" }, "permission_groups": [{ "name": group }] }],
            })
        };
        let mut bearer = HashMap::new();
        for group in ["Fleet Write", "Turnstile Sites Read", "Turnstile Sites Write"] {
            let h = as_who(&admin);
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", h.iter().map(|(k, v)| (*k, v.as_str())).collect(), token_with(group).to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            bearer.insert(group, format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap()));
        }
        let expect = [
            ("Fleet Write", "GET", base.clone(), StatusCode::FORBIDDEN),
            ("Fleet Write", "POST", format!("{base}/{sitekey}/rotate_secret"), StatusCode::FORBIDDEN),
            ("Turnstile Sites Read", "GET", format!("{base}/{sitekey}"), StatusCode::OK),
            ("Turnstile Sites Read", "POST", format!("{base}/{sitekey}/rotate_secret"), StatusCode::FORBIDDEN),
            ("Turnstile Sites Read", "DELETE", format!("{base}/{sitekey}"), StatusCode::FORBIDDEN),
            ("Turnstile Sites Write", "DELETE", format!("{base}/{sitekey}"), StatusCode::OK),
        ];
        for (group, method, path, status) in expect {
            let h = as_who(&bearer[group]);
            let (sc, _, b) = call_raw(&mut app, method, &path, h.iter().map(|(k, v)| (*k, v.as_str())).collect(), vec![]).await;
            assert_eq!(sc, status, "{group}: {method} {path}");
            assert!(!String::from_utf8_lossy(&b).contains("fcfws_"));
        }
        assert!(st.store.get_challenge_widget(&sitekey).is_none());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_panel_page_goes_out_packed_once_and_a_browser_that_has_it_gets_a_304() {
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!("fucf-panel-page-{}", uuid::Uuid::new_v4().simple()));
        let mut app = router(make_test_state(&dir, crate::sync::NodeRole::Peer));
        let (sc, h, b) = call_raw(&mut app, "GET", "/", vec![], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(b, panel_page::PAGE.as_bytes(), "plain clients get the page as it is");
        assert!(h.get(header::CONTENT_SECURITY_POLICY).is_some());
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-cache");
        let etag = h.get(header::ETAG).unwrap().to_str().unwrap().to_string();
        assert!(etag.starts_with("W/\""));
        // packed off the request path: wait for it (brotli at its best takes seconds on a
        // runner busy with the other tests, and 10 s was found too short there)
        for _ in 0..1200 {
            if panel_page::packed().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let (sc, h, b) = call_raw(&mut app, "GET", "/", vec![("accept-encoding", "gzip, deflate, br, zstd")], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(h.get(header::CONTENT_ENCODING).unwrap(), "br");
        assert_eq!(h.get(header::VARY).unwrap(), "accept-encoding");
        assert!(b.len() < panel_page::PAGE.len() / 3, "{} bytes", b.len());
        let mut page = Vec::new();
        brotli::Decompressor::new(&b[..], 4096).read_to_end(&mut page).unwrap();
        assert_eq!(page, panel_page::PAGE.as_bytes());
        let (_, h, b) = call_raw(&mut app, "GET", "/", vec![("accept-encoding", "gzip")], vec![]).await;
        assert_eq!(h.get(header::CONTENT_ENCODING).unwrap(), "gzip");
        let mut page = Vec::new();
        flate2::read::GzDecoder::new(&b[..]).read_to_end(&mut page).unwrap();
        assert_eq!(page, panel_page::PAGE.as_bytes());
        // a reload of the same build: nothing but the answer that it is still good
        let (sc, h, b) = call_raw(&mut app, "GET", "/", vec![("if-none-match", &etag), ("accept-encoding", "br")], vec![]).await;
        assert_eq!(sc, StatusCode::NOT_MODIFIED);
        assert!(b.is_empty());
        assert_eq!(h.get(header::ETAG).unwrap().to_str().unwrap(), etag);
        let (sc, _, _) = call_raw(&mut app, "GET", "/", vec![("if-none-match", "W/\"0123\"")], vec![]).await;
        assert_eq!(sc, StatusCode::OK, "another build's page is sent whole");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn oauth_redirect_uri_prefers_panel_host() {
        let mut cfg = crate::auth::OAuthConfig::default();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::HOST, "evil.example".parse().unwrap());
        headers.insert("x-forwarded-proto", "http".parse().unwrap());

        // When panel_host is configured and redirect_base_url is empty, Host / X-Forwarded-Proto are ignored.
        let (uri, secure) = oauth_redirect_uri(&cfg, &headers, Some("dashboard.fucloudflare.com"));
        assert_eq!(uri, "https://dashboard.fucloudflare.com/client/v4/auth/oauth/callback");
        assert!(secure);

        // Explicit redirect_base_url takes precedence over panel_host.
        cfg.redirect_base_url = "https://auth.example.com/".into();
        let (uri, secure) = oauth_redirect_uri(&cfg, &headers, Some("dashboard.fucloudflare.com"));
        assert_eq!(uri, "https://auth.example.com/client/v4/auth/oauth/callback");
        assert!(secure);
    }

    #[tokio::test]
    async fn ip_lists_answer_on_cloudflare_account_paths_and_tokens_need_the_lists_permission() {
        let dir = std::env::temp_dir().join(format!("fucf-api-lists-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let session = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => token,
            _ => panic!("expected signed in"),
        };
        let zone = st.store.create_zone("example.com").unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let as_session = format!("Bearer {session}");
        let base = format!("/client/v4/accounts/{}/rules/lists", crate::tokens::account_id());

        // the fleet's own token, on Cloudflare's account path
        let (sc, b) = call(&mut app, "POST", &base, br#"{"name":"office","kind":"ip","description":"the office"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let id = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let (sc, b) = call(&mut app, "POST", &format!("{base}/{id}/items"), br#"[{"ip":"192.0.2.0/24","comment":"desks"},{"ip":"2001:db8::1"}]"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let op = json_of(&b)["result"]["operation_id"].as_str().unwrap().to_string();
        let (sc, b) = call(&mut app, "GET", &format!("{base}/bulk_operations/{op}"), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["status"].clone()), (StatusCode::OK, json!("completed")));
        let (sc, _) = call(&mut app, "GET", &format!("{base}/bulk_operations/nope"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, b) = call(&mut app, "GET", &format!("/client/v4/rules/lists/{id}/items"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let items = json_of(&b)["result"].clone();
        assert_eq!(items.as_array().unwrap().len(), 2);
        let item_id = items[1]["id"].as_str().unwrap().to_string();
        let (sc, b) = call(&mut app, "GET", &format!("{base}/{id}/items/{item_id}"), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["ip"].clone()), (StatusCode::OK, json!("2001:db8::1")));
        let (sc, b) = call(&mut app, "POST", &format!("{base}/{id}/items"), br#"[{"ip":"192.0.2.1/24"}]"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        let (sc, _) = call(&mut app, "POST", &format!("{base}/{id}/items"), b"not json".to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, _) = call(&mut app, "GET", "/client/v4/accounts/0000/rules/lists", vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "another account");
        let (sc, _) = call(&mut app, "GET", &format!("{base}/nope/items"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        // the other account paths with an id in them get theirs, too
        let (_, b) = call(&mut app, "POST", "/client/v4/kv/namespaces", br#"{"title":"sessions"}"#.to_vec()).await;
        let ns = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let kv = format!("/client/v4/accounts/{}/storage/kv/namespaces/{ns}", crate::tokens::account_id());
        let (sc, b) = call(&mut app, "GET", &kv, vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["title"].clone()), (StatusCode::OK, json!("sessions")), "{}", String::from_utf8_lossy(&b));

        // a rule uses it: the edge follows the list, and the list cannot be deleted
        let rule = json!({ "expression": "ip.src in $office", "action": "block" });
        let (sc, b) = call(&mut app, "POST", &format!("/client/v4/zones/{}/firewall/rules", zone.id), rule.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let rule_id = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        // a * compared as an asterisk: saved as it is, and said so; not of a wildcard
        let at = format!("/client/v4/zones/{}/rulesets/phases/http_request_firewall_custom/entrypoint", zone.id);
        let (_, before) = call(&mut app, "GET", &at, vec![]).await;
        let mut rules = json_of(&before)["result"]["rules"].as_array().unwrap().clone();
        rules.extend([json!({ "expression": "ssl", "action": "log" }), json!({ "expression": "http.host in {\"*.example.com\"}", "action": "log" })]);
        let (sc, b) = call(&mut app, "PUT", &at, json!({ "rules": rules }).to_string().into_bytes()).await;
        assert!(sc.is_success() && json_of(&b)["messages"].as_array().unwrap().len() == 1, "{}", String::from_utf8_lossy(&b));
        let (sc, b) = call(&mut app, "PUT", &at, json!({ "rules": json_of(&before)["result"]["rules"] }).to_string().into_bytes()).await;
        assert!(sc.is_success(), "{}", String::from_utf8_lossy(&b));
        for (method, path) in [("POST", ""), ("PATCH", "/{id}")] {
            let mut id = String::new();
            for (expression, told) in [(r#"http.request.uri.path eq "/api/rpc2/*""#, true), (r#"http.request.uri.path wildcard "/api/rpc2/*""#, false)] {
                if method == "PATCH" && id.is_empty() {
                    let (_, b) = call(&mut app, "POST", &format!("/client/v4/zones/{}/firewall/rules", zone.id), br#"{"expression":"ssl","action":"log"}"#.to_vec()).await;
                    id = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
                }
                let at = format!("/client/v4/zones/{}/firewall/rules{}", zone.id, path.replace("{id}", &id));
                let (sc, b) = call(&mut app, method, &at, json!({ "expression": expression, "action": "log" }).to_string().into_bytes()).await;
                let v = json_of(&b);
                assert!(sc.is_success() && v["result"]["expression"] == expression, "{v}");
                assert_eq!(v["messages"].as_array().unwrap().len(), told as usize, "{v}");
                assert!(!told || v["messages"][0]["message"].as_str().unwrap().contains("wildcard"), "{v}");
            }
        }
        let (sc, b) = call(&mut app, "POST", &format!("/client/v4/zones/{}/firewall/rules", zone.id), br#"{"expression":"ip.src in $absent","action":"block"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        let (sc, b) = call(&mut app, "DELETE", &format!("{base}/{id}"), vec![]).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        let err = json_of(&b);
        assert_eq!(err["success"], json!(false));
        assert!(err["errors"][0]["message"].as_str().unwrap().contains(&rule_id), "{err}");
        let (sc, _) = call(&mut app, "PUT", &format!("{base}/{id}"), br#"{"name":"moved"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::CONFLICT, "a rename would leave the rule behind");
        let (sc, b) = call(&mut app, "GET", &base, vec![]).await;
        assert_eq!((sc, json_of(&b)["result"][0]["num_referencing_filters"].clone()), (StatusCode::OK, json!(1)));

        // tokens: read only, zone only
        let token = |groups: Value, resources: Value| json!({ "name": "lists", "policies": [{ "effect": "allow", "resources": resources, "permission_groups": groups }] });
        let account = json!({ format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" });
        let mut bearers = vec![];
        for spec in [
            token(json!([{ "name": "Account Filter Lists Read" }]), account.clone()),
            token(json!([{ "name": "Firewall Services Write" }, { "name": "Zone Write" }]), json!({ format!("com.cloudflare.api.account.zone.{}", zone.id): "*" })),
            token(json!([{ "name": "Account Filter Lists Write" }]), account),
        ] {
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", &as_session), ("content-type", "application/json")], spec.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            bearers.push(format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap()));
        }
        let (read, zone_only, write) = (&bearers[0], &bearers[1], &bearers[2]);
        let items_uri = format!("{base}/{id}/items");
        let add = br#"[{"ip":"203.0.113.9"}]"#.to_vec();
        let (sc, _, _) = call_raw(&mut app, "GET", &items_uri, vec![("authorization", read)], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = call_raw(&mut app, "POST", &items_uri, vec![("authorization", read)], add.clone()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "read only");
        let (sc, _, _) = call_raw(&mut app, "POST", &base, vec![("authorization", read)], br#"{"name":"x"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        for (method, uri) in [("GET", base.as_str()), ("GET", items_uri.as_str()), ("POST", items_uri.as_str())] {
            let (sc, _, _) = call_raw(&mut app, method, uri, vec![("authorization", zone_only)], add.clone()).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "a zone token: {method} {uri}");
        }
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("/client/v4/zones/{}/firewall/rules", zone.id), vec![("authorization", zone_only)], vec![]).await;
        assert_eq!(sc, StatusCode::OK, "the zone token itself works");
        let (sc, _, b) = call_raw(&mut app, "POST", &items_uri, vec![("authorization", write), ("content-type", "application/json")], add).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));

        // the rule lets go; delete takes Cloudflare's body
        let (sc, _) = call(&mut app, "DELETE", &format!("/client/v4/zones/{}/firewall/rules/{rule_id}", zone.id), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app, "DELETE", &items_uri, vec![]).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "a delete names the items");
        let del = json!({ "items": [{ "id": item_id }] });
        let (sc, b) = call(&mut app, "DELETE", &items_uri, del.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, b) = call(&mut app, "PUT", &items_uri, b"[]".to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, b) = call(&mut app, "PATCH", &format!("{base}/{id}"), br#"{"name":"moved"}"#.to_vec()).await;
        assert_eq!((sc, json_of(&b)["result"]["name"].clone()), (StatusCode::OK, json!("moved")));
        let (sc, _) = call(&mut app, "DELETE", &format!("{base}/{id}"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app, "GET", &format!("{base}/{id}"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_zone_makes_one_origin_ca_signs_with_it_and_never_answers_its_key() {
        let dir = std::env::temp_dir().join(format!("fucf-api-origin-ca-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        for (email, role) in [("admin@example.com", Role::Admin), ("editor@example.com", Role::Editor), ("other@example.com", Role::Editor), ("viewer@example.com", Role::Viewer)] {
            st.accounts.create_user(email, role, Some("strong-pass-123"), email, &Client::default()).unwrap();
        }
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let (admin, editor, other, viewer) = (session("admin@example.com"), session("editor@example.com"), session("other@example.com"), session("viewer@example.com"));
        let zone = st.store.create_zone("example.com").unwrap();
        let z = zone.id.clone();
        give(&st, &z, "editor@example.com").await;
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let ca = format!("/client/v4/zones/{z}/origin_ca");
        let sign = format!("{ca}/sign");
        let stored = || st.store.get_zone(&z).unwrap().origin_ca;
        // the CA's key: neither its PEM nor any part of it in an answer
        let leaks = |b: &[u8], key: &str| {
            let text = String::from_utf8_lossy(b);
            let middle: String = key.lines().filter(|l| !l.starts_with("-----")).collect::<String>().chars().skip(20).take(40).collect();
            text.contains(&middle) || text.contains(&key.replace('\n', "\\n"))
        };
        let mut as_user = async |bearer: &str, method: &str, path: &str, body: Value| {
            let h = vec![("authorization", bearer), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, method, path, h, if body.is_null() { vec![] } else { body.to_string().into_bytes() }).await;
            (sc, b)
        };

        // none yet; the zone's owner makes it, once
        let (sc, b) = as_user(&editor, "GET", &ca, Value::Null).await;
        assert_eq!((sc, json_of(&b)["result"].clone()), (StatusCode::OK, json!({ "present": false })));
        let (sc, b) = as_user(&editor, "POST", &sign, json!({ "hostnames": ["example.com"], "days": 30 })).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "no CA to sign with: {}", String::from_utf8_lossy(&b));
        let (sc, b) = as_user(&editor, "POST", &ca, Value::Null).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let key = stored().unwrap().private_key;
        assert!(!leaks(&b, &key));
        let made = json_of(&b)["result"].clone();
        assert_eq!((made["present"].clone(), made["certificate"].clone()), (json!(true), json!(stored().unwrap().certificate)));
        assert!(made["expires_on"].is_string() && made.get("private_key").is_none(), "{made}");
        let (sc, b) = as_user(&editor, "POST", &ca, Value::Null).await;
        assert_eq!(sc, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        assert_eq!(stored().unwrap().private_key, key, "the refused second one changed nothing");
        // nothing that shows the zone shows the key
        for path in [ca.clone(), format!("/client/v4/zones/{z}"), format!("/client/v4/zones/{z}/settings"), "/client/v4/zones".to_string()] {
            let (sc, b) = as_user(&admin, "GET", &path, Value::Null).await;
            assert!(sc == StatusCode::OK && !leaks(&b, &key), "{path}: {}", String::from_utf8_lossy(&b));
        }

        // signing: a certificate and its key, for names of the zone, for a bounded time
        let (sc, b) = as_user(&editor, "POST", &sign, json!({ "hostnames": ["example.com", "*.example.com"], "days": 365 })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(!leaks(&b, &key));
        let signed = json_of(&b)["result"].clone();
        assert!(crate::edge::tls::parse_cert(signed["certificate"].as_str().unwrap(), signed["private_key"].as_str().unwrap()).is_ok(), "{signed}");
        assert_eq!((signed["hostnames"].clone(), signed["ca_certificate"].clone()), (json!(["example.com", "*.example.com"]), made["certificate"].clone()));
        let (sc, _) = as_user(&editor, "POST", &sign, json!({ "names": ["origin.example.com"], "requested_validity": 5475 })).await;
        assert_eq!(sc, StatusCode::OK, "Cloudflare's field names");
        for body in [
            json!({ "hostnames": ["example.net"], "days": 30 }),
            json!({ "hostnames": ["www.example.com", "evil.example.org"], "days": 30 }),
            json!({ "hostnames": [], "days": 30 }),
            json!({ "hostnames": ["example.com"], "days": 0 }),
            json!({ "hostnames": ["example.com"], "days": 5476 }),
            json!({ "hostnames": ["example.com"] }),
            json!({ "hostnames": ["example.com"], "days": 30, "ca_private_key": "x" }),
            json!("example.com"),
        ] {
            let (sc, b) = as_user(&editor, "POST", &sign, body.clone()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}: {}", String::from_utf8_lossy(&b));
            assert!(!leaks(&b, &key));
        }

        // who may: a viewer reads, other users see no such zone, tokens need the SSL permission
        let (sc, _) = as_user(&viewer, "GET", &ca, Value::Null).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "a viewer sees only zones given to them");
        give(&st, &z, "viewer@example.com").await;
        let (sc, _) = as_user(&viewer, "GET", &ca, Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        for (method, path) in [("POST", &sign), ("POST", &ca), ("DELETE", &ca)] {
            let (sc, _) = as_user(&viewer, method, path, json!({ "hostnames": ["example.com"], "days": 1 })).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "{method} {path}");
        }
        give(&st, &z, "editor@example.com").await;
        for (method, path) in [("GET", &ca), ("POST", &sign), ("DELETE", &ca)] {
            let (sc, _) = as_user(&other, method, path, json!({ "hostnames": ["example.com"], "days": 1 })).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "another user's zone: {method} {path}");
        }
        let (sc, _) = as_user(&admin, "POST", "/client/v4/zones/0123456789abcdef0123456789abcdef/origin_ca", Value::Null).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let (sc, b) = as_user(&admin, "POST", "/client/v4/user/tokens", spec).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let (settings, read, write) = (token("Zone Settings Write").await, token("SSL and Certificates Read").await, token("SSL and Certificates Write").await);
        let ask = json!({ "hostnames": ["example.com"], "days": 1 });
        assert_eq!(as_user(&settings, "GET", &ca, Value::Null).await.0, StatusCode::FORBIDDEN);
        assert_eq!(as_user(&settings, "POST", &sign, ask.clone()).await.0, StatusCode::FORBIDDEN);
        assert_eq!(as_user(&read, "GET", &ca, Value::Null).await.0, StatusCode::OK);
        assert_eq!(as_user(&read, "POST", &sign, ask.clone()).await.0, StatusCode::FORBIDDEN);
        assert_eq!(as_user(&write, "POST", &sign, ask.clone()).await.0, StatusCode::OK);

        // rotation: remove it, make another; the first one is gone for good
        let (sc, _) = as_user(&editor, "DELETE", &ca, Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(stored().is_none());
        assert_eq!(as_user(&editor, "DELETE", &ca, Value::Null).await.0, StatusCode::NOT_FOUND);
        assert_eq!(as_user(&editor, "POST", &ca, Value::Null).await.0, StatusCode::OK);
        assert_ne!(stored().unwrap().private_key, key);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn signed_url_keys_show_their_secret_once_and_follow_the_zone_and_token_rules() {
        let dir = std::env::temp_dir().join(format!("fucf-api-signed-urls-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        for (email, role) in [("admin@example.com", Role::Admin), ("editor@example.com", Role::Editor), ("other@example.com", Role::Editor), ("viewer@example.com", Role::Viewer)] {
            st.accounts.create_user(email, role, Some("strong-pass-123"), email, &Client::default()).unwrap();
        }
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let (admin, editor, other, viewer) = (session("admin@example.com"), session("editor@example.com"), session("other@example.com"), session("viewer@example.com"));
        let z = st.store.create_zone("example.com").unwrap().id;
        give(&st, &z, "editor@example.com").await;
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let base = format!("/client/v4/zones/{z}/signed_urls");
        let keys = format!("{base}/keys");
        let mut as_user = async |bearer: &str, method: &str, path: &str, body: Value| {
            let h = vec![("authorization", bearer), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, method, path, h, if body.is_null() { vec![] } else { body.to_string().into_bytes() }).await;
            (sc, b)
        };

        // nothing yet
        let (sc, b) = as_user(&editor, "GET", &base, Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(json_of(&b)["result"], json!({ "param": "verify", "paths": [], "keys": [], "active_keys": 0, "max_keys": 4 }));

        // the owner makes a key: its secret is in this answer and no other
        let (sc, b) = as_user(&editor, "POST", &keys, Value::Null).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let made = json_of(&b)["result"].clone();
        let secret = made["secret"].as_str().unwrap().to_string();
        let id = made["id"].as_str().unwrap().to_string();
        assert_eq!((secret.len(), made["state"].clone()), (43, json!("active")));
        let own = crate::edge::signedurl::tests::SECRET;
        let (sc, b) = as_user(&editor, "POST", &keys, json!({ "secret": own })).await;
        assert_eq!((sc, json_of(&b)["result"]["secret"].clone()), (StatusCode::OK, json!(own)));
        let (sc, b) = as_user(&editor, "PATCH", &base, json!({ "paths": ["/private/*"] })).await;
        assert_eq!((sc, json_of(&b)["result"]["paths"].clone()), (StatusCode::OK, json!(["/private/*"])));
        for path in [base.clone(), keys.clone(), format!("{keys}/{id}"), format!("/client/v4/zones/{z}"), format!("/client/v4/zones/{z}/settings"), "/client/v4/zones".to_string()] {
            let (sc, b) = as_user(&admin, "GET", &path, Value::Null).await;
            let text = String::from_utf8_lossy(&b);
            assert!(sc == StatusCode::OK && !text.contains(&secret) && !text.contains(own), "{path}: {text}");
        }
        let (sc, b) = as_user(&editor, "GET", &format!("{keys}/{id}"), Value::Null).await;
        assert_eq!((sc, json_of(&b)["result"]["id"].clone()), (StatusCode::OK, json!(id)));

        // bodies that are refused, without repeating a secret
        let secretish = "not-a-valid-secret-but-private-text!!";
        for (method, path, body) in [
            ("POST", &keys, json!({ "secret": "short" })),
            ("POST", &keys, json!({ "secret": secretish })),
            ("POST", &keys, json!(secretish)),
            ("POST", &keys, json!({ "secret": own, "state": "active" })),
            ("PATCH", &base, json!({ "paths": ["no-slash"] })),
            ("PATCH", &base, json!({ "paths": ["/a"], "keys": [] })),
            ("PATCH", &base, json!({})),
        ] {
            let (sc, b) = as_user(&editor, method, path, body.clone()).await;
            let text = String::from_utf8_lossy(&b);
            assert!(sc == StatusCode::BAD_REQUEST && !text.contains(secretish) && !text.contains(own), "{method} {body}: {text}");
        }
        assert_eq!(as_user(&editor, "POST", &keys, json!({ "secret": own })).await.0, StatusCode::CONFLICT, "the same secret twice");
        let wrong = format!("{keys}/0123456789abcdef0123456789abcdef");
        for method in ["GET", "PATCH", "DELETE"] {
            assert_eq!(as_user(&editor, method, &wrong, json!({ "state": "retired" })).await.0, StatusCode::NOT_FOUND, "{method}");
        }
        assert_eq!(as_user(&editor, "PATCH", &format!("{keys}/{id}"), json!({ "state": "off" })).await.0, StatusCode::BAD_REQUEST);
        let (sc, b) = as_user(&editor, "PATCH", &format!("{keys}/{id}"), json!({ "state": "retired" })).await;
        assert_eq!((sc, json_of(&b)["result"]["state"].clone()), (StatusCode::OK, json!("retired")));
        assert!(as_user(&editor, "POST", &keys, Value::Null).await.0.is_success());
        assert!(as_user(&editor, "POST", &keys, json!({})).await.0.is_success());
        assert_eq!(as_user(&editor, "POST", &keys, Value::Null).await.0, StatusCode::CONFLICT, "four keys at most");

        // who may: a viewer reads, another user sees no such zone, tokens need the firewall permission
        assert_eq!(as_user(&viewer, "GET", &keys, Value::Null).await.0, StatusCode::NOT_FOUND, "a viewer sees only zones given to them");
        give(&st, &z, "viewer@example.com").await;
        assert_eq!(as_user(&viewer, "GET", &keys, Value::Null).await.0, StatusCode::OK);
        for (method, path) in [("POST", &keys), ("PATCH", &base), ("DELETE", &format!("{keys}/{id}"))] {
            assert_eq!(as_user(&viewer, method, path, json!({ "paths": [] })).await.0, StatusCode::FORBIDDEN, "{method} {path}");
        }
        give(&st, &z, "editor@example.com").await;
        for (method, path) in [("GET", &base), ("POST", &keys), ("DELETE", &format!("{keys}/{id}"))] {
            assert_eq!(as_user(&other, method, path, Value::Null).await.0, StatusCode::NOT_FOUND, "another user's zone: {method} {path}");
        }
        assert_eq!(as_user(&admin, "GET", "/client/v4/zones/0123456789abcdef0123456789abcdef/signed_urls", Value::Null).await.0, StatusCode::NOT_FOUND);
        let mut token = async |group: &str| {
            let spec = json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{z}"): "*" }, "permission_groups": [{ "name": group }] }],
            });
            let (sc, b) = as_user(&admin, "POST", "/client/v4/user/tokens", spec).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let (settings, read, write) = (token("Zone Settings Write").await, token("Firewall Services Read").await, token("Firewall Services Write").await);
        assert_eq!(as_user(&settings, "GET", &base, Value::Null).await.0, StatusCode::FORBIDDEN);
        assert_eq!(as_user(&read, "GET", &keys, Value::Null).await.0, StatusCode::OK);
        assert_eq!(as_user(&read, "DELETE", &format!("{keys}/{id}"), Value::Null).await.0, StatusCode::FORBIDDEN);
        assert_eq!(as_user(&write, "DELETE", &format!("{keys}/{id}"), Value::Null).await.0, StatusCode::OK);
        assert_eq!(as_user(&write, "GET", &format!("{keys}/{id}"), Value::Null).await.0, StatusCode::NOT_FOUND, "deleted");
        let stored = st.store.get_zone(&z).unwrap().signed_urls.unwrap();
        assert_eq!((stored.keys.len(), stored.keys.iter().any(|k| k.secret == secret)), (3, false), "the deleted key and its secret are gone");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn email_settings_take_a_dkim_key_but_never_answer_it() {
        let dir = std::env::temp_dir().join(format!("fucf-api-dkim-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        st.accounts.create_user("view@example.com", Role::Viewer, Some("viewer-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let session = |email: &str, password: &str| match st.accounts.login(email, password, &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let (as_admin, as_viewer) = (session("admin@example.com", "strong-pass-123"), session("view@example.com", "viewer-pass-123"));
        let zone = st.store.create_zone("example.com").unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let email = format!("/client/v4/zones/{}/email", zone.id);
        let pem = crate::dkim::test_keys::rsa_2048();
        let secret_part = crate::dkim::test_keys::rsa_2048_b64()[300..340].to_string();
        let leaks = |b: &[u8]| {
            let text = String::from_utf8_lossy(b);
            text.contains(&secret_part) || text.contains("KEY-----") || text.contains("private_key\":\"")
        };

        let (sc, b) = call(&mut app, "GET", &email, vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let v = json_of(&b)["result"].clone();
        assert_eq!((v["dkim_selector"].clone(), v["has_dkim_private_key"].clone(), v["dkim_record"].clone()), (Value::Null, json!(false), Value::Null));

        let (sc, b) = call(&mut app, "PATCH", &email, json!({ "dkim_selector": "fucf", "dkim_private_key": pem }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(!leaks(&b), "{}", String::from_utf8_lossy(&b));
        let v = json_of(&b)["result"].clone();
        let record = json!({ "type": "TXT", "name": "fucf._domainkey.example.com", "content": format!("v=DKIM1; k=rsa; p={}", crate::dkim::test_keys::RSA_2048_SPKI) });
        assert_eq!((v["dkim_selector"].clone(), v["has_dkim_private_key"].clone(), v["dkim_key_bits"].clone()), (json!("fucf"), json!(true), json!(2048)));
        assert_eq!((v["dkim_record"].clone(), v["dkim_published"].clone()), (record.clone(), json!(false)));
        assert!(v["needed_records"].as_array().unwrap().contains(&record), "{v}");
        assert!(v.get("rules").is_some() && v.get("enabled").is_some(), "the same answer as GET");
        // nothing else that shows the zone shows the key
        for path in [format!("/client/v4/zones/{}", zone.id), format!("/client/v4/zones/{}/settings", zone.id), "/client/v4/zones".to_string(), email.clone()] {
            let (sc, b) = call(&mut app, "GET", &path, vec![]).await;
            assert!(sc == StatusCode::OK && !leaks(&b), "{path}: {}", String::from_utf8_lossy(&b));
        }

        // the answer sent back as it is keeps the key; refused input changes nothing
        call(&mut app, "PATCH", &email, v.to_string().into_bytes()).await;
        let stored = || st.store.get_zone(&zone.id).unwrap().email_dkim;
        assert_eq!(stored().map(|k| k.private_key), Some(pem.clone()));
        for (body, status) in [
            (json!({ "dkim_selector": "fucf", "dkim_private_key": "***" }).to_string(), StatusCode::BAD_REQUEST),
            (json!({ "dkim_selector": "under_score" }).to_string(), StatusCode::BAD_REQUEST),
            (json!({ "dkim_selector": "fucf", "dkim_private_key": crate::dkim::test_keys::rsa_1024() }).to_string(), StatusCode::BAD_REQUEST),
            ("not json".to_string(), StatusCode::BAD_REQUEST),
        ] {
            let (sc, b) = call(&mut app, "PATCH", &email, body.clone().into_bytes()).await;
            assert_eq!(sc, status, "{body}: {}", String::from_utf8_lossy(&b));
            assert!(!leaks(&b));
            assert_eq!(stored().map(|k| (k.selector, k.private_key)), Some(("fucf".to_string(), pem.clone())), "{body}");
        }
        let (sc, _) = call(&mut app, "PATCH", "/client/v4/zones/0123456789abcdef0123456789abcdef/email", json!({ "dkim_selector": "fucf" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // once the record is there, it is no longer asked for
        let (sc, b) = call(&mut app, "POST", &format!("/client/v4/zones/{}/dns_records", zone.id), record.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (_, b) = call(&mut app, "GET", &email, vec![]).await;
        let v = json_of(&b)["result"].clone();
        assert_eq!(v["dkim_published"], json!(true));
        assert!(!v["needed_records"].as_array().unwrap().iter().any(|r| r["name"] == record["name"]), "{v}");

        // viewers read, but do not change (once past their first password)
        give(&st, &zone.id, "view@example.com").await;
        let first = br#"{"current":"viewer-pass-123","new":"viewer-pass-456"}"#.to_vec();
        let (sc, _, _) = call_raw(&mut app, "POST", "/client/v4/account/password", vec![("authorization", &as_viewer), ("content-type", "application/json")], first).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, b) = call_raw(&mut app, "GET", &email, vec![("authorization", &as_viewer)], vec![]).await;
        assert!(sc == StatusCode::OK && !leaks(&b), "{sc}");
        let (sc, _, _) = call_raw(&mut app, "PATCH", &email, vec![("authorization", &as_viewer), ("content-type", "application/json")], br#"{"dkim_selector":null}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        assert!(stored().is_some());

        // tokens: e-mail routing read sees it, write changes it, others neither
        let token = |group: &str| {
            let spec = json!({ "name": group, "policies": [{ "effect": "allow",
                "resources": { format!("com.cloudflare.api.account.zone.{}", zone.id): "*" }, "permission_groups": [{ "name": group }] }] });
            (spec.to_string().into_bytes(), group.to_string())
        };
        let mut bearer = HashMap::new();
        for group in ["Email Routing Rules Read", "Email Routing Rules Write", "DNS Write"] {
            let (spec, name) = token(group);
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", &as_admin), ("content-type", "application/json")], spec).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            bearer.insert(name, format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap()));
        }
        let with = |group: &str| vec![("authorization", bearer[group].as_str()), ("content-type", "application/json")];
        let remove = br#"{"dkim_selector":""}"#.to_vec();
        let (sc, _, b) = call_raw(&mut app, "GET", &email, with("Email Routing Rules Read"), vec![]).await;
        assert!(sc == StatusCode::OK && !leaks(&b));
        let (sc, _, _) = call_raw(&mut app, "PATCH", &email, with("Email Routing Rules Read"), remove.clone()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        let (sc, _, _) = call_raw(&mut app, "GET", &email, with("DNS Write"), vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        let (sc, _, _) = call_raw(&mut app, "PATCH", &email, with("DNS Write"), remove.clone()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        assert!(stored().is_some());
        let (sc, _, b) = call_raw(&mut app, "PATCH", &email, with("Email Routing Rules Write"), remove).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["has_dkim_private_key"], json!(false));
        assert!(stored().is_none());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn users_see_and_change_only_their_own_zones_and_administrators_see_all() {
        let dir = std::env::temp_dir().join(format!("fucf-api-tenancy-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        // two editors, each past their first password
        let mut sessions = HashMap::new();
        for who in ["alice", "bob"] {
            let email = format!("{who}@example.com");
            st.accounts.create_user(&email, Role::Editor, Some("first-pass-123"), "admin@example.com", &Client::default()).unwrap();
            let Login::Session(token, _) = st.accounts.login(&email, "first-pass-123", &Client::default()).unwrap() else { panic!("expected signed in") };
            let bearer = format!("Bearer {token}");
            let (sc, _, _) = call_raw(&mut app, "POST", "/client/v4/account/password", vec![("authorization", &bearer), ("content-type", "application/json")],
                br#"{"current":"first-pass-123","new":"second-pass-456"}"#.to_vec()).await;
            assert_eq!(sc, StatusCode::OK);
            sessions.insert(who, bearer);
        }
        let as_user = |who: &str| vec![("authorization", sessions[who].as_str()), ("content-type", "application/json")];
        let mut users_app = app.clone();
        let mut ask = async move |who: &str, method: &str, path: &str, body: Value| {
            let body = if body.is_null() { vec![] } else { body.to_string().into_bytes() };
            let (sc, _, b) = call_raw(&mut users_app, method, &format!("/client/v4{path}"), as_user(who), body).await;
            (sc, b)
        };

        let (sc, b) = ask("alice", "POST", "/zones", json!({ "name": "alice.example.com" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let mine = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let alice_id = st.accounts.users().iter().find(|u| u["email"] == "alice@example.com").unwrap()["id"].clone();
        assert_eq!(json_of(&b)["result"]["owner"]["id"], alice_id);
        let (_, b) = ask("bob", "POST", "/zones", json!({ "name": "bob.example.net" })).await;
        let theirs = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let unowned = st.store.create_zone("old.example.org").unwrap().id;

        // the list: each their own, the fleet's token (an administrator) all three
        let names = |b: &[u8]| json_of(b)["result"].as_array().unwrap().iter().map(|z| z["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let (_, b) = ask("alice", "GET", "/zones", Value::Null).await;
        assert_eq!(names(&b), ["alice.example.com"]);
        let (_, b) = ask("bob", "GET", "/zones?name=alice.example.com", Value::Null).await;
        assert!(names(&b).is_empty(), "not even by name");
        let (_, b) = call(&mut app, "GET", "/client/v4/zones", vec![]).await;
        assert_eq!(names(&b).len(), 3);

        // every kind of zone path answers another user's zone as if it were not there
        let reads = ["", "/dns_records", "/dns_records/export", "/settings", "/settings/ssl", "/dnssec", "/rulesets", "/firewall/rules", "/rate_limits",
            "/cache_rules", "/workers/routes", "/email", "/email/rules", "/waiting_rooms", "/ssl/certificate_packs", "/custom_certificates", "/custom_hostnames",
            "/security/events", "/security/events/search", "/security/bans", "/security/scraping", "/logs/requests", "/api_gateway/operations", "/api_gateway/settings/schema_validation",
            "/leaked-credential-checks", "/snippets", "/signed_urls", "/signed_urls/keys"];
        for path in reads {
            for zone in [&theirs, &unowned] {
                let (sc, b) = ask("alice", "GET", &format!("/zones/{zone}{path}"), Value::Null).await;
                assert_eq!((sc, json_of(&b)["errors"][0]["code"].clone()), (StatusCode::NOT_FOUND, json!(1001)), "{path}");
            }
            let (sc, b) = ask("alice", "GET", &format!("/zones/{mine}{path}"), Value::Null).await;
            assert!(sc != StatusCode::NOT_FOUND && sc != StatusCode::FORBIDDEN, "{path}: {sc} {}", String::from_utf8_lossy(&b));
        }
        let writes = [
            ("POST", "/dns_records", json!({ "type": "A", "name": "www", "content": "192.0.2.1" })),
            ("PATCH", "/settings/ssl", json!({ "value": "full" })),
            ("POST", "/firewall/rules", json!({ "description": "x", "expression": "ip.src eq 192.0.2.1", "action": "block" })),
            ("PUT", "/rulesets/phases/http_request_firewall_custom/entrypoint", json!({ "rules": [] })),
            ("POST", "/purge_cache", json!({ "purge_everything": true })),
            ("PATCH", "/email", json!({ "dkim_selector": null })),
            ("POST", "/api_gateway/operations", json!({ "method": "GET", "host": "example.com", "endpoint": "/" })),
            ("DELETE", "/api_gateway/operations", json!([])),
            ("PATCH", "/api_gateway/settings/schema_validation", json!({ "validation_default_mitigation_action": "block" })),
            ("POST", "/api_gateway/openapi", json!({ "openapi": "3.0.0", "paths": { "/": { "get": {} } } })),
            ("POST", "/leaked-credential-checks", json!({ "enabled": true })),
            ("POST", "/snippets", json!({ "name": "s", "script": "export default {};" })),
            ("POST", "/signed_urls/keys", json!({})),
            ("PATCH", "/signed_urls", json!({ "paths": ["/p/*"] })),
            ("PATCH", "", json!({ "paused": true })),
            ("DELETE", "", Value::Null),
        ];
        for (method, path, body) in &writes {
            let (sc, _) = ask("alice", method, &format!("/zones/{theirs}{path}"), body.clone()).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }
        // the router decodes the id for the handler, so an encoded one is the same zone
        let encoded: String = theirs.bytes().map(|b| format!("%{b:02X}")).collect();
        let (sc, _) = ask("alice", "GET", &format!("/zones/{encoded}/dns_records"), Value::Null).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _) = ask("alice", "PATCH", &format!("/zones/{encoded}"), json!({ "paused": true })).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let own: String = mine.bytes().map(|b| format!("%{b:02X}")).collect();
        let (sc, _) = ask("alice", "GET", &format!("/zones/{own}/dns_records"), Value::Null).await;
        assert_eq!(sc, StatusCode::OK, "the router does decode it");
        let bob_zone = st.store.get_zone(&theirs).unwrap();
        assert!(!bob_zone.paused && st.store.list_records(&theirs).unwrap().1.is_empty(), "nothing of bob's changed");
        let (sc, b) = ask("alice", "POST", &format!("/zones/{mine}/dns_records"), writes[0].2.clone()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));

        // a zone inside another user's is refused; owners are the administrators' to change
        let (sc, b) = ask("alice", "POST", "/zones", json!({ "name": "shop.bob.example.net" })).await;
        assert_eq!(sc, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        let (sc, _) = ask("alice", "POST", "/zones", json!({ "name": "example.org" })).await;
        assert_eq!(sc, StatusCode::CONFLICT, "above the administrators' zone");
        let (sc, _) = ask("alice", "POST", "/zones", json!({ "name": "new.example.com", "owner": null })).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, _) = ask("alice", "PATCH", &format!("/zones/{mine}"), json!({ "owner": null })).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        assert!(st.store.get_zone(&mine).unwrap().owner.is_some());

        // Workers, KV, D1 and workflows: each account sees its own (none yet);
        // the administrators', whose Workers keep the identity provider's
        // secrets, answer as not there
        let (sc, _) = call(&mut app, "PUT", "/client/v4/workers/scripts/w", b"export default { fetch() { return new Response('admins'); } }".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        for path in ["/kv/namespaces", "/d1/database", "/workers/scripts", "/workflows"] {
            let (sc, b) = ask("alice", "GET", path, Value::Null).await;
            assert_eq!((sc, json_of(&b)["result"].clone()), (StatusCode::OK, json!([])), "{path}");
        }
        for path in ["/workers/scripts/w/settings", "/workers/scripts/w", "/workers/services/w"] {
            let (sc, _) = ask("alice", "GET", path, Value::Null).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{path}");
        }
        let (sc, _) = ask("alice", "GET", "/rules/lists", Value::Null).await;
        assert_eq!(sc, StatusCode::OK, "lists, which their rules name, they still read");
        let (sc, b) = ask("alice", "POST", "/rules/lists", json!({ "name": "x", "kind": "ip" })).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        let (sc, _, _) = call_raw(&mut app, "PUT", "/client/v4/workers/scripts/w", as_user("alice"), b"export default {}".to_vec()).await;
        assert_eq!(sc, StatusCode::CONFLICT, "a name is the fleet's: taken");
        let (sc, _, _) = call_raw(&mut app, "DELETE", "/client/v4/workers/scripts/w", as_user("alice"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        assert!(st.store.get_worker("w").is_ok_and(|w| w.owner.is_none() && w.script.contains("admins")), "untouched");

        // their own Worker, which only they see
        let (sc, _, b) = call_raw(&mut app, "PUT", "/client/v4/workers/scripts/aw", as_user("alice"), b"export default { fetch() { return new Response('alice'); } }".to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(st.store.get_worker("aw").unwrap().owner, alice_id.as_str().map(str::to_string));
        let (_, b) = ask("alice", "GET", "/workers/scripts", Value::Null).await;
        assert_eq!(json_of(&b)["result"].as_array().unwrap().iter().map(|w| w["id"].clone()).collect::<Vec<_>>(), [json!("aw")]);
        let (sc, _) = ask("bob", "GET", "/workers/scripts/aw/settings", Value::Null).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // routes and e-mail rules hand requests and mail only to their own Workers, in their own zones
        let (sc, _) = ask("alice", "POST", &format!("/zones/{mine}/workers/routes"), json!({ "pattern": "alice.example.com/admins/*", "script": "w" })).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "the administrators' Worker is not there for them");
        let (sc, b) = ask("alice", "POST", &format!("/zones/{mine}/workers/routes"), json!({ "pattern": "alice.example.com/*", "script": "aw" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, _) = ask("bob", "POST", &format!("/zones/{theirs}/workers/routes"), json!({ "pattern": "bob.example.net/*", "script": "aw" })).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "nor alice's for bob");
        let rules = format!("/zones/{mine}/email/rules");
        let (sc, _) = ask("alice", "POST", &rules, json!({ "address": "hi", "action": "worker", "worker": "w" })).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, b) = ask("alice", "POST", &rules, json!({ "address": "mail", "action": "worker", "worker": "aw" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, b) = ask("alice", "POST", &rules, json!({ "address": "hi", "action": "forward", "destinations": ["owner@example.net"] })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let rule = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let (sc, _) = ask("alice", "PATCH", &format!("{rules}/{rule}"), json!({ "worker": "w" })).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "nor turned into one");
        let (sc, _) = ask("alice", "PATCH", &format!("{rules}/{rule}"), json!({ "description": "mine" })).await;
        assert_eq!(sc, StatusCode::OK);

        // analytics count only the zones one sees
        let (_, b) = ask("alice", "GET", "/analytics", Value::Null).await;
        let zones = json_of(&b)["result"]["zones"].as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        assert_eq!(zones, [mine.clone()]);

        // a token reaches no further than its user, even one for every zone
        let spec = json!({ "name": "all", "policies": [{ "effect": "allow", "resources": { "com.cloudflare.api.account.zone.*": "*" },
            "permission_groups": [{ "name": "Zone Read" }, { "name": "DNS Write" }] }] });
        let (sc, b) = ask("alice", "POST", "/user/tokens", spec).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let bearer = format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap());
        let with = vec![("authorization", bearer.as_str()), ("content-type", "application/json")];
        let (_, _, b) = call_raw(&mut app, "GET", "/client/v4/zones", with.clone(), vec![]).await;
        assert_eq!(names(&b), ["alice.example.com"]);
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("/client/v4/zones/{theirs}/dns_records"), with.clone(), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _, _) = call_raw(&mut app, "POST", &format!("/client/v4/zones/{theirs}/dns_records"), with.clone(), writes[0].2.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("/client/v4/zones/{mine}/dns_records"), with.clone(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);

        // an administrator gives bob's zone to alice, then to nobody
        for bad_owner in [json!("0123456789abcdef0123456789abcdef"), json!(7), json!({ "id": 7 })] {
            let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/zones/{theirs}"), json!({ "owner": bad_owner, "paused": true }).to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad_owner}");
            assert!(!st.store.get_zone(&theirs).unwrap().paused, "a refused owner changes nothing else");
        }
        let (sc, b) = call(&mut app, "PATCH", &format!("/client/v4/zones/{theirs}"), json!({ "owner": { "id": alice_id } }).to_string().into_bytes()).await;
        assert_eq!((sc, json_of(&b)["result"]["owner"]["id"].clone()), (StatusCode::OK, alice_id.clone()));
        let (sc, _) = ask("alice", "GET", &format!("/zones/{theirs}/dns_records"), Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = ask("bob", "GET", &format!("/zones/{theirs}"), Value::Null).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "bob gave it up");
        let (sc, b) = call(&mut app, "PATCH", &format!("/client/v4/zones/{theirs}"), json!({ "owner": null }).to_string().into_bytes()).await;
        assert_eq!((sc, json_of(&b)["result"]["owner"]["id"].clone()), (StatusCode::OK, Value::Null));
        let (sc, _) = ask("alice", "GET", &format!("/zones/{theirs}"), Value::Null).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn private_origins_and_node_records_are_for_zones_of_administrators() {
        let dir = std::env::temp_dir().join(format!("fucf-api-private-origins-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        st.store.save_node(None, json!({ "name": "jp", "ipv4": "192.0.2.50" })).unwrap();
        let bearer = signed_in_editor(&st, &mut app, "carol").await;
        let carol = st.accounts.users().iter().find(|u| u["email"] == "carol@example.com").unwrap()["id"].as_str().unwrap().to_string();
        let mut as_carol = app.clone();
        let mut ask = async move |method: &str, path: &str, body: Value| {
            let headers = vec![("authorization", bearer.as_str()), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut as_carol, method, &format!("/client/v4{path}"), headers, body.to_string().into_bytes()).await;
            (sc, b)
        };

        // carol is an editor: her zone's origins are public ones
        let (sc, b) = ask("POST", "/zones", json!({ "name": "carol.example.com" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let hers = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        assert!(st.store.get_zone(&hers).unwrap().restricted_origins);
        let records = format!("/zones/{hers}/dns_records");
        for body in [
            json!({ "type": "A", "name": "app", "content": "10.0.0.5", "proxied": true }),
            json!({ "type": "AAAA", "name": "app", "content": "::1", "proxied": true }),
            json!({ "type": "NODE", "name": "in", "content": "jp" }),
        ] {
            let (sc, b) = ask("POST", &records, body.clone()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}: {}", String::from_utf8_lossy(&b));
            assert!(String::from_utf8_lossy(&b).contains("administrator"), "{}", String::from_utf8_lossy(&b));
        }
        for body in [json!({ "type": "A", "name": "lan", "content": "10.0.0.5", "proxied": false }), json!({ "type": "A", "name": "app", "content": "203.0.113.7", "proxied": true })] {
            let (sc, b) = ask("POST", &records, body.clone()).await;
            assert_eq!(sc, StatusCode::OK, "{body}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, _) = ask("POST", &format!("/zones/{hers}/origin_rules"), json!({ "expression": "", "origin_node": "jp" })).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);

        // an administrator's zone: a NODE record, the node chosen by name
        let (sc, b) = call(&mut app, "POST", "/client/v4/zones", json!({ "name": "admin.example.org" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let ours = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let ours_records = format!("/client/v4/zones/{ours}/dns_records");
        let (sc, b) = call(&mut app, "POST", &ours_records, json!({ "type": "NODE", "name": "in", "content": "JP", "origin": { "address": "::1", "port": 8080 } }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = &json_of(&b)["result"];
        assert_eq!((r["type"].clone(), r["content"].clone(), r["proxied"].clone(), r["proxiable"].clone()), (json!("NODE"), json!("jp"), json!(true), json!(true)));
        assert_eq!(r["origin"], json!({ "address": "::1", "port": 8080 }));
        let (sc, _) = call(&mut app, "POST", &ours_records, json!({ "type": "NODE", "name": "x", "content": "nowhere" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        // a NODE record is no BIND record: left out of the export
        let (sc, b) = call(&mut app, "GET", &format!("{ours_records}/export"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(!String::from_utf8_lossy(&b).contains("NODE"), "{}", String::from_utf8_lossy(&b));

        // carol becomes an administrator, and an editor again (there being another one)
        st.accounts.create_user("root@example.com", Role::Admin, Some("first-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/users/{carol}"), json!({ "role": "admin" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(!st.store.get_zone(&hers).unwrap().restricted_origins);
        let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/users/{carol}"), json!({ "role": "editor" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(st.store.get_zone(&hers).unwrap().restricted_origins);
        // the administrators' zone given to her is hers, with her limits
        let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/zones/{ours}"), json!({ "owner": carol }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(st.store.get_zone(&ours).unwrap().restricted_origins);
        let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/zones/{ours}"), json!({ "owner": null }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(!st.store.get_zone(&ours).unwrap().restricted_origins);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// An editor past the first password, and the bearer header for them.
    async fn signed_in_editor(st: &Arc<ApiState>, app: &mut Router, who: &str) -> String {
        let email = format!("{who}@example.com");
        st.accounts.create_user(&email, Role::Editor, Some("first-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let Login::Session(token, _) = st.accounts.login(&email, "first-pass-123", &Client::default()).unwrap() else { panic!("expected signed in") };
        let bearer = format!("Bearer {token}");
        let (sc, _, _) = call_raw(app, "POST", "/client/v4/account/password", vec![("authorization", &bearer), ("content-type", "application/json")],
            br#"{"current":"first-pass-123","new":"second-pass-456"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        bearer
    }

    #[tokio::test]
    async fn a_zone_waits_for_its_name_servers_and_is_checked_through_the_api() {
        let dir = std::env::temp_dir().join(format!("fucf-api-activation-{}", uuid::Uuid::new_v4().simple()));
        let mut st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let hosts = ["ns1.fleet-dns.net", "ns2.fleet-dns.net", "ns3.fleet-dns.net"].map(|h| serde_json::from_value(json!({ "host": h })).unwrap()).to_vec();
        st.store.set_deployment_async(move |_, dep| Ok(crate::deployment::Deployment { name_servers: Some(hosts), ..dep }), false).await.unwrap();
        let told = Arc::new(crate::zonecheck::tests::Told::default());
        Arc::get_mut(&mut st).unwrap().zone_check = Arc::new(crate::zonecheck::ZoneCheck::new(st.store.clone(), told.clone()));
        told.say("site.com", &["a.registrar-dns.com", "ns3.fleet-dns.net"], &["ns3.fleet-dns.net"]);
        told.say("theirs.com", &["ns1.fleet-dns.net", "ns2.fleet-dns.net"], &["ns1.fleet-dns.net", "ns2.fleet-dns.net"]);
        let mut app = router(st.clone());
        async fn ask(app: &mut Router, bearer: &str, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
            let raw = if body.is_null() { vec![] } else { body.to_string().into_bytes() };
            let (sc, _, bytes) = call_raw(app, method, &format!("/client/v4{path}"), vec![("authorization", bearer), ("content-type", "application/json")], raw).await;
            (sc, serde_json::from_slice(&bytes).unwrap_or_default())
        }
        const FLEET: &str = "Bearer test-token";
        let (sc, r) = ask(&mut app, FLEET, "POST", "/zones", json!({ "name": "site.com" })).await;
        let z = &r["result"];
        assert_eq!((sc, &z["status"], &z["settings"]["ssl"], &z["settings"]["always_use_https"], &z["https_when_ready"]), (StatusCode::OK, &json!("pending"), &json!("full"), &json!(true), &json!(true)), "{r}");
        let path = format!("/zones/{}/activation_check", z["id"].as_str().unwrap());
        let (sc, r) = ask(&mut app, FLEET, "PUT", &path, Value::Null).await;
        assert_eq!((sc, &r["result"]["status"], &r["result"]["check"]["ours"]), (StatusCode::OK, &json!("pending"), &json!(["ns3.fleet-dns.net"])), "{r}");
        let a = &r["result"]["activation"];
        assert_eq!((&a["served"], &a["needed"], &a["name_servers"], &a["found"]), (&json!(false), &json!(2), &json!(["ns1.fleet-dns.net", "ns2.fleet-dns.net", "ns3.fleet-dns.net"]), &json!(["a.registrar-dns.com", "ns3.fleet-dns.net"])), "{r}");
        let (sc, r) = ask(&mut app, FLEET, "GET", &path, Value::Null).await;
        assert!(sc == StatusCode::OK && r["result"].get("check").is_none() && r["result"]["activation"]["found_ours"] == json!(["ns3.fleet-dns.net"]), "{r}");
        assert_eq!(ask(&mut app, FLEET, "GET", "/zones?status=pending", Value::Null).await.1["result"].as_array().unwrap().len(), 1);
        assert_eq!(ask(&mut app, FLEET, "PUT", &path, json!({ "skip": "yes" })).await.0, StatusCode::BAD_REQUEST);

        // a user's zone of a domain that led here before: exactly two of ours are asked for, and only an administrator may skip that
        let ed = signed_in_editor(&st, &mut app, "ed").await;
        let (sc, r) = ask(&mut app, &ed, "POST", "/zones", json!({ "name": "theirs.com" })).await;
        assert_eq!(sc, StatusCode::OK, "{r}");
        let theirs = format!("/zones/{}/activation_check", r["result"]["id"].as_str().unwrap());
        let (_, r) = ask(&mut app, &ed, "PUT", &theirs, json!({})).await;
        assert_eq!((&r["result"]["status"], &r["result"]["activation"]["hold"]), (&json!("pending"), &json!("proof")), "{r}");
        assert_eq!(r["result"]["activation"]["exact_name_servers"].as_array().unwrap().len(), 2);
        let (sc, r) = ask(&mut app, &ed, "PUT", &theirs, json!({ "skip": true })).await;
        assert_eq!((sc, &r["errors"][0]["code"]), (StatusCode::FORBIDDEN, &json!(2010)), "{r}");
        assert_eq!(ask(&mut app, &ed, "PUT", &path, json!({})).await.0, StatusCode::NOT_FOUND, "another's zone is not there");
        // too many by hand
        let mut last = StatusCode::OK;
        for _ in 0..60 {
            last = ask(&mut app, &ed, "PUT", &theirs, json!({})).await.0;
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
        // the administrators' own count is another, and skipping is no look
        let (sc, r) = ask(&mut app, FLEET, "PUT", &theirs, json!({ "skip": true })).await;
        assert_eq!((sc, &r["result"]["status"], &r["result"]["activation"]["skipped"], &r["result"]["activation"]["served"]), (StatusCode::OK, &json!("active"), &json!(true), &json!(true)), "{r}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_panel_session_that_is_not_taken_says_why_and_which_node_said_so() {
        let dir = std::env::temp_dir().join(format!("fucf-api-session-ends-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let bearer = signed_in_editor(&st, &mut app, "ed").await;
        let code = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap()["errors"][0]["code"].clone();
        let (sc, h, _) = call_raw(&mut app, "GET", "/client/v4/account", vec![("authorization", &bearer)], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(h.get("fucf-session").is_none());
        // a session this node does not hold (handed out by a node whose accounts it has not heard from)
        let elsewhere = "Bearer fucf_s_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let (sc, h, b) = call_raw(&mut app, "GET", "/client/v4/account", vec![("authorization", elsewhere)], vec![]).await;
        assert_eq!((sc, code(&b)), (StatusCode::UNAUTHORIZED, json!(10000)));
        assert_eq!(h["fucf-session"], "unknown");
        assert_eq!(h["fucf-session-node"].to_str().unwrap(), st.node());
        // signed out: the same
        let (sc, _, _) = call_raw(&mut app, "POST", "/client/v4/account/logout", vec![("authorization", &bearer)], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, h, _) = call_raw(&mut app, "GET", "/client/v4/zones", vec![("authorization", &bearer)], vec![]).await;
        assert_eq!((sc, h["fucf-session"].to_str().unwrap()), (StatusCode::UNAUTHORIZED, "unknown"));
        // not a panel session: nothing said about one
        let (sc, h, _) = call_raw(&mut app, "GET", "/client/v4/zones", vec![("authorization", "Bearer some-api-token")], vec![]).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);
        assert!(h.get("fucf-session").is_none() && h.get("fucf-session-node").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn what_wrangler_deploy_asks_around_the_upload_is_answered_on_the_account_paths() {
        let dir = std::env::temp_dir().join(format!("fucf-api-wrangler-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let acct = format!("/client/v4/accounts/{}/workers", crate::tokens::account_id());
        let code = |b: &[u8]| json_of(b)["errors"][0]["code"].clone();

        // before the first upload: Cloudflare's "no such Worker" everywhere wrangler looks
        for (method, path, body) in [
            ("GET", "/services/w1", ""),
            ("GET", "/workers/w1", ""),
            ("GET", "/scripts/w1/deployments", ""),
            ("GET", "/scripts/w1/secrets", ""),
            ("GET", "/scripts/w1/subdomain", ""),
            ("POST", "/scripts/w1/subdomain", r#"{"enabled":false}"#),
            ("GET", "/scripts/w1/schedules", ""),
            ("PUT", "/scripts/w1/schedules", "[]"),
            ("PUT", "/scripts/w1/routes", "[]"),
        ] {
            let (sc, b) = call(&mut app, method, &format!("{acct}{path}"), body.as_bytes().to_vec()).await;
            assert_eq!((sc, code(&b)), (StatusCode::NOT_FOUND, json!(10007)), "{method} {path}: {}", String::from_utf8_lossy(&b));
        }
        assert!(st.store.list_workers().is_empty(), "and nothing was made by asking");

        let js = b"export default { fetch() { return new Response('ok'); } }".to_vec();
        let (sc, _) = call(&mut app, "PUT", &format!("{acct}/scripts/w1?excludeScript=true&bindings_inherit=strict"), js.clone()).await;
        assert_eq!(sc, StatusCode::OK);

        let (sc, b) = call(&mut app, "GET", &format!("{acct}/services/w1"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let script = json_of(&b)["result"]["default_environment"]["script"].clone();
        assert_eq!(script["tag"], json!(crate::workers::services::tag("w1")));
        assert_eq!((script["tags"].clone(), script["last_deployed_from"].clone()), (json!([]), json!("api")));
        let (_, b) = call(&mut app, "GET", &format!("{acct}/scripts/w1/deployments"), vec![]).await;
        assert_eq!(json_of(&b)["result"], json!({ "deployments": [] }));
        let (_, b) = call(&mut app, "GET", &format!("{acct}/scripts/w1/secrets"), vec![]).await;
        assert_eq!(json_of(&b)["result"], json!([]));
        let (_, b) = call(&mut app, "GET", &format!("{acct}/workers/w1"), vec![]).await;
        assert_eq!(json_of(&b)["result"]["subdomain"], json!({ "enabled": false, "previews_enabled": false }));
        // the non-account paths answer the same
        let (sc, _) = call(&mut app, "GET", "/client/v4/workers/services/w1", vec![]).await;
        assert_eq!(sc, StatusCode::OK);

        // workers.dev: there is none, and switching it off is all there is to do
        let (sc, b) = call(&mut app, "GET", &format!("{acct}/subdomain"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        assert_ne!(code(&b), json!(10007), "which would have wrangler offer to register one");
        assert!(json_of(&b)["errors"][0]["message"].as_str().unwrap().contains("workers_dev = false"));
        let (sc, b) = call(&mut app, "POST", &format!("{acct}/scripts/w1/subdomain"), br#"{"enabled":false,"previews_enabled":false}"#.to_vec()).await;
        assert_eq!((sc, json_of(&b)["result"]["enabled"].clone()), (StatusCode::OK, json!(false)));
        for body in [r#"{"enabled":true}"#, r#"{"enabled":false,"previews_enabled":true}"#, r#"{}"#, "not json"] {
            let (sc, _) = call(&mut app, "POST", &format!("{acct}/scripts/w1/subdomain"), body.as_bytes().to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}");
        }

        // a Worker that is there: the versions API is refused with a 400 (not retried) that says what to do
        for path in ["/scripts/w1/versions", "/scripts/w1/deployments"] {
            let (sc, b) = call(&mut app, "POST", &format!("{acct}{path}"), br#"{"strategy":"percentage","versions":[]}"#.to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{path}");
            assert!(json_of(&b)["errors"][0]["message"].as_str().unwrap().contains("PUT /workers/scripts/{name}"));
        }
        assert_eq!(st.store.get_worker("w1").unwrap().script.as_bytes(), js.as_slice());

        // cron triggers: the same crons the settings hold
        let (sc, b) = call(&mut app, "PUT", &format!("{acct}/scripts/w1/schedules"), br#"[{"cron":"*/5 * * * *"},{"cron":"0 3 * * 1"}]"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(st.store.get_worker("w1").unwrap().crons, vec!["*/5 * * * *", "0 3 * * 1"]);
        let (_, b) = call(&mut app, "GET", &format!("{acct}/scripts/w1/schedules"), vec![]).await;
        assert_eq!(json_of(&b)["result"]["schedules"][1]["cron"], json!("0 3 * * 1"));
        for body in [r#"[{"cron":"61 * * * *"}]"#, r#"{"cron":"* * * * *"}"#, r#"[{"cron":"* * * * *"},{"cron":"* * * * *"}]"#, "nope"] {
            let (sc, _) = call(&mut app, "PUT", &format!("{acct}/scripts/w1/schedules"), body.as_bytes().to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}");
        }
        assert_eq!(st.store.get_worker("w1").unwrap().crons.len(), 2, "a refused body changes nothing");
        let (sc, _) = call(&mut app, "PUT", &format!("{acct}/scripts/w1/schedules"), b"[]".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(st.store.get_worker("w1").unwrap().crons.is_empty());

        // routes: replaced across zones, nobody else's touched
        let com = st.store.create_zone("example.com").unwrap().id;
        let net = st.store.create_zone("example.net").unwrap().id;
        call(&mut app, "PUT", "/client/v4/workers/scripts/other", js.clone()).await;
        let (sc, _) = call(&mut app, "POST", &format!("/client/v4/zones/{net}/workers/routes"), json!({ "pattern": "example.net/theirs/*", "script": "other" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        let put_routes = |body: Value| body.to_string().into_bytes();
        let (sc, b) = call(&mut app, "PUT", &format!("{acct}/scripts/w1/routes"), put_routes(json!([{ "pattern": "example.com/*" }, { "pattern": "https://API.example.net/*" }]))).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let routes = json_of(&b)["result"].as_array().unwrap().clone();
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().any(|r| r["pattern"] == "api.example.net/*" && r["zone_id"] == json!(net) && r["script"] == "w1"), "{routes:?}");
        let com_route = st.store.items::<WorkerRoute>(&com).unwrap()[0].meta.id.clone();
        let (sc, b) = call(&mut app, "PUT", &format!("{acct}/scripts/w1/routes"), put_routes(json!([{ "pattern": "example.com/*" }]))).await;
        assert_eq!((sc, json_of(&b)["result"].as_array().unwrap().len()), (StatusCode::OK, 1));
        assert_eq!(st.store.items::<WorkerRoute>(&com).unwrap()[0].meta.id, com_route, "a route already there is kept, not made anew");
        assert_eq!(st.store.items::<WorkerRoute>(&net).unwrap().len(), 1, "only the other script's is left there");
        // refused bodies change nothing, wherever the refusal comes from
        for (body, status) in [
            (json!([{ "pattern": "example.com/*" }, { "pattern": "example.net/theirs/*" }]), StatusCode::CONFLICT),
            (json!([{ "pattern": "example.org/*" }]), StatusCode::BAD_REQUEST),
            (json!([{ "pattern": "example.com/*", "zone_id": net }]), StatusCode::BAD_REQUEST),
            (json!([{ "pattern": "shop.example.com", "custom_domain": true }]), StatusCode::BAD_REQUEST),
            (json!({ "pattern": "example.com/*" }), StatusCode::BAD_REQUEST),
        ] {
            let (sc, b) = call(&mut app, "PUT", &format!("{acct}/scripts/w1/routes"), put_routes(body.clone())).await;
            assert_eq!(sc, status, "{body}: {}", String::from_utf8_lossy(&b));
            assert_eq!(st.store.items::<WorkerRoute>(&com).unwrap().len(), 1, "{body}");
            assert_eq!(st.store.items::<WorkerRoute>(&net).unwrap()[0].script.as_deref(), Some("other"), "{body}");
        }
        let (sc, b) = call(&mut app, "PUT", &format!("{acct}/scripts/w1/routes"), b"[]".to_vec()).await;
        assert_eq!((sc, json_of(&b)["result"].clone()), (StatusCode::OK, json!([])));
        assert!(st.store.items::<WorkerRoute>(&com).unwrap().is_empty());
        assert_eq!(st.store.items::<WorkerRoute>(&net).unwrap().len(), 1);

        // the administrators' Worker is not there for anybody else, with wrangler's "no such Worker"
        let editor = signed_in_editor(&st, &mut app, "carol").await;
        let as_editor = || vec![("authorization", editor.as_str()), ("content-type", "application/json")];
        let (sc, _, b) = call_raw(&mut app, "GET", &format!("{acct}/services/w1"), as_editor(), vec![]).await;
        assert_eq!((sc, code(&b)), (StatusCode::NOT_FOUND, json!(10007)));
        for (method, path, body) in [
            ("POST", "/scripts/w1/subdomain", r#"{"enabled":false}"#),
            ("PUT", "/scripts/w1/schedules", r#"[{"cron":"* * * * *"}]"#),
            ("PUT", "/scripts/w1/routes", r#"[{"pattern":"example.com/*"}]"#),
        ] {
            let (sc, _, b) = call_raw(&mut app, method, &format!("{acct}{path}"), as_editor(), body.as_bytes().to_vec()).await;
            assert_eq!((sc, code(&b)), (StatusCode::NOT_FOUND, json!(10007)), "{method} {path}");
        }
        assert!(st.store.get_worker("w1").unwrap().crons.is_empty() && st.store.items::<WorkerRoute>(&com).unwrap().is_empty());

        // an administrator's token: the Workers permission, and the routes permission in each zone touched
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let Login::Session(session, _) = st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() else { panic!("expected signed in") };
        let as_admin = format!("Bearer {session}");
        let account = json!({ format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" });
        let mut token = async |policies: Value| {
            let spec = json!({ "name": "wrangler", "policies": policies });
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", &as_admin), ("content-type", "application/json")], spec.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let scripts_only = token(json!([{ "effect": "allow", "resources": account, "permission_groups": [{ "name": "Workers Scripts Write" }] }])).await;
        let with_com = token(json!([
            { "effect": "allow", "resources": account, "permission_groups": [{ "name": "Workers Scripts Write" }] },
            { "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{com}"): "*" }, "permission_groups": [{ "name": "Workers Routes Write" }] },
        ]))
        .await;
        let read_only = token(json!([{ "effect": "allow", "resources": account, "permission_groups": [{ "name": "Workers Scripts Read" }] }])).await;
        let with = |bearer: &str| vec![("authorization", bearer.to_string()), ("content-type", "application/json".to_string())];
        let mut ask = async |bearer: &str, method: &str, path: &str, body: &str| {
            let h = with(bearer);
            let (sc, _, b) = call_raw(&mut app, method, &format!("{acct}{path}"), h.iter().map(|(k, v)| (*k, v.as_str())).collect(), body.as_bytes().to_vec()).await;
            (sc, b)
        };
        let (sc, b) = ask(&scripts_only, "PUT", "/scripts/w1/routes", r#"[{"pattern":"example.com/*"}]"#).await;
        assert_eq!((sc, code(&b)), (StatusCode::FORBIDDEN, json!(10000)), "wrangler then goes zone by zone");
        let (sc, b) = ask(&with_com, "PUT", "/scripts/w1/routes", r#"[{"pattern":"example.com/*"}]"#).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, b) = ask(&with_com, "PUT", "/scripts/w1/routes", r#"[{"pattern":"example.com/*"},{"pattern":"www.example.net/*"}]"#).await;
        assert_eq!((sc, code(&b)), (StatusCode::FORBIDDEN, json!(10000)));
        assert!(st.store.items::<WorkerRoute>(&net).unwrap().iter().all(|r| r.script.as_deref() == Some("other")));
        let (sc, _) = ask(&scripts_only, "PUT", "/scripts/w1/routes", "[]").await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "nor may it remove the routes of a zone it may not change");
        assert_eq!(st.store.items::<WorkerRoute>(&com).unwrap().len(), 1);
        let (sc, _) = ask(&read_only, "GET", "/services/w1", "").await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = ask(&read_only, "PUT", "/scripts/w1/schedules", "[]").await;
        assert_eq!(sc, StatusCode::FORBIDDEN);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn custom_domains_are_bound_and_removed_with_their_record_by_administrators_only() {
        let dir = std::env::temp_dir().join(format!("fucf-api-wdom-{}", uuid::Uuid::new_v4().simple()));
        let mut st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        Arc::get_mut(&mut st).expect("no other handle yet").panel_host = Some("panel.example.com".into());
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let code = |b: &[u8]| json_of(b)["errors"][0]["code"].clone();
        let acct = format!("/client/v4/accounts/{}/workers", crate::tokens::account_id());
        let com = st.store.create_zone("example.com").unwrap().id;
        let net = st.store.create_zone("example.net").unwrap().id;
        let js = b"export default { fetch() { return new Response('ok'); } }".to_vec();
        for name in ["w1", "w2"] {
            let (sc, _) = call(&mut app, "PUT", &format!("/client/v4/workers/scripts/{name}"), js.clone()).await;
            assert_eq!(sc, StatusCode::OK);
        }
        let records_at = |host: &str| st.store.list_records(&com).unwrap().1.into_iter().filter(|r| r.name == host).collect::<Vec<_>>();

        // bind: the answer has Cloudflare's fields, and the record is there
        let (sc, b) = call(&mut app, "PUT", &format!("{acct}/domains"), json!({ "hostname": "Shop.Example.com", "service": "w1", "environment": "production", "zone_id": com }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let d = json_of(&b)["result"].clone();
        for key in ["id", "hostname", "service", "environment", "zone_id", "zone_name", "cert_id"] {
            assert!(d.get(key).is_some(), "{key}: {d}");
        }
        assert_eq!((d["hostname"].clone(), d["zone_name"].clone(), d["service"].clone()), (json!("shop.example.com"), json!("example.com"), json!("w1")));
        let id = d["id"].as_str().unwrap().to_string();
        let rec = records_at("shop.example.com");
        assert_eq!((rec.len(), rec[0].rtype.as_str(), rec[0].content.as_str(), rec[0].proxied), (1, "AAAA", "100::", true));
        // nothing covered the name: a pack was ordered for it, and the answer says so
        let packs_for = |host: &str| st.store.all_packs().into_iter().filter(|p| p.hosts == [host]).collect::<Vec<_>>();
        let pack = packs_for("shop.example.com");
        assert_eq!((pack.len(), pack[0].validation_method.as_str()), (1, "auto"));
        assert_eq!((d["cert_id"].clone(), d["cert_status"].clone(), d["cert_auto"].clone()), (json!(pack[0].meta.id), json!("pending"), json!(true)));
        let (sc, b) = call(&mut app, "GET", &format!("/client/v4/zones/{com}/ssl/certificate_packs/{}", pack[0].meta.id), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["hosts"].clone()), (StatusCode::OK, json!(["shop.example.com"])));
        // read back: one, the list, its filters, and wrangler's records paths
        let (sc, b) = call(&mut app, "GET", &format!("{acct}/domains/{id}"), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["hostname"].clone()), (StatusCode::OK, json!("shop.example.com")));
        let (_, b) = call(&mut app, "GET", &format!("{acct}/domains/records/{id}"), vec![]).await;
        assert_eq!(json_of(&b)["result"]["service"], json!("w1"));
        for (query, n) in [("", 1), ("?service=w1", 1), ("?service=w2", 0), ("?hostname=SHOP.example.com", 1), (&format!("?zone_id={net}"), 0), ("?zone_name=example.com", 1), ("?environment=production", 1)] {
            let (sc, b) = call(&mut app, "GET", &format!("{acct}/domains{query}"), vec![]).await;
            assert_eq!((sc, json_of(&b)["result"].as_array().unwrap().len()), (StatusCode::OK, n), "{query}");
        }
        let (_, b) = call(&mut app, "GET", &format!("{acct}/domains/records?page=0&per_page=5&service=w1&environment=production"), vec![]).await;
        assert_eq!(json_of(&b)["result"].as_array().unwrap().len(), 1);
        let (sc, _) = call(&mut app, "GET", &format!("{acct}/domains/nope"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        // the record is the custom domain's
        let (sc, b) = call(&mut app, "DELETE", &format!("/client/v4/zones/{com}/dns_records/{}", rec[0].id), vec![]).await;
        assert_eq!(sc, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        let (sc, _) = call(&mut app, "POST", &format!("/client/v4/zones/{com}/dns_records"), json!({ "type": "A", "name": "shop", "content": "192.0.2.1" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        assert_eq!(records_at("shop.example.com").len(), 1);

        // conflicts, overrides and refusals
        let (sc, _) = call(&mut app, "POST", &format!("/client/v4/zones/{com}/dns_records"), json!({ "type": "A", "name": "www", "content": "192.0.2.2", "proxied": true }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        let www = json!({ "hostname": "www.example.com", "service": "w2" });
        let (sc, b) = call(&mut app, "PUT", &format!("{acct}/domains"), www.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        assert!(json_of(&b)["errors"][0]["message"].as_str().unwrap().contains("override_existing_dns_record"));
        assert_eq!(records_at("www.example.com")[0].content, "192.0.2.2", "nothing changed");
        let (sc, _) = call(&mut app, "PUT", &format!("{acct}/domains"), json!({ "hostname": "www.example.com", "service": "w2", "override_existing_dns_record": true }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(records_at("www.example.com")[0].content, "100::");
        for (body, status) in [
            (json!({ "hostname": "x.example.org", "service": "w1" }), StatusCode::BAD_REQUEST),
            (json!({ "hostname": "x.example.com", "service": "w1", "zone_id": net }), StatusCode::BAD_REQUEST),
            (json!({ "hostname": "x.example.com", "service": "w1", "zone_id": "no-such-zone" }), StatusCode::BAD_REQUEST),
            (json!({ "hostname": "x.example.com", "service": "missing" }), StatusCode::NOT_FOUND),
            (json!({ "hostname": "*.example.com", "service": "w1" }), StatusCode::BAD_REQUEST),
            (json!({ "hostname": "x.example.com", "service": "w1", "environment": "staging" }), StatusCode::BAD_REQUEST),
            (json!({ "hostname": "panel.example.com", "service": "w1" }), StatusCode::BAD_REQUEST),
            (json!({ "service": "w1" }), StatusCode::BAD_REQUEST),
            (json!({ "hostname": "shop.example.com", "service": "w2", "override_existing_origin": false }), StatusCode::CONFLICT),
        ] {
            let (sc, b) = call(&mut app, "PUT", &format!("{acct}/domains"), body.to_string().into_bytes()).await;
            assert_eq!(sc, status, "{body}: {}", String::from_utf8_lossy(&b));
        }
        assert_eq!(st.store.all_items::<crate::workers::domains::WorkerDomain>().len(), 2);
        // a Worker with a custom domain stays
        let (sc, _) = call(&mut app, "DELETE", "/client/v4/workers/scripts/w2", vec![]).await;
        assert_eq!(sc, StatusCode::CONFLICT);

        // a user binds only their own Workers, only in zones of their own
        let editor = signed_in_editor(&st, &mut app, "dana").await;
        let as_editor = || vec![("authorization", editor.as_str()), ("content-type", "application/json")];
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/zones", as_editor(), json!({ "name": "example.org" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let own = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        for (method, path, body, theirs) in [
            ("PUT", "/domains".to_string(), json!({ "hostname": "app.example.org", "service": "w1" }).to_string(), json!(10007)),
            ("PUT", "/domains".to_string(), json!({ "hostname": "shop.example.com", "service": "w2" }).to_string(), json!(1001)),
            ("DELETE", format!("/domains/{id}"), String::new(), json!(1002)),
            ("POST", "/scripts/w1/domains/changeset".to_string(), json!([{ "hostname": "app.example.org" }]).to_string(), json!(10007)),
            ("PUT", "/scripts/w1/domains/records".to_string(), json!({ "override_scope": true, "origins": [] }).to_string(), json!(10007)),
        ] {
            let (sc, _, b) = call_raw(&mut app, method, &format!("{acct}{path}"), as_editor(), body.into_bytes()).await;
            assert_eq!((sc, code(&b)), (StatusCode::NOT_FOUND, theirs), "{method} {path}");
        }
        assert_eq!(st.store.all_items::<crate::workers::domains::WorkerDomain>().len(), 2, "nothing changed");
        assert!(st.store.list_records(&own).unwrap().1.iter().all(|r| r.name != "app.example.org"));
        // and sees only those in zones of their own: none yet
        let (sc, _, b) = call_raw(&mut app, "GET", &format!("{acct}/domains"), as_editor(), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"].clone()), (StatusCode::OK, json!([])));
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("{acct}/domains/{id}"), as_editor(), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        // their own Worker on a name of their own zone, as many as the quota allows
        let (sc, _, b) = call_raw(&mut app, "PUT", &format!("{acct}/scripts/dw"), as_editor(), b"export default { fetch() { return new Response('dana'); } }".to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, _, b) = call_raw(&mut app, "PUT", &format!("{acct}/domains"), as_editor(), json!({ "hostname": "shop.example.com", "service": "dw" }).to_string().into_bytes()).await;
        assert_eq!((sc, code(&b)), (StatusCode::NOT_FOUND, json!(1001)), "not in the administrators' zone");
        let (sc, _) = call(&mut app, "PATCH", "/client/v4/workers/limits", br#"{"custom_domains":1}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, b) = call_raw(&mut app, "PUT", &format!("{acct}/domains"), as_editor(), json!({ "hostname": "app.example.org", "service": "dw" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (sc, _, b) = call_raw(&mut app, "PUT", &format!("{acct}/domains"), as_editor(), json!({ "hostname": "api.example.org", "service": "dw" }).to_string().into_bytes()).await;
        assert_eq!((sc, code(&b)), (StatusCode::BAD_REQUEST, json!(10051)), "{}", String::from_utf8_lossy(&b));
        let (sc, _, b) = call_raw(&mut app, "GET", &format!("{acct}/domains"), as_editor(), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"].as_array().unwrap().len()), (StatusCode::OK, 1));
        // an administrator may not put the user's Worker on a name of the administrators' zone either
        let (sc, b) = call(&mut app, "PUT", &format!("{acct}/domains"), json!({ "hostname": "dana.example.com", "service": "dw" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));
        let (sc, _) = call(&mut app, "PATCH", "/client/v4/workers/limits", br#"{"custom_domains":5}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);

        // a token needs the Workers permission and, in each zone, Workers routes and DNS
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let Login::Session(session, _) = st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() else { panic!("expected signed in") };
        let as_admin = format!("Bearer {session}");
        let account = json!({ format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" });
        let in_com = json!({ format!("com.cloudflare.api.account.zone.{com}"): "*" });
        let mut token = async |policies: Value| {
            let spec = json!({ "name": "domains", "policies": policies });
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", &as_admin), ("content-type", "application/json")], spec.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let scripts = json!({ "effect": "allow", "resources": account, "permission_groups": [{ "name": "Workers Scripts Write" }] });
        let routes_only = token(json!([scripts, { "effect": "allow", "resources": in_com, "permission_groups": [{ "name": "Workers Routes Write" }] }])).await;
        let both = token(json!([scripts, { "effect": "allow", "resources": in_com, "permission_groups": [{ "name": "Workers Routes Write" }, { "name": "DNS Write" }] }])).await;
        let mut ask = async |bearer: &str, method: &str, path: &str, body: Value| {
            let h = vec![("authorization", bearer), ("content-type", "application/json")];
            let (sc, _, b) = call_raw(&mut app, method, &format!("{acct}{path}"), h, if body.is_null() { vec![] } else { body.to_string().into_bytes() }).await;
            (sc, b)
        };
        let (sc, b) = ask(&routes_only, "PUT", "/domains", json!({ "hostname": "api.example.com", "service": "w1" })).await;
        assert_eq!((sc, code(&b)), (StatusCode::FORBIDDEN, json!(10000)));
        let (sc, b) = ask(&both, "PUT", "/domains", json!({ "hostname": "api.example.com", "service": "w1" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let api_id = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let (sc, _) = ask(&both, "PUT", "/domains", json!({ "hostname": "api.example.net", "service": "w1" })).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "another zone");
        let (sc, _) = ask(&routes_only, "DELETE", &format!("/domains/{api_id}"), Value::Null).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        let (sc, _) = ask(&both, "DELETE", &format!("/domains/{api_id}"), Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(records_at("api.example.com").is_empty());
        assert!(packs_for("api.example.com").is_empty(), "its pack went with it");

        // unbinding removes the record; the name can then take records again
        let (sc, b) = call(&mut app, "DELETE", &format!("{acct}/domains/{id}"), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["id"].clone()), (StatusCode::OK, json!(id)));
        assert!(records_at("shop.example.com").is_empty());
        assert!(packs_for("shop.example.com").is_empty());
        assert_eq!(packs_for("www.example.com").len(), 1, "another custom domain's pack stays");
        let (sc, _) = call(&mut app, "DELETE", &format!("{acct}/domains/{id}"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, _) = call(&mut app, "POST", &format!("/client/v4/zones/{com}/dns_records"), json!({ "type": "A", "name": "shop", "content": "192.0.2.1" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn wrangler_deploys_custom_domains_with_a_changeset_then_the_records_call() {
        let dir = std::env::temp_dir().join(format!("fucf-api-wcd-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let acct = format!("/client/v4/accounts/{}/workers", crate::tokens::account_id());
        let com = st.store.create_zone("example.com").unwrap().id;
        let js = b"export default { fetch() { return new Response('ok'); } }".to_vec();
        for name in ["compat-worker", "other"] {
            call(&mut app, "PUT", &format!("{acct}/scripts/{name}"), js.clone()).await;
        }
        call(&mut app, "PUT", &format!("{acct}/domains"), json!({ "hostname": "theirs.example.com", "service": "other" }).to_string().into_bytes()).await;
        call(&mut app, "POST", &format!("/client/v4/zones/{com}/dns_records"), json!({ "type": "CNAME", "name": "taken", "content": "origin.example.net" }).to_string().into_bytes()).await;

        // what wrangler 4 sends: the origins as its config has them
        let origins = json!([{ "hostname": "shop.example.com" }, { "hostname": "taken.example.com", "zone_name": "example.com" }, { "hostname": "theirs.example.com" }]);
        let (sc, b) = call(&mut app, "POST", &format!("{acct}/scripts/compat-worker/domains/changeset?replace_state=true"), origins.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let c = json_of(&b)["result"].clone();
        assert_eq!(c["added"][0]["hostname"], json!("shop.example.com"));
        assert_eq!(c["conflicting"][0]["hostname"], json!("taken.example.com"));
        assert_eq!((c["updated"][0]["modified"].clone(), c["updated"][0]["service"].clone()), (json!(true), json!("other")));
        assert_eq!(c["removed"], json!([]));
        assert_eq!(st.store.all_items::<crate::workers::domains::WorkerDomain>().len(), 1, "a dry run");
        // on a terminal, wrangler reads the one it would take over
        let other_id = c["updated"][0]["id"].as_str().unwrap().to_string();
        let (_, b) = call(&mut app, "GET", &format!("{acct}/domains/records/{other_id}"), vec![]).await;
        assert_eq!(json_of(&b)["result"]["service"], json!("other"));
        // without the overrides: 409, nothing done
        let put = |origin: bool, dns: bool| json!({ "override_scope": true, "override_existing_origin": origin, "override_existing_dns_record": dns, "origins": origins }).to_string().into_bytes();
        let (sc, _) = call(&mut app, "PUT", &format!("{acct}/scripts/compat-worker/domains/records"), put(false, true)).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        let (sc, _) = call(&mut app, "PUT", &format!("{acct}/scripts/compat-worker/domains/records"), put(true, false)).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        assert_eq!(st.store.all_items::<crate::workers::domains::WorkerDomain>().len(), 1);
        // what wrangler sends without a terminal: both overrides
        let (sc, b) = call(&mut app, "PUT", &format!("{acct}/scripts/compat-worker/domains/records"), put(true, true)).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"].as_array().unwrap().len(), 3);
        // a later deploy without one of them drops it, and its record
        let fewer = json!({ "override_scope": true, "override_existing_origin": false, "override_existing_dns_record": false, "origins": [{ "hostname": "shop.example.com" }] });
        let (sc, b) = call(&mut app, "POST", &format!("{acct}/scripts/compat-worker/domains/changeset?replace_state=true"), fewer["origins"].to_string().into_bytes()).await;
        assert_eq!((sc, json_of(&b)["result"]["removed"].as_array().unwrap().len()), (StatusCode::OK, 2));
        let (sc, _) = call(&mut app, "PUT", &format!("{acct}/scripts/compat-worker/domains/records"), fewer.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        let left: Vec<String> = st.store.all_items::<crate::workers::domains::WorkerDomain>().into_iter().map(|w| w.hostname).collect();
        assert_eq!(left, vec!["shop.example.com"]);
        assert!(st.store.list_records(&com).unwrap().1.iter().all(|r| r.name != "taken.example.com" && r.name != "theirs.example.com"));
        // refused shapes, and a Worker that is not there
        for body in [json!([{ "hostname": "shop.example.com", "previews_enabled": true }]), json!([{ "hostname": "shop.example.com", "enabled": false }]), json!({}), json!([{ "hostname": "x.example.org" }])] {
            let (sc, _) = call(&mut app, "POST", &format!("{acct}/scripts/compat-worker/domains/changeset"), body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}");
        }
        let (sc, b) = call(&mut app, "POST", &format!("{acct}/scripts/missing/domains/changeset"), b"[]".to_vec()).await;
        assert_eq!((sc, json_of(&b)["errors"][0]["code"].clone()), (StatusCode::NOT_FOUND, json!(10007)));
        // the plain routes call still says where custom domains go
        let (sc, b) = call(&mut app, "PUT", &format!("{acct}/scripts/compat-worker/routes"), json!([{ "pattern": "shop.example.com", "custom_domain": true }]).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        assert!(json_of(&b)["errors"][0]["message"].as_str().unwrap().contains("domains/records"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_panels_file_upload_takes_a_bundle_of_about_a_mebibyte_and_refuses_more_than_the_limits() {
        let dir = std::env::temp_dir().join(format!("fucf-api-big-{}", uuid::Uuid::new_v4().simple()));
        let mut app = router(make_test_state(&dir, crate::sync::NodeRole::Peer));
        let boundary = "----fucf-panel-upload-7";
        let ct = format!("multipart/form-data; boundary={boundary}");
        // an esbuild-like bundle: many small functions, then the export
        let mut module = String::new();
        let mut i = 0;
        while module.len() < 1_000_000 {
            module += &format!("function helper_{i}(a, b) {{ const s = \"padding text {i}\"; return a + b + s.length; }}\n");
            i += 1;
        }
        module += "var worker_default = { async fetch() { return new Response(String(helper_0(1, 2))); } };\nexport { worker_default as default };\n";
        // as the panel builds it: metadata, then the file
        let form = |module: &str| {
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"; filename=\"blob\"\r\nContent-Type: application/json\r\n\r\n{{\"main_module\":\"index.js\",\"bindings\":[]}}\r\n\
                 --{boundary}\r\nContent-Disposition: form-data; name=\"index.js\"; filename=\"index.js\"\r\nContent-Type: application/javascript+module\r\n\r\n{module}\r\n--{boundary}--\r\n"
            )
            .into_bytes()
        };
        let headers = vec![("authorization", "Bearer test-token"), ("content-type", ct.as_str())];
        let body = form(&module);
        assert!(body.len() > 1_000_000 && module.len() <= 1 << 20);
        let (sc, _, b) = call_raw(&mut app, "PUT", "/client/v4/workers/scripts/big", headers.clone(), body).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b[..b.len().min(400)]));
        let (sc, b) = call(&mut app, "GET", "/client/v4/workers/scripts/big", vec![]).await;
        assert_eq!((sc, b.len()), (StatusCode::OK, module.len()));
        // a script over the store's 1 MiB is refused as it is anywhere else
        let (sc, _, b) = call_raw(&mut app, "PUT", "/client/v4/workers/scripts/big", headers.clone(), form(&"x".repeat((1 << 20) + 1))).await;
        assert_eq!((sc, serde_json::from_slice::<Value>(&b).unwrap()["errors"][0]["message"].clone()), (StatusCode::BAD_REQUEST, json!("script exceeds 1 MiB")));
        // a body over the upload limit: refused before it is read
        let over = "x".repeat(crate::workers::upload::MAX_UPLOAD);
        let (sc, _, _) = call_raw(&mut app, "PUT", "/client/v4/workers/scripts/big", headers, form(&over)).await;
        assert_eq!(sc, StatusCode::PAYLOAD_TOO_LARGE);
        let (_, b) = call(&mut app, "GET", "/client/v4/workers/scripts/big", vec![]).await;
        assert_eq!(b.len(), module.len(), "the stored script is as it was");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_trailing_slash_on_an_api_path_is_the_same_path_and_still_only_its_owners() {
        let dir = std::env::temp_dir().join(format!("fucf-api-slash-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let zone = st.store.create_zone("example.com").unwrap().id;
        st.store.create_zone("example.net").unwrap();

        let (sc, b) = call(&mut app, "GET", "/client/v4/zones/?name=example.com", vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"].as_array().unwrap().len(), 1, "the query is kept");
        let (_, plain) = call(&mut app, "GET", "/client/v4/zones", vec![]).await;
        let (_, slashed) = call(&mut app, "GET", "/client/v4/zones/", vec![]).await;
        assert_eq!(json_of(&plain)["result"], json_of(&slashed)["result"]);
        for path in [
            format!("/client/v4/zones/{zone}/"),
            format!("/client/v4/zones/{zone}/dns_records/"),
            format!("/client/v4/zones/{zone}/workers/routes//"),
            format!("/client/v4/accounts/{}/workers/scripts/", crate::tokens::account_id()),
            "/client/v4/user/tokens/".to_string(),
            "/client/v4/kv/namespaces/".to_string(),
            "/client/v4/nodes/".to_string(),
        ] {
            let (sc, b) = call(&mut app, "GET", &path, vec![]).await;
            assert_eq!(sc, StatusCode::OK, "{path}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, b) = call(&mut app, "POST", "/client/v4/zones/", json!({ "name": "example.org" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        // nothing else is made of it: the bare prefix, a KV key ending in a slash, a path that is not there
        for path in ["/client/v4/", "/client/v4//", "/client/v4/no/such/path/"] {
            let (sc, _) = call(&mut app, "GET", path, vec![]).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{path}");
        }
        let (_, b) = call(&mut app, "POST", "/client/v4/kv/namespaces", br#"{"title":"t"}"#.to_vec()).await;
        let ns = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        let (sc, _) = call(&mut app, "PUT", &format!("/client/v4/kv/namespaces/{ns}/values/dir/"), b"v".to_vec()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "not the key 'dir'");
        let (sc, _) = call(&mut app, "GET", &format!("/client/v4/kv/namespaces/{ns}/values/dir"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // another user's zone is refused with the slash as without it
        let alice = signed_in_editor(&st, &mut app, "alice").await;
        let as_alice = || vec![("authorization", alice.as_str()), ("content-type", "application/json")];
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/zones/", as_alice(), json!({ "name": "alice.test" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let mine = json_of(&b)["result"]["id"].as_str().unwrap().to_string();
        for path in [format!("/zones/{zone}/"), format!("/zones/{zone}/dns_records/"), format!("/zones/{zone}/settings/")] {
            let (sc, _, b) = call_raw(&mut app, "GET", &format!("/client/v4{path}"), as_alice(), vec![]).await;
            assert_eq!((sc, json_of(&b)["errors"][0]["code"].clone()), (StatusCode::NOT_FOUND, json!(1001)), "{path}");
        }
        let (sc, _, _) = call_raw(&mut app, "PATCH", &format!("/client/v4/zones/{zone}/"), as_alice(), json!({ "paused": true }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        assert!(!st.store.get_zone(&zone).unwrap().paused);
        let (_, _, b) = call_raw(&mut app, "GET", "/client/v4/zones/", as_alice(), vec![]).await;
        assert_eq!(json_of(&b)["result"].as_array().unwrap().iter().map(|z| z["id"].clone()).collect::<Vec<_>>(), vec![json!(mine)]);
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("/client/v4/zones/{mine}/"), as_alice(), vec![]).await;
        assert_eq!(sc, StatusCode::OK);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// What a Worker answers for `host` and `path_and_query`, found as the
    /// edge finds it (the host's custom domain, else a route) and run as the
    /// edge runs it: None when no Worker serves the host.
    async fn worker_answer(st: &Arc<ApiState>, method: &str, host: &str, path_and_query: &str, headers: &[(&str, &str)], body: &str) -> Option<(u16, String)> {
        let snap = st.store.snapshot();
        let (path, query) = path_and_query.split_once('?').unwrap_or((path_and_query, ""));
        let name = snap.edge_zone(host)?.worker_for(host, path)?.to_string();
        let script = snap.workers.get(&name)?.clone();
        let info = crate::expr::ReqInfo {
            method: method.into(),
            host: host.into(),
            path: path.into(),
            query: query.into(),
            ssl: true,
            headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            ..Default::default()
        };
        let resp = crate::workers::run(st.edge.clone(), snap.clone(), script, info, Bytes::from(body.to_string())).await.ok()?;
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        Some((status, String::from_utf8_lossy(&bytes).into_owned()))
    }

    #[tokio::test]
    async fn the_apps_sign_in_policies_are_read_and_changed_through_the_fleets_api_and_no_visitor_can_ask_as_fucf() {
        let dir = std::env::temp_dir().join(format!("fucf-api-authpol-{}", uuid::Uuid::new_v4().simple()));
        let mut st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        Arc::get_mut(&mut st).expect("no other handle yet").panel_host = Some("panel.example.com".into());
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        st.store.create_zone("example.com").unwrap();
        let (sc, _) = call(&mut app, "GET", "/client/v4/auth_service/clients", vec![]).await;
        assert_eq!(sc, StatusCode::CONFLICT, "the provider is off");
        // the key's variable is fucf's alone
        let (sc, _) = call(&mut app, "PUT", "/client/v4/auth_service", json!({ "enabled": true, "host": "auth.example.com", "vars": { "FUCF_INTERNAL_KEY": "x".repeat(40) } }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, b) = call(&mut app, "PUT", "/client/v4/auth_service", json!({ "enabled": true, "host": "auth.example.com" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));

        let (sc, b) = call(&mut app, "GET", "/client/v4/auth_service/clients", vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let clients = json_of(&b)["result"].clone();
        let dash = clients.as_array().unwrap().iter().find(|c| c["client_id"] == "dashboard-fucloudflare").cloned().expect("the panel's app");
        assert_eq!((dash["allow_all"].clone(), dash["mfa_policy"].clone(), dash["allow_url_auth"].clone()), (json!(true), json!("off"), json!(false)));
        assert!(dash.get("client_secret_hash").is_none(), "no secret of the app is answered");

        let policy = "/client/v4/auth_service/clients/dashboard-fucloudflare/policy";
        for bad in [json!({ "allow_all": false, "allow_list": [] }), json!({ "mfa_policy": "sometimes" }), json!({ "action": "role" }), json!({ "login_methods": ["telepathy"] })] {
            let (sc, b) = call(&mut app, "PATCH", policy, bad.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, b) = call(&mut app, "PATCH", policy, json!({ "allow_all": false, "allow_list": ["bob"], "mfa_policy": "required", "allow_url_auth": "Bearer s3cret" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v = json_of(&b);
        assert_eq!((v["result"]["allow_list"].clone(), v["result"]["mfa_policy"].clone(), v["result"]["allow_url_auth"].clone()), (json!(["bob"]), json!("required"), json!(true)));
        assert!(!String::from_utf8_lossy(&b).contains("s3cret"), "the list's Authorization is never answered");
        // the consent screen of an app, on and off
        let (sc, b) = call(&mut app, "PATCH", policy, json!({ "trusted": false }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["trusted"], json!(false));
        let (sc, b) = call(&mut app, "PATCH", policy, json!({ "trusted": true }).to_string().into_bytes()).await;
        assert_eq!((sc, json_of(&b)["result"]["trusted"].clone()), (StatusCode::OK, json!(true)));
        let (sc, _) = call(&mut app, "PATCH", "/client/v4/auth_service/clients/nope/policy", json!({ "allow_all": true }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // an app registered through the fleet's API: confidential by default, its secret answered once
        let apps = "/client/v4/auth_service/clients";
        for bad in [json!({ "redirect_uris": ["https://app.example.com/cb"] }), json!({ "name": "A" }), json!({ "name": "A", "redirect_uris": ["http://app.example.com/cb"] }), json!({ "name": "A", "redirect_uris": ["https://app.example.com/cb"], "action": "role" })] {
            let (sc, b) = call(&mut app, "POST", apps, bad.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, b) = call(&mut app, "POST", apps, json!({ "name": "Komari", "redirect_uris": ["https://tanzhen.example.com/api/oauth_callback"] }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let made = json_of(&b)["result"].clone();
        let (id, secret) = (made["client_id"].as_str().unwrap().to_string(), made["client_secret"].as_str().unwrap().to_string());
        assert!(id.starts_with("app_") && secret.starts_with("sec_"), "{made}");
        assert_eq!((made["name"].clone(), made["redirect_uris"].clone()), (json!("Komari"), json!(["https://tanzhen.example.com/api/oauth_callback"])));
        let (_, b) = call(&mut app, "GET", apps, vec![]).await;
        assert!(json_of(&b)["result"].as_array().unwrap().iter().any(|c| c["client_id"] == id.as_str()));
        assert!(!String::from_utf8_lossy(&b).contains(&secret), "listed without its secret");

        // its redirect URIs, changed later: the whole list, under the rules of a new app
        let one = format!("{apps}/{id}");
        for bad in [json!({}), json!({ "redirect_uris": [] }), json!({ "redirect_uris": "https://a.example.com/cb" }), json!({ "redirect_uris": ["http://a.example.com/cb"] }), json!({ "redirect_uris": (0..11).map(|i| format!("https://a.example.com/{i}")).collect::<Vec<_>>() }), json!({ "redirect_uris": ["https://a.example.com/cb"], "allow_all": true })] {
            let (sc, b) = call(&mut app, "PATCH", &one, bad.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, b) = call(&mut app, "PATCH", &one, json!({ "redirect_uris": ["https://probe.example.com/api/oauth_callback"] }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let v = json_of(&b)["result"].clone();
        assert_eq!((v["client_id"].clone(), v["name"].clone(), v["redirect_uris"].clone()), (json!(id), json!("Komari"), json!(["https://probe.example.com/api/oauth_callback"])));
        let (sc, _) = call(&mut app, "PATCH", &format!("{apps}/nope"), json!({ "redirect_uris": ["https://a.example.com/cb"] }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        // the panel signs in with its own: more may come, none may go
        let own = dash["redirect_uris"].as_array().unwrap().clone();
        assert!(!own.is_empty(), "{dash}");
        let (sc, b) = call(&mut app, "PATCH", &format!("{apps}/dashboard-fucloudflare"), json!({ "redirect_uris": ["https://elsewhere.example.com/cb"] }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        let more: Vec<Value> = own.iter().cloned().chain([json!("https://panel2.example.com/client/v4/auth/oauth/callback")]).collect();
        let (sc, b) = call(&mut app, "PATCH", &format!("{apps}/dashboard-fucloudflare"), json!({ "redirect_uris": more }).to_string().into_bytes()).await;
        assert_eq!((sc, json_of(&b)["result"]["redirect_uris"].clone()), (StatusCode::OK, json!(more)));

        let (sc, b) = call(&mut app, "POST", &format!("{apps}/{id}/secret"), vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let fresh = json_of(&b)["result"]["client_secret"].as_str().unwrap().to_string();
        assert!(fresh.starts_with("sec_") && fresh != secret);
        let (sc, _) = call(&mut app, "POST", &format!("{apps}/dashboard-fucloudflare/secret"), vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "the panel's own app keeps the secret fucf holds");
        let (sc, _) = call(&mut app, "POST", &format!("{apps}/nope/secret"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (_, disc) = worker_answer(&st, "GET", "auth.example.com", "/.well-known/openid-configuration", &[], "").await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&disc).unwrap()["grant_types_supported"], json!(["authorization_code", "refresh_token"]));

        // a visitor of the provider's host who presents the header is not fucf
        let (status, body) = worker_answer(&st, "POST", "auth.example.com", "/admin/api", &[("content-type", "application/json"), ("x-fucf-internal", &"0".repeat(64)), ("origin", "https://auth.example.com")], r#"{"action":"clients-list"}"#).await.expect("the provider answers");
        assert_ne!(status, 200, "{body}");
        assert!(!body.contains("dashboard-fucloudflare"), "{body}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_built_in_auth_service_is_turned_on_on_a_host_of_the_fleet_and_never_shows_its_secrets() {
        use crate::workers::auth_service::{SCRIPT_NAME, STORAGE_TITLE};
        let dir = std::env::temp_dir().join(format!("fucf-api-authsvc-{}", uuid::Uuid::new_v4().simple()));
        let mut st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        Arc::get_mut(&mut st).expect("no other handle yet").panel_host = Some("panel.example.com".into());
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let zone = st.store.create_zone("example.com").unwrap().id;
        let records_at = |host: &str| st.store.list_records(&zone).unwrap().1.into_iter().filter(|r| r.name == host).collect::<Vec<_>>();
        let svc = "/client/v4/auth_service";
        let kv_titles = |st: &Arc<ApiState>| st.edge.kv.get().unwrap().list_namespaces().into_iter().map(|n| n.title).collect::<Vec<_>>();
        let d1_names = |st: &Arc<ApiState>| st.edge.d1.get().unwrap().list_databases().into_iter().map(|d| d.name).collect::<Vec<_>>();

        let (sc, b) = call(&mut app, "GET", svc, vec![]).await;
        let v = json_of(&b)["result"].clone();
        assert_eq!((sc, v["enabled"].clone(), v["status"].clone(), v["secrets"].clone()), (StatusCode::OK, json!(false), json!("disabled"), json!([])));

        // refused before anything is made: a host outside the fleet's zones, the panel's own, none, bad bodies
        for body in [
            json!({ "enabled": true, "host": "auth.example.org" }),
            json!({ "enabled": true, "host": "panel.example.com" }),
            json!({ "enabled": true }),
            json!({ "enabled": true, "host": "*.example.com" }),
            json!({ "enabled": true, "host": "auth.example.com", "secrets": { "AUTH_KV": "x" } }),
            json!({ "enabled": true, "host": "auth.example.com", "vars": { "ISSUER": "auth.example.com" } }),
            json!({ "enabled": true, "host": "auth.example.com", "secrets": { "S": "x".repeat(5000) } }),
            json!({ "enabled": "yes", "host": "auth.example.com" }),
            json!({ "host": "auth.example.com", "nope": 1 }),
        ] {
            let (sc, b) = call(&mut app, "PUT", svc, body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}: {}", String::from_utf8_lossy(&b));
            assert!(!String::from_utf8_lossy(&b).contains("xxxxxxxxxx"), "an error never repeats a secret");
        }
        let (sc, _) = call(&mut app, "PUT", svc, b"not json".to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        // records in the way, as for any custom domain
        let (sc, _) = call(&mut app, "POST", &format!("/client/v4/zones/{zone}/dns_records"), json!({ "type": "A", "name": "auth", "content": "192.0.2.5", "proxied": true }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, b) = call(&mut app, "PUT", svc, json!({ "enabled": true, "host": "auth.example.com" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        assert!(json_of(&b)["errors"][0]["message"].as_str().unwrap().contains("override_existing_dns_record"));
        assert!(kv_titles(&st).is_empty() && d1_names(&st).is_empty(), "a refused change makes no storage");
        assert!(st.store.auth_service().is_none());

        // on: storage made, the host bound like a custom domain, secrets by name only
        let on = json!({
            "enabled": true, "host": "Auth.Example.com", "override_existing_dns_record": true,
            "vars": { "GITHUB_CLIENT_ID": "gh-client-id" },
            "secrets": { "GITHUB_CLIENT_SECRET": "test-only-github-secret" },
        });
        let (sc, b) = call(&mut app, "PUT", svc, on.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(!String::from_utf8_lossy(&b).contains("test-only-github-secret"));
        let v = json_of(&b)["result"].clone();
        assert_eq!((v["enabled"].clone(), v["status"].clone(), v["host"].clone()), (json!(true), json!("active"), json!("auth.example.com")));
        assert_eq!((v["issuer"].clone(), v["admin_url"].clone()), (json!("https://auth.example.com"), json!("https://auth.example.com/admin")));
        assert_eq!((v["vars"].clone(), v["secrets"].clone()), (json!({ "GITHUB_CLIENT_ID": "gh-client-id" }), json!(["GITHUB_CLIENT_SECRET"])));
        assert_eq!(v["panel_origin"], json!("https://panel.example.com"));
        assert_eq!(v["domain"]["service"], json!(SCRIPT_NAME));
        let (kv_id, db_id) = (v["kv_namespace_id"].as_str().unwrap().to_string(), v["d1_database_id"].as_str().unwrap().to_string());
        assert_eq!((kv_titles(&st), d1_names(&st)), (vec![STORAGE_TITLE.to_string()], vec![STORAGE_TITLE.to_string()]));
        let rec = records_at("auth.example.com");
        assert_eq!((rec.len(), rec[0].rtype.as_str(), rec[0].content.as_str(), rec[0].proxied), (1, "AAAA", "100::", true));
        // the storage is listed where the owner looks for it, named for what it is
        let (_, b) = call(&mut app, "GET", "/client/v4/kv/namespaces", vec![]).await;
        assert_eq!(json_of(&b)["result"][0]["title"], json!(STORAGE_TITLE));
        let (_, b) = call(&mut app, "GET", "/client/v4/d1/database", vec![]).await;
        assert_eq!(json_of(&b)["result"][0]["name"], json!(STORAGE_TITLE));

        // the edge runs the provider for every path of the host, with its own issuer
        let (code, body) = worker_answer(&st, "GET", "auth.example.com", "/.well-known/openid-configuration", &[], "").await.expect("served");
        assert_eq!(code, 200, "{body}");
        let conf: Value = serde_json::from_str(&body).unwrap();
        assert_eq!((conf["issuer"].clone(), conf["token_endpoint"].clone()), (json!("https://auth.example.com"), json!("https://auth.example.com/token")));
        assert_eq!(worker_answer(&st, "GET", "auth.example.com", "/healthz", &[], "").await.unwrap().0, 200);
        let script = st.store.snapshot().workers.get(SCRIPT_NAME).cloned().unwrap();
        assert_eq!((script.vars["GITHUB_CLIENT_SECRET"].as_str(), script.vars["PANEL_ORIGIN"].as_str()), ("test-only-github-secret", "https://panel.example.com"));
        assert_eq!((script.kv_bindings["AUTH_KV"].as_str(), script.d1_bindings["AUTH_DB"].as_str()), (kv_id.as_str(), db_id.as_str()));

        // secrets: set and cleared one by one, never answered, not both a variable and a secret
        let (sc, b) = call(&mut app, "PUT", svc, json!({ "secrets": { "GOOGLE_CLIENT_SECRET": "test-only-google-secret", "GITHUB_CLIENT_SECRET": null } }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!((json_of(&b)["result"]["secrets"].clone(), json_of(&b)["result"]["vars"].clone()), (json!(["GOOGLE_CLIENT_SECRET"]), json!({ "GITHUB_CLIENT_ID": "gh-client-id" })));
        let (sc, _) = call(&mut app, "PUT", svc, json!({ "vars": { "GOOGLE_CLIENT_SECRET": "x" } }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        assert_eq!(st.store.snapshot().workers[SCRIPT_NAME].vars["GOOGLE_CLIENT_SECRET"], "test-only-google-secret");
        assert!(!st.store.snapshot().workers[SCRIPT_NAME].vars.contains_key("GITHUB_CLIENT_SECRET"));
        for path in [svc.to_string(), "/client/v4/workers/scripts".into(), "/client/v4/workers/domains".into(), format!("/client/v4/accounts/{}/workers/domains", crate::tokens::account_id())] {
            let (sc, b) = call(&mut app, "GET", &path, vec![]).await;
            assert_eq!(sc, StatusCode::OK, "{path}");
            assert!(!String::from_utf8_lossy(&b).contains("test-only-"), "{path} shows a secret");
        }
        // the built-in script is nobody's to read or change as an ordinary Worker
        for (method, path) in [("GET", "/client/v4/workers/scripts/builtin:auth"), ("GET", "/client/v4/workers/scripts/builtin:auth/settings")] {
            let (sc, b) = call(&mut app, method, path, vec![]).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{path}");
            assert!(!String::from_utf8_lossy(&b).contains("test-only-"));
        }
        let (sc, _) = call(&mut app, "PUT", "/client/v4/workers/scripts/builtin:auth", b"export default {}".to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);

        // the reserved storage and the host are kept from the ordinary endpoints
        for (method, path, body) in [
            ("DELETE", format!("/client/v4/kv/namespaces/{kv_id}"), vec![]),
            ("PATCH", format!("/client/v4/kv/namespaces/{kv_id}"), br#"{"title":"mine now"}"#.to_vec()),
            ("DELETE", format!("/client/v4/d1/database/{db_id}"), vec![]),
        ] {
            let (sc, b) = call(&mut app, method, &path, body).await;
            assert_eq!(sc, StatusCode::CONFLICT, "{method} {path}: {}", String::from_utf8_lossy(&b));
        }
        assert_eq!((kv_titles(&st), d1_names(&st)), (vec![STORAGE_TITLE.to_string()], vec![STORAGE_TITLE.to_string()]));
        let domain_id = v["domain"]["id"].as_str().unwrap().to_string();
        let (sc, _) = call(&mut app, "DELETE", &format!("/client/v4/workers/domains/{domain_id}"), vec![]).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        let (sc, _) = call(&mut app, "PUT", "/client/v4/workers/scripts/w1", b"export default { fetch() { return new Response('w1'); } }".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        for (body, status) in [
            (json!({ "hostname": "auth.example.com", "service": "w1", "override_existing_origin": true }), StatusCode::CONFLICT),
            (json!({ "hostname": "other.example.com", "service": SCRIPT_NAME }), StatusCode::BAD_REQUEST),
        ] {
            let (sc, b) = call(&mut app, "PUT", "/client/v4/workers/domains", body.to_string().into_bytes()).await;
            assert_eq!(sc, status, "{body}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, _) = call(&mut app, "PUT", "/client/v4/workers/scripts/w1/domains/records", json!({ "override_scope": true, "override_existing_origin": true, "origins": [{ "hostname": "auth.example.com" }] }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        assert_eq!(st.store.with_data(|d| d.worker_domains.iter().find(|w| w.hostname == "auth.example.com").map(|w| w.service.clone())), Some(SCRIPT_NAME.to_string()));
        let (sc, _) = call(&mut app, "POST", &format!("/client/v4/zones/{zone}/workers/routes"), json!({ "pattern": "x.example.com/*", "script": SCRIPT_NAME }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "no route names the built-in script");

        // nobody but an administrator, signed in, reads or changes it: not an editor, not an API token
        let editor = signed_in_editor(&st, &mut app, "erin").await;
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let Login::Session(session, _) = st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() else { panic!("expected signed in") };
        let as_admin = format!("Bearer {session}");
        let account = json!({ format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" });
        let spec = json!({ "name": "everything", "policies": [{ "effect": "allow", "resources": account, "permission_groups": [{ "name": "Workers Scripts Write" }, { "name": "Workers KV Storage Write" }, { "name": "D1 Write" }] }] });
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", &as_admin), ("content-type", "application/json")], spec.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let token = format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap());
        for bearer in [editor.as_str(), token.as_str()] {
            for (method, path, body) in [
                ("GET", svc.to_string(), String::new()),
                ("PUT", svc.to_string(), json!({ "enabled": false }).to_string()),
                ("POST", format!("{svc}/migrate"), json!({ "from_script": "w1" }).to_string()),
                ("POST", format!("{svc}/rollback"), json!({ "to_script": "w1" }).to_string()),
                ("GET", format!("/client/v4/accounts/{}/auth_service", crate::tokens::account_id()), String::new()),
            ] {
                let (sc, _, b) = call_raw(&mut app, method, &path, vec![("authorization", bearer), ("content-type", "application/json")], body.into_bytes()).await;
                assert!(matches!(sc, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND), "{method} {path}: {sc}");
                assert!(!String::from_utf8_lossy(&b).contains("test-only-"));
            }
        }
        // nor its storage, which holds its live sessions, codes and signing key:
        // not by listing keys, reading values or querying, not with the id encoded
        // (the administrators' storage is not there for an editor; an API token,
        // even an administrator's, is refused it outright)
        let encoded_kv: String = kv_id.bytes().map(|b| format!("%{b:02X}")).collect();
        for (bearer, refused) in [(editor.as_str(), StatusCode::NOT_FOUND), (token.as_str(), StatusCode::FORBIDDEN)] {
            for (method, path, body) in [
                ("GET", format!("/client/v4/kv/namespaces/{kv_id}"), String::new()),
                ("GET", format!("/client/v4/kv/namespaces/{kv_id}/keys"), String::new()),
                ("GET", format!("/client/v4/kv/namespaces/{encoded_kv}/keys?prefix=session:"), String::new()),
                ("GET", format!("/client/v4/kv/namespaces/{kv_id}/values/jwks:signing_key:v1"), String::new()),
                ("GET", format!("/client/v4/d1/database/{db_id}"), String::new()),
                ("POST", format!("/client/v4/d1/database/{db_id}/query"), json!({ "sql": "SELECT 1" }).to_string()),
            ] {
                let (sc, _, _) = call_raw(&mut app, method, &path, vec![("authorization", bearer), ("content-type", "application/json")], body.into_bytes()).await;
                assert_eq!(sc, refused, "{method} {path}");
            }
        }
        // nor by way of a Worker bound to it, whoever's it is and whoever asks
        let (sc, _) = call(&mut app, "PUT", "/client/v4/workers/scripts/peek", b"export default { async fetch() { return new Response('x') } }".to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        for body in [json!({ "kv_bindings": { "KV": kv_id } }), json!({ "d1_bindings": { "DB": db_id } })] {
            for bearer in [&as_admin, &token] {
                let h = vec![("authorization", bearer.as_str()), ("content-type", "application/json")];
                let (sc, _, b) = call_raw(&mut app, "PATCH", "/client/v4/workers/scripts/peek/settings", h, body.to_string().into_bytes()).await;
                assert_eq!(sc, StatusCode::FORBIDDEN, "{body}: {}", String::from_utf8_lossy(&b));
            }
        }
        // (a binding from before it was the service's own reaches nothing either)
        st.store
            .set_worker_settings_for_test("peek", [("KV".to_string(), kv_id.clone())].into(), [("DB".to_string(), db_id.clone())].into())
            .await;
        let peek = st.store.get_worker("peek").unwrap();
        assert!(crate::workers::reach_for_test(&st.edge, &peek).is_empty());
        assert_eq!(crate::workers::reach_for_test(&st.edge, &st.store.with_data(crate::workers::auth_service::builtin_script).unwrap()).len(), 2);
        let h = vec![("authorization", token.as_str())];
        let (sc, _, _) = call_raw(&mut app, "PUT", "/client/v4/workers/scripts/peek", h, b"export default {}".to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "a token does not change what runs next to it");
        // an editor's list holds none of it; the administrator still reads it
        let (sc, _, b) = call_raw(&mut app, "GET", "/client/v4/kv/namespaces", vec![("authorization", &editor)], vec![]).await;
        assert_eq!((sc, json_of(&b)["result"].clone()), (StatusCode::OK, json!([])));
        let (sc, _, _) = call_raw(&mut app, "GET", &format!("/client/v4/kv/namespaces/{kv_id}/keys"), vec![("authorization", &as_admin)], vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, b) = call_raw(&mut app, "GET", svc, vec![("authorization", &as_admin)], vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["secrets"].clone()), (StatusCode::OK, json!(["GOOGLE_CLIENT_SECRET"])));
        assert!(st.store.auth_service().unwrap().enabled, "nothing changed");

        // a new host: the old one's record goes, the new one is served with its own issuer
        let (sc, b) = call(&mut app, "PUT", svc, json!({ "host": "id.example.com" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(records_at("auth.example.com").is_empty());
        assert_eq!(records_at("id.example.com").len(), 1);
        assert!(worker_answer(&st, "GET", "auth.example.com", "/healthz", &[], "").await.is_none());
        let (_, body) = worker_answer(&st, "GET", "id.example.com", "/.well-known/openid-configuration", &[], "").await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["issuer"], json!("https://id.example.com"));

        // off: the host is served by it no more, its record goes, its settings and storage stay
        let (sc, b) = call(&mut app, "PUT", svc, json!({ "enabled": false }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!((json_of(&b)["result"]["status"].clone(), json_of(&b)["result"]["domain"].clone()), (json!("disabled"), Value::Null));
        assert!(records_at("id.example.com").is_empty());
        assert!(worker_answer(&st, "GET", "id.example.com", "/healthz", &[], "").await.is_none());
        assert!(!st.store.snapshot().workers.contains_key(SCRIPT_NAME));
        let (sc, _) = call(&mut app, "DELETE", &format!("/client/v4/kv/namespaces/{kv_id}"), vec![]).await;
        assert_eq!(sc, StatusCode::CONFLICT, "still reserved while the settings exist");
        // and on again with the same storage
        let (sc, b) = call(&mut app, "PUT", svc, json!({ "enabled": true }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!((json_of(&b)["result"]["kv_namespace_id"].clone(), json_of(&b)["result"]["d1_database_id"].clone()), (json!(kv_id), json!(db_id)));
        assert_eq!(kv_titles(&st).len(), 1);
        assert!(worker_answer(&st, "GET", "id.example.com", "/healthz", &[], "").await.is_some());

        // an accelerate node changes nothing
        let dir_acc = std::env::temp_dir().join(format!("fucf-api-authsvc-acc-{}", uuid::Uuid::new_v4().simple()));
        let mut acc = router(make_test_state(&dir_acc, crate::sync::NodeRole::Accelerate));
        for (path, body) in [(svc.to_string(), json!({ "enabled": false })), (format!("{svc}/migrate"), json!({ "from_script": "w1", "dry_run": false })), (format!("{svc}/rollback"), json!({}))] {
            let (sc, _) = call(&mut acc, if path == svc { "PUT" } else { "POST" }, &path, body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::CONFLICT, "{path}");
        }

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir_acc);
    }

    #[tokio::test]
    async fn the_provider_deployed_as_a_worker_is_migrated_into_the_built_in_one_and_rolled_back() {
        use crate::workers::auth_service::SCRIPT_NAME;
        let dir = std::env::temp_dir().join(format!("fucf-api-authmig-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let zone = st.store.create_zone("example.com").unwrap().id;
        let records_at = |host: &str| st.store.list_records(&zone).unwrap().1.into_iter().filter(|r| r.name == host).collect::<Vec<_>>();
        let domain_of = |host: &str| st.store.with_data(|d| d.worker_domains.iter().find(|w| w.hostname == host).map(|w| (w.meta.id.clone(), w.service.clone())));
        let migrate = "/client/v4/auth_service/migrate";
        let (kv, d1) = (st.edge.kv.get().unwrap().clone(), st.edge.d1.get().unwrap().clone());

        // the provider as it runs today: a Worker with its KV namespace, its database, its variables and its host
        let old_kv = kv.create_namespace("auth-kv").unwrap().id;
        let old_db = d1.create_database("auth-db").unwrap().id;
        let later = crate::sync::clock::unix_ms() / 1000 + 3600;
        kv.put(&old_kv, "session:abc", br#"{"user_id":"u1"}"#, Some(later), None, Some(json!({ "ua": "test" }))).unwrap();
        kv.put(&old_kv, "signing_key", b"k", None, None, None).unwrap();
        kv.put(&old_kv, "expired", b"x", Some(1), None, None).unwrap();
        // (the clients table as the provider makes it, since the provider reads it once it runs on the copy)
        d1.exec(&old_db, &format!("CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE); {}
            INSERT INTO users VALUES ('u1', 'a@example.com'), ('u2', 'b@example.com');
            INSERT INTO oauth_clients (client_id, name, redirect_uris, created_at) VALUES ('panel', 'Panel', '[]', 0);", crate::workers::auth_service::CLIENTS_DDL)).unwrap();
        let old_js = b"export default { fetch() { return new Response('old provider'); } }".to_vec();
        let settings = json!({
            "vars": { "ISSUER": "https://auth.example.com", "GITHUB_CLIENT_ID": "gh-client-id", "GITHUB_CLIENT_SECRET": "test-only-old-secret" },
            "kv_bindings": { "AUTH_KV": old_kv }, "d1_bindings": { "AUTH_DB": old_db },
        });
        for (name, settings) in [("auth-old", settings.clone()), ("bare", json!({ "kv_bindings": { "AUTH_KV": old_kv } })), ("empty", json!({}))] {
            let (sc, _) = call(&mut app, "PUT", &format!("/client/v4/workers/scripts/{name}"), old_js.clone()).await;
            assert_eq!(sc, StatusCode::OK);
            let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/workers/scripts/{name}/settings"), settings.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK);
        }
        let (sc, b) = call(&mut app, "PUT", "/client/v4/workers/domains", json!({ "hostname": "auth.example.com", "service": "auth-old" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let (domain_id, _) = domain_of("auth.example.com").unwrap();
        let record_id = records_at("auth.example.com")[0].id.clone();
        assert_eq!(worker_answer(&st, "GET", "auth.example.com", "/", &[], "").await.unwrap().1, "old provider");

        // what is missing is named, and nothing is done
        for (body, needle) in [
            (json!({ "from_script": "bare", "dry_run": false }), "AUTH_DB (a D1 database binding)"),
            (json!({ "from_script": "empty" }), "AUTH_KV (a KV namespace binding) and AUTH_DB"),
            (json!({ "from_script": "nope" }), "no Worker script 'nope'"),
            (json!({ "from_script": "auth-old", "host": "other.example.com" }), "does not serve 'other.example.com'"),
            (json!({}), "from_script"),
            (json!({ "from_script": "auth-old", "dry_run": "no" }), "dry_run"),
        ] {
            let (sc, b) = call(&mut app, "POST", migrate, body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{body}");
            let msg = json_of(&b)["errors"][0]["message"].as_str().unwrap().to_string();
            assert!(msg.contains(needle), "{body}: {msg}");
        }
        let (sc, b) = call(&mut app, "POST", migrate, json!({ "from_script": "empty", "move_host": false }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(&b));

        // a dry run (the default) says what would happen, names secrets only by name, and changes nothing
        let (sc, b) = call(&mut app, "POST", migrate, json!({ "from_script": "auth-old" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(!String::from_utf8_lossy(&b).contains("test-only-old-secret"));
        let plan = json_of(&b)["result"].clone();
        assert_eq!(plan["dry_run"], json!(true));
        assert_eq!(plan["bindings"], json!({ "AUTH_KV": old_kv, "AUTH_DB": old_db }));
        assert_eq!(plan["kv"]["keys"], json!(2), "the expired entry is not copied");
        assert_eq!(plan["d1"], json!({ "tables": [{ "name": "users", "rows": 2 }, { "name": "oauth_clients", "rows": 1 }], "rows": 3 }));
        assert_eq!((plan["vars"].clone(), plan["secrets"].clone()), (json!(["GITHUB_CLIENT_ID", "ISSUER"]), json!(["GITHUB_CLIENT_SECRET"])));
        assert_eq!(plan["host"], json!({ "hostname": "auth.example.com", "served_by": "custom_domain", "routes_removed": [] }));
        assert_eq!(plan["blocked_by"], json!([]));
        assert!(st.store.auth_service().is_none());
        assert_eq!(domain_of("auth.example.com").unwrap().1, "auth-old");
        assert_eq!(kv.list_namespaces().len(), 1, "no storage made by a dry run");
        assert_eq!(d1.list_databases().len(), 1);

        // the run: data copied, variables split, the host re-pointed in place
        let (sc, b) = call(&mut app, "POST", migrate, json!({ "from_script": "auth-old", "dry_run": false }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(!String::from_utf8_lossy(&b).contains("test-only-old-secret"));
        let done = json_of(&b)["result"].clone();
        assert_eq!((done["dry_run"].clone(), done["service"]["status"].clone()), (json!(false), json!("active")));
        assert_eq!(domain_of("auth.example.com").unwrap(), (domain_id.clone(), SCRIPT_NAME.to_string()), "the same custom domain, re-pointed");
        assert_eq!(records_at("auth.example.com").iter().map(|r| r.id.clone()).collect::<Vec<_>>(), vec![record_id.clone()], "its record never went");
        let s = st.store.auth_service().unwrap();
        assert!(s.enabled && s.host == "auth.example.com" && s.migrated_from == "auth-old");
        assert_eq!(s.vars, std::collections::BTreeMap::from([("GITHUB_CLIENT_ID".to_string(), "gh-client-id".to_string()), ("ISSUER".to_string(), "https://auth.example.com".to_string())]));
        assert_eq!(s.secrets, std::collections::BTreeMap::from([("GITHUB_CLIENT_SECRET".to_string(), "test-only-old-secret".to_string())]));
        assert_eq!(kv.get_with_metadata(&s.kv_namespace_id, "session:abc").unwrap().unwrap(), (Bytes::from_static(br#"{"user_id":"u1"}"#), Some(json!({ "ua": "test" }))));
        let listed = kv.list(&s.kv_namespace_id, Some("session:"), None, None).unwrap();
        assert_eq!(listed["keys"][0]["expiration"], json!(later));
        assert_eq!(kv.live_count(&s.kv_namespace_id).unwrap(), 2);
        assert_eq!(d1.table_counts(&s.d1_database_id).unwrap(), vec![("users".to_string(), 2), ("oauth_clients".to_string(), 1)]);
        let emails = d1.query(&s.d1_database_id, "SELECT email FROM users ORDER BY id", vec![], true, false, None).unwrap();
        assert_eq!(emails, json!([["a@example.com"], ["b@example.com"]]));
        // the old Worker and its storage are as they were
        assert!(st.store.get_worker("auth-old").is_ok());
        assert_eq!(kv.live_count(&old_kv).unwrap(), 2);
        assert_eq!(d1.table_counts(&old_db).unwrap(), vec![("users".to_string(), 2), ("oauth_clients".to_string(), 1)]);
        // the edge now runs the built-in provider there, on the copied data
        let (code, body) = worker_answer(&st, "GET", "auth.example.com", "/.well-known/openid-configuration", &[], "").await.unwrap();
        assert_eq!(code, 200, "{body}");
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["issuer"], json!("https://auth.example.com"));
        // what it was copied from holds the same signing key: no API token reads it, in any way
        for id in [&old_kv, &old_db, &s.kv_namespace_id, &s.d1_database_id] {
            assert!(st.store.with_data(|d| crate::workers::auth_service::is_private(d, id)), "{id}");
        }
        assert!(st.store.with_data(|d| crate::workers::auth_service::reads_private(d, "auth-old") && !crate::workers::auth_service::reads_private(d, "empty")));
        st.accounts.create_user("ops@example.com", Role::Admin, Some("strong-pass-123"), "ops@example.com", &Client::default()).unwrap();
        let Login::Session(session, _) = st.accounts.login("ops@example.com", "strong-pass-123", &Client::default()).unwrap() else { panic!("signed in") };
        let ops = st.accounts.session(&session).unwrap();
        let spec = json!({ "name": "deploy", "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" }, "permission_groups": [{ "name": "Workers Scripts Write" }, { "name": "Workers KV Storage Write" }, { "name": "D1 Write" }] }] });
        let (_, token) = st.accounts.create_token(&ops, serde_json::from_value(spec).unwrap(), &Client::default()).unwrap();
        let bearer = format!("Bearer {token}");
        for (method, path, body, want) in [
            ("GET", format!("/client/v4/kv/namespaces/{old_kv}/values/signing_key"), String::new(), StatusCode::FORBIDDEN),
            ("PUT", "/client/v4/workers/scripts/auth-old".to_string(), "export default {}".to_string(), StatusCode::FORBIDDEN),
            ("PATCH", "/client/v4/workers/scripts/empty/settings".to_string(), json!({ "kv_bindings": { "K": old_kv } }).to_string(), StatusCode::FORBIDDEN),
            ("PUT", "/client/v4/workers/scripts/empty".to_string(), String::from_utf8(old_js.clone()).unwrap(), StatusCode::OK),
        ] {
            let (sc, _, b) = call_raw(&mut app, method, &path, vec![("authorization", bearer.as_str())], body.into_bytes()).await;
            assert_eq!(sc, want, "{method} {path}: {}", String::from_utf8_lossy(&b));
        }
        assert_eq!(d1.table_counts(&s.d1_database_id).unwrap().iter().find(|(t, _)| t == "users").unwrap().1, 2, "the provider's own schema check kept the rows");

        // again: the built-in storage holds data now, so only with overwrite
        kv.put(&old_kv, "late", b"login during the move", None, None, None).unwrap();
        let again = json!({ "from_script": "auth-old", "move_host": false, "dry_run": false });
        let (sc, b) = call(&mut app, "POST", migrate, again.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        assert!(json_of(&b)["errors"][0]["message"].as_str().unwrap().contains("overwrite"));
        let (_, b) = call(&mut app, "POST", migrate, json!({ "from_script": "auth-old", "move_host": false }).to_string().into_bytes()).await;
        assert!(json_of(&b)["result"]["blocked_by"][0].as_str().unwrap().contains("overwrite"));
        assert_eq!(kv.live_count(&s.kv_namespace_id).unwrap(), 2, "nothing copied");
        let (sc, b) = call(&mut app, "POST", migrate, json!({ "from_script": "auth-old", "move_host": false, "dry_run": false, "overwrite": true }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(kv.live_count(&s.kv_namespace_id).unwrap(), 3);
        assert_eq!(domain_of("auth.example.com").unwrap().1, SCRIPT_NAME);

        // rollback: the host back to the old Worker in one change, the built-in provider off, its storage kept
        let (sc, b) = call(&mut app, "POST", "/client/v4/auth_service/rollback", vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!((json_of(&b)["result"]["enabled"].clone(), json_of(&b)["result"]["status"].clone()), (json!(false), json!("disabled")));
        assert_eq!(domain_of("auth.example.com").unwrap(), (domain_id.clone(), "auth-old".to_string()));
        assert_eq!(records_at("auth.example.com")[0].id, record_id);
        assert_eq!(worker_answer(&st, "GET", "auth.example.com", "/", &[], "").await.unwrap().1, "old provider");
        assert_eq!(kv.live_count(&s.kv_namespace_id).unwrap(), 3);
        for (body, status) in [(json!({ "to_script": "nope" }), StatusCode::BAD_REQUEST), (json!({ "to_script": 7 }), StatusCode::BAD_REQUEST), (json!({ "x": 1 }), StatusCode::BAD_REQUEST)] {
            let (sc, _) = call(&mut app, "POST", "/client/v4/auth_service/rollback", body.to_string().into_bytes()).await;
            assert_eq!(sc, status, "{body}");
        }

        // a provider served through a route: its records are in the way until overridden, the route goes with the move
        let (sc, _) = call(&mut app, "POST", &format!("/client/v4/zones/{zone}/dns_records"), json!({ "type": "A", "name": "id", "content": "192.0.2.7", "proxied": true }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app, "PUT", "/client/v4/workers/scripts/auth-routed", old_js.clone()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app, "PATCH", "/client/v4/workers/scripts/auth-routed/settings", settings.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, b) = call(&mut app, "POST", &format!("/client/v4/zones/{zone}/workers/routes"), json!({ "pattern": "id.example.com/*", "script": "auth-routed" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let routed = json!({ "from_script": "auth-routed", "overwrite": true });
        let (_, b) = call(&mut app, "POST", migrate, routed.to_string().into_bytes()).await;
        let plan = json_of(&b)["result"].clone();
        assert_eq!(plan["host"], json!({ "hostname": "id.example.com", "served_by": "route", "routes_removed": ["id.example.com/*"] }));
        assert!(plan["blocked_by"].as_array().unwrap().iter().any(|m| m.as_str().unwrap().contains("override_existing_dns_record")), "{plan}");
        let (sc, _) = call(&mut app, "POST", migrate, json!({ "from_script": "auth-routed", "overwrite": true, "dry_run": false }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        assert_eq!(records_at("id.example.com")[0].content, "192.0.2.7", "nothing changed");
        let (sc, b) = call(&mut app, "POST", migrate, json!({ "from_script": "auth-routed", "overwrite": true, "dry_run": false, "override_existing_dns_record": true }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(domain_of("id.example.com").unwrap().1, SCRIPT_NAME);
        assert_eq!(domain_of("auth.example.com").unwrap().1, "auth-old", "the other host stays the old Worker's");
        assert!(st.store.with_data(|d| d.worker_routes.iter().all(|r| r.pattern != "id.example.com/*")));
        let rec = records_at("id.example.com");
        assert_eq!((rec.len(), rec[0].content.as_str()), (1, "100::"));
        assert_eq!(st.store.auth_service().unwrap().migrated_from, "auth-routed");
        // and back: the host becomes the old Worker's custom domain
        let (sc, _) = call(&mut app, "POST", "/client/v4/auth_service/rollback", json!({ "to_script": "auth-routed" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(domain_of("id.example.com").unwrap().1, "auth-routed");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn access_is_pointed_at_the_built_in_provider_in_one_call() {
        let dir = std::env::temp_dir().join(format!("fucf-api-accbuiltin-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let d1 = st.edge.d1.get().unwrap().clone();
        st.store.create_zone("example.com").unwrap();
        let path = "/client/v4/access/settings/builtin";
        let (sc, b) = call(&mut app, "POST", path, vec![]).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "the provider is not on yet: {}", String::from_utf8_lossy(&b));
        assert!(st.store.access_settings().is_none());
        let (sc, b) = call(&mut app, "PUT", "/client/v4/auth_service", json!({ "enabled": true, "host": "auth.example.com" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let db = st.store.auth_service().unwrap().d1_database_id;
        for bad_body in [json!({ "team_host": "not a host" }), json!({ "team_host": "x" }), json!({ "other": 1 })] {
            let (sc, _) = call(&mut app, "POST", path, bad_body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad_body}");
        }
        let clients = |d1: &crate::workers::db::D1Store| d1.query(&db, "SELECT COUNT(*) AS n FROM oauth_clients", vec![], false, false, Some("")).map(|r| r["n"].clone()).unwrap_or(json!(0));
        assert_eq!(clients(&d1), json!(0), "a refused call makes no client");

        let (sc, b) = call(&mut app, "POST", path, vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let r = serde_json::from_slice::<Value>(&b).unwrap()["result"].clone();
        assert_eq!((r["issuer"].clone(), r["client_id"].clone(), r["has_client_secret"].clone()), (json!("https://auth.example.com"), json!("fucf-access"), json!(true)));
        assert!(!String::from_utf8_lossy(&b).contains("sec_"), "the secret is never shown");
        let saved = st.store.access_settings().unwrap();
        assert!(saved.client_secret.starts_with("sec_"));
        let row = d1.query(&db, "SELECT * FROM oauth_clients WHERE client_id = 'fucf-access'", vec![], false, false, Some("")).unwrap();
        assert_eq!(row["client_secret_hash"], json!(crate::workers::auth_service::secret_hash(&saved.client_secret)));
        assert_eq!(serde_json::from_str::<Vec<String>>(row["redirect_uris"].as_str().unwrap()).unwrap(), vec!["https://auth.example.com/cdn-cgi/access/callback".to_string()]);
        assert!(st.store.access_keys().is_some_and(|k| !k.keys.is_empty()), "a signing key comes with the settings");

        // another team host: its callback is added, the secret kept
        let (sc, b) = call(&mut app, "POST", path, json!({ "team_host": "ID.example.com." }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let again = st.store.access_settings().unwrap();
        assert_eq!((again.team_host.as_str(), again.client_secret.as_str()), ("id.example.com", saved.client_secret.as_str()));
        let row = d1.query(&db, "SELECT redirect_uris FROM oauth_clients WHERE client_id = 'fucf-access'", vec![], false, false, Some("")).unwrap();
        assert!(row["redirect_uris"].as_str().unwrap().contains("https://id.example.com/cdn-cgi/access/callback"));
        assert_eq!(clients(&d1), json!(1));

        // the node reads the provider's discovery from the provider running here, not through
        // its own front door, where the zone's security level could turn it away as an unknown client
        let z = st.store.list_zones().into_iter().find(|z| z.name == "example.com").unwrap().id;
        let (sc, _) = call(&mut app, "PATCH", &format!("/client/v4/zones/{z}/settings/security_level"), br#"{"value": "under_attack"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = call(&mut app, "PUT", &format!("/client/v4/zones/{z}/bot_management"), br#"{"bot_fight_mode": "high"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, b) = call(&mut app, "POST", "/client/v4/access/settings/test", vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let found = serde_json::from_slice::<Value>(&b).unwrap()["result"].clone();
        assert_eq!((found["issuer"].clone(), found["token_endpoint"].clone(), found["jwks_uri"].clone()), (json!("https://auth.example.com"), json!("https://auth.example.com/token"), json!("https://auth.example.com/.well-known/jwks.json")));
        let (status, body) = crate::oauth::send(&st.edge, "https://auth.example.com/token", axum::http::Method::POST, vec![("content-type", "application/x-www-form-urlencoded".into())], Bytes::from_static(b"grant_type=authorization_code&code=nope")).await.ok().unwrap();
        assert_eq!(status, StatusCode::BAD_REQUEST, "the provider itself answers: {}", String::from_utf8_lossy(&body));
        assert!(String::from_utf8_lossy(&body).contains("invalid_"), "{}", String::from_utf8_lossy(&body));

        // settings that lost the secret cannot take the client over
        let (sc, _) = call(&mut app, "PUT", "/client/v4/access/settings", json!({ "issuer": "https://idp.example.org", "client_id": "other" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, b) = call(&mut app, "POST", path, vec![]).await;
        assert_eq!(sc, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        assert_eq!(st.store.access_settings().unwrap().client_id, "other", "nothing changed");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ensure_client_makes_an_oauth_client_once_whose_secret_the_providers_token_endpoint_accepts() {
        use crate::workers::auth_service::{ensure_client, secret_hash};
        let dir = std::env::temp_dir().join(format!("fucf-api-authcli-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let (kv, d1) = (st.edge.kv.get().unwrap().clone(), st.edge.d1.get().unwrap().clone());
        st.store.create_zone("example.com").unwrap();
        let callback = "https://auth.example.com/cdn-cgi/access/callback".to_string();
        let scopes = "openid profile email";
        assert!(ensure_client(&st.store, &d1, "fucf-access", "fucf Access", &[callback.clone()], scopes, true).unwrap_err().contains("enable"));
        let (sc, b) = call(&mut app, "PUT", "/client/v4/auth_service", json!({ "enabled": true, "host": "auth.example.com" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let db = st.store.auth_service().unwrap().d1_database_id;

        let secret = ensure_client(&st.store, &d1, "fucf-access", "fucf Access", &[callback.clone()], scopes, true).unwrap().expect("made now");
        assert!(secret.starts_with("sec_"));
        assert_eq!(ensure_client(&st.store, &d1, "fucf-access", "fucf Access", &[callback.clone()], scopes, true).unwrap(), None, "made once");
        let other = "https://id.example.com/cdn-cgi/access/callback".to_string();
        assert_eq!(ensure_client(&st.store, &d1, "fucf-access", "fucf Access", &[other.clone()], scopes, true).unwrap(), None);
        let row = d1.query(&db, "SELECT * FROM oauth_clients WHERE client_id = 'fucf-access'", vec![], false, false, Some("")).unwrap();
        assert_eq!(row["client_secret_hash"], json!(secret_hash(&secret)));
        assert_eq!(serde_json::from_str::<Vec<String>>(row["redirect_uris"].as_str().unwrap()).unwrap(), vec![callback.clone(), other], "a missing redirect is added");
        assert_eq!((row["scopes"].clone(), row["trusted"].clone(), row["require_pkce"].clone(), row["name"].clone()), (json!(scopes), json!(1), json!(0), json!("fucf Access")));
        for (id, name, uris, sc) in [
            ("", "n", vec![callback.clone()], scopes),
            ("bad id!", "n", vec![callback.clone()], scopes),
            (&*"x".repeat(65), "n", vec![callback.clone()], scopes),
            ("c", "", vec![callback.clone()], scopes),
            ("c", "n", vec![], scopes),
            ("c", "n", vec!["http://example.com/cb".to_string()], scopes),
            ("c", "n", vec!["javascript:alert(1)".to_string()], scopes),
            ("c", "n", vec![callback.clone()], "OPENID"),
            ("c", "n", vec![callback.clone()], ""),
        ] {
            assert!(ensure_client(&st.store, &d1, id, name, &uris, sc, false).is_err(), "{id} {name} {uris:?} {sc}");
        }
        assert!(ensure_client(&st.store, &d1, "local-dev", "Local", &["http://localhost:8080/cb".to_string()], "openid", false).unwrap().is_some());

        // the provider's own /token checks the secret against that hash
        let (code, body) = worker_answer(&st, "GET", "auth.example.com", "/.well-known/openid-configuration", &[], "").await.unwrap();
        assert_eq!(code, 200, "{body}");
        d1.query(&db, "INSERT INTO users (id, email, username, name, role, created_at, updated_at) VALUES ('u1', 'a@example.com', 'alice', 'Alice', 'user', 0, 0)", vec![], false, false, None).unwrap();
        let ns = st.store.auth_service().unwrap().kv_namespace_id;
        let now = crate::sync::clock::unix_ms() / 1000;
        let code_for = |code: &str| {
            let data = json!({ "code": code, "client_id": "fucf-access", "redirect_uri": callback, "user_id": "u1", "scope": "openid email", "nonce": null, "code_challenge": null, "code_challenge_method": null, "auth_time": now, "amr": ["pwd"] });
            kv.put(&ns, &format!("auth_code:{code}"), data.to_string().as_bytes(), None, Some(300), None).unwrap();
        };
        let json_ct = [("content-type", "application/json")];
        code_for("c1");
        let wrong = json!({ "grant_type": "authorization_code", "code": "c1", "redirect_uri": callback, "client_id": "fucf-access", "client_secret": "sec_wrong" });
        let (code, body) = worker_answer(&st, "POST", "auth.example.com", "/token", &json_ct, &wrong.to_string()).await.unwrap();
        assert_eq!((code, serde_json::from_str::<Value>(&body).unwrap()["error"].clone()), (401, json!("invalid_client")), "{body}");
        code_for("c2");
        let right = json!({ "grant_type": "authorization_code", "code": "c2", "redirect_uri": callback, "client_id": "fucf-access", "client_secret": secret });
        let (code, body) = worker_answer(&st, "POST", "auth.example.com", "/token", &json_ct, &right.to_string()).await.unwrap();
        assert_eq!(code, 200, "{body}");
        let tokens: Value = serde_json::from_str(&body).unwrap();
        assert!(tokens["access_token"].is_string() && tokens["id_token"].is_string(), "{body}");
        // a code is good once: asked for again it is said to be used (not unknown, which a
        // caller of this fleet waits on), and so is one that was tried with the wrong secret;
        // the code spent and the refresh token noted are one write, both or neither
        let count = |sql: &str| d1.query(&db, sql, vec![], false, false, Some("n")).unwrap();
        assert_eq!((count("SELECT COUNT(*) AS n FROM tokens"), count("SELECT COUNT(*) AS n FROM spent_tokens WHERE jti LIKE 'auth_code:%'")), (json!(1), json!(2)));
        let c1 = json!({ "grant_type": "authorization_code", "code": "c1", "redirect_uri": callback, "client_id": "fucf-access", "client_secret": secret });
        for again in [&right, &c1, &right] {
            let (code, body) = worker_answer(&st, "POST", "auth.example.com", "/token", &json_ct, &again.to_string()).await.unwrap();
            assert_eq!((code, serde_json::from_str::<Value>(&body).unwrap()["error_description"].clone()), (400, json!("code already used")), "{body}");
        }
        assert_eq!((count("SELECT COUNT(*) AS n FROM tokens"), count("SELECT COUNT(*) AS n FROM spent_tokens WHERE jti LIKE 'auth_code:%'")), (json!(1), json!(2)));
        let unknown = json!({ "grant_type": "authorization_code", "code": "never-issued", "redirect_uri": callback, "client_id": "fucf-access", "client_secret": secret });
        let (code, body) = worker_answer(&st, "POST", "auth.example.com", "/token", &json_ct, &unknown.to_string()).await.unwrap();
        assert_eq!((code, serde_json::from_str::<Value>(&body).unwrap()["error_description"].clone()), (400, json!("invalid or expired code")), "{body}");
        // and as client_secret_basic
        code_for("c3");
        let basic = format!("Basic {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("fucf-access:{secret}")));
        let form = json!({ "grant_type": "authorization_code", "code": "c3", "redirect_uri": callback });
        let (code, body) = worker_answer(&st, "POST", "auth.example.com", "/token", &[("content-type", "application/json"), ("authorization", &basic)], &form.to_string()).await.unwrap();
        assert_eq!(code, 200, "{body}");

        let _ = std::fs::remove_dir_all(dir);
    }

    /// The built-in provider is a 123 KB script that the runtime parses and
    /// compiles anew for every request (crate::workers::invoke): how long a
    /// request takes, at least. Run with `--ignored --nocapture`; the
    /// numbers are in the README's section on the auth service.
    #[tokio::test]
    #[ignore = "a measurement, not a check"]
    async fn how_long_a_request_to_the_built_in_provider_takes() {
        let dir = std::env::temp_dir().join(format!("fucf-api-authperf-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        st.store.create_zone("example.com").unwrap();
        let (sc, _) = call(&mut app, "PUT", "/client/v4/auth_service", json!({ "enabled": true, "host": "auth.example.com" }).to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK);
        let source = crate::workers::auth_service::SOURCE;
        let t = std::time::Instant::now();
        for _ in 0..5 {
            crate::workers::check_syntax(source).unwrap();
        }
        eprintln!("parse only ({} bytes): {:?} per parse", source.len(), t.elapsed() / 5);
        for path in ["/healthz", "/.well-known/openid-configuration", "/.well-known/jwks.json"] {
            let _ = worker_answer(&st, "GET", "auth.example.com", path, &[], "").await.unwrap();
            let t = std::time::Instant::now();
            for _ in 0..5 {
                assert_eq!(worker_answer(&st, "GET", "auth.example.com", path, &[], "").await.unwrap().0, 200);
            }
            eprintln!("{path}: {:?} per request", t.elapsed() / 5);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A node's own detection, as crate::detect leaves it for the status report.
    fn detection(ipv4: &str, colo: &str) -> crate::detect::Detection {
        crate::detect::Detection {
            ipv4: Some(ipv4.parse().unwrap()),
            ipv4_source: Some("metadata:aws".into()),
            ipv6: Some("2606:4700:4700::1111".parse().unwrap()),
            ipv6_source: Some("peer:peer.example.com".into()),
            colo: Some(colo.into()),
            colo_source: Some("metadata".into()),
            confidence: Some("high".into()),
            city: Some("Tokyo".into()),
            country: Some("JP".into()),
            continent: Some("AS".into()),
            dc_suggestion: Some(2),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn whoami_answers_only_the_fleet_token() {
        let dir = std::env::temp_dir().join(format!("fucf-api-whoami-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let admin = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let path = "/client/v4/replication/whoami";
        // the edge puts the connecting address in X-Forwarded-For (crate::edge)
        let (sc, _, b) = call_raw(&mut app, "GET", path, vec![("authorization", "Bearer test-token"), ("x-forwarded-for", "198.51.100.7")], vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["ip"].clone()), (StatusCode::OK, json!("198.51.100.7")));
        let (sc, _, b) = call_raw(&mut app, "GET", path, vec![("authorization", "Bearer test-token"), ("x-forwarded-for", "::ffff:198.51.100.8")], vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["ip"].clone()), (StatusCode::OK, json!("198.51.100.8")), "an IPv4-mapped address is IPv4");
        let (sc, _, b) = call_raw(&mut app, "GET", path, vec![("authorization", "Bearer test-token")], vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["ip"].clone()), (StatusCode::OK, Value::Null), "reached without the edge: nothing to say");
        // nobody else
        let (sc, _, _) = call_raw(&mut app, "GET", path, vec![("x-forwarded-for", "198.51.100.7")], vec![]).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);
        let (sc, _, _) = call_raw(&mut app, "GET", path, vec![("authorization", "Bearer not-the-token")], vec![]).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);
        let (sc, _, _) = call_raw(&mut app, "GET", path, vec![("authorization", admin.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "an administrator's session is not the fleet token");
        let spec = json!({ "name": "fleet", "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" }, "permission_groups": [{ "name": "Fleet Write" }] }] });
        let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", admin.as_str()), ("content-type", "application/json")], spec.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let fleet_write = format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap());
        let (sc, _, _) = call_raw(&mut app, "GET", path, vec![("authorization", fleet_write.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "nor is an API token, whatever it may do");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn applies_detected_fields_only_when_asked_and_checks_them() {
        let dir = std::env::temp_dir().join(format!("fucf-api-detect-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let au = st.store.save_node(None, json!({ "name": "au", "ipv4": "198.51.100.1", "continents": ["OC"] })).unwrap();
        st.store.save_node(None, json!({ "name": "eu", "ipv4": "9.9.9.9" })).unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let base = "/client/v4/fleet/au/detect/apply";

        // nothing detected yet
        let (sc, b) = call(&mut app, "POST", base, br#"{"fields": ["colo"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        st.info.detected.set(detection("1.0.0.1", "NRT"));
        // /fleet shows it next to the configuration, which is unchanged
        let (sc, b) = call(&mut app, "GET", "/client/v4/fleet", vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let me = json_of(&b)["result"]["nodes"].as_array().unwrap().iter().find(|n| n["name"] == "au").unwrap().clone();
        assert_eq!((me["detected"]["colo"].clone(), me["detected"]["ipv4"].clone(), me["detected"]["dc_suggestion"].clone()), (json!("NRT"), json!("1.0.0.1"), json!(2)));
        assert!(me["configured"]["colo"].is_null());

        // refused: no fields, unknown fields, a body that is not one, a node that is not configured
        for bad in [&br#"{"fields": []}"#[..], br#"{"fields": ["name"]}"#, br#"{"fields": ["colo", "enabled"]}"#, br#"{"fields": "colo"}"#, b"[]", b"nope"] {
            let (sc, _) = call(&mut app, "POST", base, bad.to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(bad));
        }
        let (sc, _) = call(&mut app, "POST", "/client/v4/fleet/nowhere/detect/apply", br#"{"fields": ["colo"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        // a peer that never reported: nothing to take
        let (sc, _) = call(&mut app, "POST", "/client/v4/fleet/eu/detect/apply", br#"{"fields": ["colo"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        assert_eq!(st.store.list_nodes().iter().find(|n| n.name == "au").unwrap().modified_on, au.modified_on, "nothing written");

        // the chosen fields, and only those
        let (sc, b) = call(&mut app, "POST", base, br#"{"fields": ["colo", "dc", "continents"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["applied"], json!({ "colo": "NRT", "dc": 2, "continents": ["AS"] }));
        let saved = st.store.list_nodes().into_iter().find(|n| n.name == "au").unwrap();
        assert_eq!((saved.colo.as_deref(), saved.dc, saved.continents.clone(), saved.ipv4), (Some("NRT"), Some(2), vec!["AS".to_string()], Some("198.51.100.1".parse().unwrap())));
        let (sc, _) = call(&mut app, "POST", base, br#"{"fields": ["ipv4", "ipv6"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        let saved = st.store.list_nodes().into_iter().find(|n| n.name == "au").unwrap();
        assert_eq!((saved.ipv4, saved.ipv6), (Some("1.0.0.1".parse().unwrap()), Some("2606:4700:4700::1111".parse().unwrap())));

        // what a node says is checked: another node's address, a private address, a colo that is no airport
        st.info.detected.set(detection("9.9.9.9", "NRT"));
        let (sc, b) = call(&mut app, "POST", base, br#"{"fields": ["ipv4"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("eu"));
        st.info.detected.set(detection("10.0.0.5", "ZZZ"));
        for field in ["ipv4", "colo"] {
            let (sc, _) = call(&mut app, "POST", base, json!({ "fields": [field] }).to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::CONFLICT, "{field}");
        }
        let saved_after = st.store.list_nodes().into_iter().find(|n| n.name == "au").unwrap();
        assert_eq!((saved_after.ipv4, saved_after.colo), (saved.ipv4, saved.colo.clone()), "a refused change changes nothing");

        // a viewer, or a Fleet Read token, may not
        st.accounts.create_user("viewer@example.com", Role::Viewer, Some("strong-pass-123"), "viewer@example.com", &Client::default()).unwrap();
        let viewer = match st.accounts.login("viewer@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let (sc, _, _) = call_raw(&mut app, "POST", base, vec![("authorization", viewer.as_str()), ("content-type", "application/json")], br#"{"fields": ["colo"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        let (sc, _, _) = call_raw(&mut app, "POST", base, vec![("content-type", "application/json")], br#"{"fields": ["colo"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);

        // an accelerate node writes no configuration
        let dir2 = std::env::temp_dir().join(format!("fucf-api-detect-acc-{}", uuid::Uuid::new_v4().simple()));
        let acc = make_test_state(&dir2, crate::sync::NodeRole::Accelerate);
        acc.store.save_node(None, json!({ "name": "au", "ipv4": "198.51.100.1" })).unwrap();
        acc.info.detected.set(detection("1.0.0.1", "NRT"));
        let mut acc_app = router(acc.clone());
        let (sc, _) = call(&mut acc_app, "POST", base, br#"{"fields": ["colo"]}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::CONFLICT);
        assert!(acc.store.list_nodes()[0].colo.is_none());
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[tokio::test]
    async fn looks_up_airports_and_addresses_for_the_add_node_dialog() {
        let dir = std::env::temp_dir().join(format!("fucf-api-airports-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        st.store.save_node(None, json!({ "name": "sin1", "ipv4": "1.0.0.1", "colo": "SIN" })).unwrap();
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();

        let (sc, b) = call(&mut app, "GET", "/client/v4/fleet/airports?code=nrt", vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["iata"].clone(), json_of(&b)["result"]["country"].clone()), (StatusCode::OK, json!("NRT"), json!("JP")));
        let (sc, _) = call(&mut app, "GET", "/client/v4/fleet/airports?code=ZZZ", vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        let (sc, b) = call(&mut app, "GET", "/client/v4/fleet/airports?lat=59.33&lon=18.07", vec![]).await;
        let r = json_of(&b)["result"].clone();
        assert_eq!((sc, r["airport"]["iata"].clone(), r["close"].clone(), r["nearby"].as_array().unwrap().len()), (StatusCode::OK, json!("ARN"), json!(true), 5));
        for bad in ["", "?lat=91&lon=0", "?lat=1", "?lat=x&lon=y", "?lat=NaN&lon=0", "?lat=0&lon=inf"] {
            let (sc, _) = call(&mut app, "GET", &format!("/client/v4/fleet/airports{bad}"), vec![]).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}");
        }

        // no GeoIP database: an answer without a place, not a failure
        let (sc, b) = call(&mut app, "POST", "/client/v4/fleet/locate", br#"{"ip": "1.0.0.1"}"#.to_vec()).await;
        let r = json_of(&b)["result"].clone();
        assert_eq!((sc, r["geoip"].clone(), r["colo"].clone()), (StatusCode::OK, json!(false), Value::Null));
        // with one
        let mut geo = crate::geo::Geo::default();
        let singapore = crate::geo::Place { latitude: 1.29, longitude: 103.85, accuracy_km: Some(5), city: Some("Singapore".into()), country: Some("SG".into()), continent: Some("AS".into()) };
        geo.fixed_places.insert("1.0.0.1".parse().unwrap(), singapore);
        geo.fixed.insert("8.8.8.8".parse().unwrap(), crate::geo::Location { country: Some("SE".into()), continent: Some("EU".into()), ..Default::default() });
        let _ = st.edge.geo.set(Arc::new(geo));
        let (sc, b) = call(&mut app, "POST", "/client/v4/fleet/locate", br#"{"ip": " 1.0.0.1 "}"#.to_vec()).await;
        let r = json_of(&b)["result"].clone();
        assert_eq!(sc, StatusCode::OK, "{r}");
        assert_eq!((r["colo"].clone(), r["continents"].clone(), r["dc_suggestion"].clone(), r["confidence"].clone()), (json!("SIN"), json!(["AS"]), json!(2), json!("medium")));
        assert_eq!((r["city"].clone(), r["country"].clone(), r["airport"]["iata"].clone()), (json!("Singapore"), json!("SG"), json!("SIN")));
        assert_eq!(r["used_by"], json!("sin1"), "the address of a configured node says so");
        // a country alone: its main airport, with little confidence
        let (_, b) = call(&mut app, "POST", "/client/v4/fleet/locate", br#"{"ip": "8.8.8.8"}"#.to_vec()).await;
        let r = json_of(&b)["result"].clone();
        assert_eq!((r["colo"].clone(), r["colo_source"].clone(), r["confidence"].clone(), r["latitude"].clone()), (json!("ARN"), json!("country"), json!("low"), Value::Null));
        for bad in [&br#"{"ip": "10.0.0.1"}"#[..], br#"{"ip": "198.51.100.1"}"#, br#"{"ip": "127.0.0.1"}"#, br#"{"ip": "fe80::1"}"#, br#"{"ip": "100.64.1.1"}"#, br#"{"ip": "example.com"}"#, br#"{"ip": 1}"#, b"{}"] {
            let (sc, _) = call(&mut app, "POST", "/client/v4/fleet/locate", bad.to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(bad));
        }
        let (sc, _, _) = call_raw(&mut app, "GET", "/client/v4/fleet/airports?code=NRT", vec![], vec![]).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An accelerate node keeps no configuration: it adds itself through a
    /// peer with the fleet token, and learns its address from the peers.
    #[tokio::test]
    async fn an_accelerate_node_registers_through_a_peer() {
        let dir = std::env::temp_dir().join(format!("fucf-api-reg-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join("peer")).unwrap();
        std::fs::create_dir_all(dir.join("acc")).unwrap();
        let peer = make_test_state(&dir.join("peer"), crate::sync::NodeRole::Peer);
        peer.store.save_node(None, json!({ "name": "us", "ipv4": "198.51.100.1", "colo": "IAD" })).unwrap();
        // the edge in front of the API names the connecting address; here, one stand-in for it
        let app = router(peer.clone()).layer(axum::middleware::from_fn(|mut req: Request, next: Next| async move {
            req.headers_mut().insert("x-forwarded-for", header::HeaderValue::from_static("192.0.2.55"));
            next.run(req).await
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let acc = make_test_state(&dir.join("acc"), crate::sync::NodeRole::Accelerate);
        let make_sync = |token: &str| {
            crate::sync::PeerSync::new(
                crate::sync::NodeRole::Accelerate,
                vec![crate::edge::upstream::Target::from_url(&format!("http://{addr}")).unwrap()],
                acc.edge.clone(),
                acc.store.clone(),
                acc.accounts.clone(),
                acc.fleet.clone(),
                acc.store.clock(),
                token.to_string(),
                vec![],
                None,
                acc.info.updater.clone(),
                acc.info.clone(),
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
            )
        };
        let sync = make_sync("test-token");
        // the peers' word on its address: only the family it asked over
        assert_eq!(sync.echo_addresses().await, vec![("192.0.2.55".parse().unwrap(), "127.0.0.1".to_string())]);
        assert!(make_sync("wrong-token").echo_addresses().await.is_empty(), "without the fleet token the peer says nothing");

        let cfg = crate::detect::Config {
            edge_ips: vec![],
            node_name: None,
            role: crate::sync::NodeRole::Accelerate,
            auto_register: true,
            metadata: crate::detect::cloud::METADATA_ADDR,
        };
        let det = crate::detect::Detection { ipv4: Some("1.0.0.1".parse().unwrap()), colo: Some("IAD".into()), confidence: Some("high".into()), continent: Some("NA".into()), ..Default::default() };
        // what the accelerate node knows of the fleet: what it pulled from its peers
        acc.store.save_node(None, json!({ "name": "us", "ipv4": "198.51.100.1", "colo": "IAD" })).unwrap();
        let said = crate::detect::register::run_once(&cfg, &acc.store, &sync, &det).await;
        assert!(said.is_some_and(|s| s.contains("iad2")));
        let added = peer.store.list_nodes().into_iter().find(|n| n.name == "iad2").expect("written on the peer");
        assert_eq!((added.role.as_str(), added.dc, added.awaiting_probe, added.auto_registered), ("accelerate", Some(2), true, true));
        assert_eq!(added.ipv4, Some("1.0.0.1".parse().unwrap()));
        assert!(!acc.store.list_nodes().iter().any(|n| n.name == "iad2"), "nothing written on the accelerate node itself");
        // a fleet token the peer does not know: nothing written
        let other = crate::detect::Detection { ipv4: Some("1.1.1.1".parse().unwrap()), ..det };
        assert!(crate::detect::register::run_once(&cfg, &acc.store, &make_sync("wrong-token"), &other).await.is_none());
        assert_eq!(peer.store.list_nodes().len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Two full nodes over a real connection: the pull comes back
    /// compressed and is taken whole, pushes go compressed once the peer has
    /// said it takes that, and what was written on one node is on the other.
    #[tokio::test]
    async fn two_nodes_sync_compressed_and_lose_nothing() {
        let dir = std::env::temp_dir().join(format!("fucf-api-zstd-e2e-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join("a")).unwrap();
        std::fs::create_dir_all(dir.join("b")).unwrap();
        let a = make_test_state(&dir.join("a"), crate::sync::NodeRole::Peer);
        for i in 0..30 {
            a.store.create_zone(&format!("zone-{i}.example.com")).unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(a.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let b = make_test_state(&dir.join("b"), crate::sync::NodeRole::Peer);
        let sync = crate::sync::PeerSync::new(
            crate::sync::NodeRole::Peer,
            vec![crate::edge::upstream::Target::from_url(&format!("http://{addr}")).unwrap()],
            b.edge.clone(),
            b.store.clone(),
            b.accounts.clone(),
            b.fleet.clone(),
            b.store.clock(),
            "test-token".to_string(),
            vec![],
            Some("b".into()),
            b.info.updater.clone(),
            b.info.clone(),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let sent_before = a.limits.usage().fleet_sync_bytes;
        assert!(sync.pull_once(0).await.unwrap(), "the peer says it takes compressed pushes");
        let zones = |st: &ApiState| st.store.list_zones().into_iter().map(|z| z.name).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(zones(&b), zones(&a), "the whole configuration came over");
        assert!(zones(&b).len() >= 30);
        let answered = a.limits.usage().fleet_sync_bytes - sent_before;
        let uri = "/client/v4/replication/sync?since=0&since_accounts=0&node=c&version=x";
        let (_, _, plain) = call_raw(&mut router(a.clone()), "GET", uri, vec![("authorization", "Bearer test-token")], vec![]).await;
        assert!(answered > 0 && answered * 2 < plain.len() as u64, "sent compressed: {answered} bytes, {} plain", plain.len());

        // written on b, pushed to a, compressed
        b.store.create_zone("written-on-b.example.com").unwrap();
        sync.push_now_bounded(std::time::Duration::from_secs(10)).await;
        assert!(zones(&a).contains("written-on-b.example.com"), "the push was taken");
        assert_eq!(zones(&a), zones(&b));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A node's report carries its status when what it says changed, and now
    /// and then for its figures; the peer keeps the last one it was told. A
    /// peer that has commands for the node says so in its answer to a push.
    #[tokio::test]
    async fn a_report_carries_the_status_only_when_it_says_something_new() {
        let dir = std::env::temp_dir().join(format!("fucf-api-status-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join("a")).unwrap();
        std::fs::create_dir_all(dir.join("b")).unwrap();
        let a = make_test_state(&dir.join("a"), crate::sync::NodeRole::Peer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(a.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let b = make_test_state(&dir.join("b"), crate::sync::NodeRole::Peer);
        let sync = crate::sync::PeerSync::new(
            crate::sync::NodeRole::Peer,
            vec![crate::edge::upstream::Target::from_url(&format!("http://{addr}")).unwrap()],
            b.edge.clone(),
            b.store.clone(),
            b.accounts.clone(),
            b.fleet.clone(),
            b.store.clock(),
            "test-token".to_string(),
            vec![],
            Some("b".into()),
            b.info.updater.clone(),
            b.info.clone(),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let status_at_a = || a.fleet.status("b", &a.store.version()).map(|s| s["status"].clone()).unwrap_or_default();
        // the first report tells it
        sync.report_now(None).await;
        assert!(status_at_a()["build"].is_string(), "{}", status_at_a());
        assert!(a.fleet.pushes_here("b"), "b pushes to a");
        // the next, with nothing new to say, leaves it out: a keeps what it has
        a.fleet.set_status("b", json!({ "kept": true }));
        sync.report_now(None).await;
        assert_eq!(status_at_a(), json!({ "kept": true }));
        // told again once a while has passed
        sync.report_now(Some(std::time::Duration::from_secs(56))).await;
        assert!(status_at_a()["build"].is_string(), "{}", status_at_a());

        // a client over a rate limit at b is over it at a with the next report, which does
        // not wait for the figures b holds back
        b.waf.set_reporting();
        assert!((0..4).any(|_| b.waf.count_for_test("r", "198.51.100.9")));
        assert!(!a.waf.limited_for_test("r", "198.51.100.9"));
        sync.beat_after(std::time::Duration::from_secs(20)).await;
        assert!(a.waf.limited_for_test("r", "198.51.100.9"), "told within the 15 seconds between reports");

        // commands wait for b at a: a says so in its answer to b's push
        let push = |body: Value| {
            let a = a.clone();
            async move {
                let headers = vec![("authorization", "Bearer test-token"), ("content-type", "application/json")];
                let (_, _, b) = call_raw(&mut router(a), "POST", "/client/v4/replication/sync", headers, serde_json::to_vec(&body).unwrap()).await;
                serde_json::from_slice::<Value>(&b).unwrap()["result"].clone()
            }
        };
        assert_eq!(push(json!({ "node": "b", "role": "peer", "version": "x" })).await["pull"], false);
        a.fleet.command("b", "purge_cache");
        assert_eq!(push(json!({ "node": "B", "role": "peer", "version": "x" })).await["pull"], true);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn access_apps_are_the_zones_and_access_settings_the_administrators() {
        use crate::edge::access::app::AccessApp;
        let dir = std::env::temp_dir().join(format!("fucf-api-access-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        for (email, role) in [("admin@example.com", Role::Admin), ("alice@example.com", Role::Editor), ("bob@example.com", Role::Editor), ("viewer@example.com", Role::Viewer)] {
            st.accounts.create_user(email, role, Some("strong-pass-123"), email, &Client::default()).unwrap();
        }
        let session = |email: &str| match st.accounts.login(email, "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let alice_zone = st.store.create_zone("example.com").unwrap().id;
        let bob_zone = st.store.create_zone("example.org").unwrap().id;
        give(&st, &alice_zone, "alice@example.com").await;
        give(&st, &bob_zone, "bob@example.com").await;
        let (alice, bob, admin, viewer) = (session("alice@example.com"), session("bob@example.com"), session("admin@example.com"), session("viewer@example.com"));
        let mut ask = async |bearer: &str, method: &str, path: &str, body: Value| {
            let body = if body.is_null() { vec![] } else { body.to_string().into_bytes() };
            let (sc, _, b) = call_raw(&mut app, method, &format!("/client/v4{path}"), vec![("authorization", bearer), ("content-type", "application/json")], body).await;
            (sc, b)
        };
        let list = format!("/zones/{alice_zone}/access/apps");

        // the zone's owner writes its applications
        let (sc, b) = ask(&alice, "POST", &list, json!({ "name": "admin", "domain": "Example.COM.", "paths": ["/admin/", "/admin/./x/.."], "include": { "emails": ["Ann@Example.com"] } })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let a = json_of(&b)["result"].clone();
        let id = a["id"].as_str().unwrap().to_string();
        assert_eq!((a["domain"].clone(), a["paths"].clone(), a["decision"].clone(), a["session_duration"].clone(), a["enabled"].clone()), (json!("example.com"), json!(["/admin"]), json!("allow"), json!("24h"), json!(true)));
        assert_eq!(a["include"]["emails"], json!(["ann@example.com"]));
        // a host and a path written together, as Cloudflare writes an application's domain;
        // `/x/*` is everything below `/x`, a `*` segment any one segment
        let (sc, b) = ask(&alice, "POST", &list, json!({ "name": "chat", "domain": "https://Chat.Example.com/app/*", "paths": ["/u/*/settings/*"], "include": { "everyone": true } })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let c = json_of(&b)["result"].clone();
        assert_eq!((c["domain"].clone(), c["paths"].clone()), (json!("chat.example.com"), json!(["/app", "/u/*/settings"])));
        let (sc, _) = ask(&alice, "DELETE", &format!("{list}/{}", c["id"].as_str().unwrap()), Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        for bad in [
            json!({ "name": "x", "domain": "example.org", "include": { "everyone": true } }),
            json!({ "name": "x", "domain": "*.*.example.com", "include": { "everyone": true } }),
            json!({ "name": "x", "domain": "example.com", "paths": ["admin"], "include": { "everyone": true } }),
            json!({ "name": "x", "domain": "example.com", "paths": ["/a?b"], "include": { "everyone": true } }),
            json!({ "name": "x", "domain": "example.com", "paths": ["/a*"], "include": { "everyone": true } }),
            json!({ "name": "x", "domain": "example.com", "paths": ["/a/b*c"], "include": { "everyone": true } }),
            json!({ "name": "x", "domain": "example.com", "decision": "maybe", "include": { "everyone": true } }),
            json!({ "name": "x", "domain": "example.com" }),
            json!({ "name": "x", "domain": "example.com", "include": { "emails": ["not-an-address"] } }),
            json!({ "name": "x", "domain": "example.com", "include": { "everyone": true, "who": 1 } }),
            json!({ "name": "x", "domain": "example.com", "include": { "everyone": true }, "session_duration": "721h" }),
            json!({ "name": "x", "domain": "example.com", "include": { "everyone": true }, "session_duration": "soon" }),
            json!({ "name": "x", "domain": "example.com", "include": { "everyone": true }, "groups_claim": "a b" }),
            json!({ "name": "x", "domain": "example.com", "include": { "everyone": true }, "policy": "x" }),
            json!({ "name": "", "domain": "example.com", "include": { "everyone": true } }),
            // the same host and path as one there: which one decides would be a guess
            json!({ "name": "twin", "domain": "example.com", "paths": ["/admin"], "decision": "deny" }),
        ] {
            let (sc, b) = ask(&alice, "POST", &list, bad.clone()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, b) = ask(&alice, "PATCH", &format!("{list}/{id}"), json!({ "session_duration": "720h", "exclude": { "email_domains": ["@Contractors.Example.com"] } })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(json_of(&b)["result"]["exclude"]["email_domains"], json!(["contractors.example.com"]));
        assert_eq!(st.store.snapshot().zones["example.com"].access.len(), 1);
        let (sc, b) = ask(&alice, "GET", &list, Value::Null).await;
        assert_eq!((sc, json_of(&b)["result"].as_array().unwrap().len()), (StatusCode::OK, 1));

        // another user: neither the zone nor its applications, under any id
        for (method, path) in [("GET", list.clone()), ("POST", list.clone()), ("GET", format!("{list}/{id}")), ("PATCH", format!("{list}/{id}")), ("PUT", format!("{list}/{id}")), ("DELETE", format!("{list}/{id}"))] {
            let (sc, _) = ask(&bob, method, &path, json!({ "name": "bob", "domain": "example.com", "include": { "everyone": true } })).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "{method} {path}");
        }
        for method in ["GET", "PATCH", "DELETE"] {
            let (sc, _) = ask(&bob, method, &format!("/zones/{bob_zone}/access/apps/{id}"), json!({ "enabled": false })).await;
            assert_eq!(sc, StatusCode::NOT_FOUND, "an id of another zone in one's own: {method}");
        }
        let (sc, _) = ask(&bob, "POST", &format!("/zones/{bob_zone}/access/apps"), json!({ "name": "bob", "domain": "example.com", "include": { "everyone": true } })).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "a host of another zone");

        // a viewer of the zone reads and does not write
        give(&st, &alice_zone, "viewer@example.com").await;
        assert_eq!(ask(&viewer, "GET", &list, Value::Null).await.0, StatusCode::OK);
        for (method, path) in [("POST", list.clone()), ("PATCH", format!("{list}/{id}")), ("DELETE", format!("{list}/{id}"))] {
            assert_eq!(ask(&viewer, method, &path, json!({ "enabled": false })).await.0, StatusCode::FORBIDDEN, "{method}");
        }
        give(&st, &alice_zone, "alice@example.com").await;

        // the settings: administrators only, the client secret never shown
        for bearer in [&alice, &bob, &viewer] {
            for (method, path) in [("GET", "/access/settings"), ("PUT", "/access/settings"), ("PATCH", "/access/settings"), ("POST", "/access/settings/test"), ("GET", "/access/keys"), ("POST", "/access/keys/rotate")] {
                let (sc, _) = ask(bearer, method, path, json!({ "issuer": "https://idp.example.com" })).await;
                assert_eq!(sc, StatusCode::FORBIDDEN, "{method} {path}");
            }
        }
        assert!(st.store.access_settings().is_none());
        let (sc, b) = ask(&admin, "PUT", "/access/settings", json!({ "issuer": "https://idp.example.com/", "client_id": "fucf", "client_secret": "s3cret-value" })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let s = json_of(&b)["result"].clone();
        assert!(!String::from_utf8_lossy(&b).contains("s3cret-value"));
        assert_eq!((s["issuer"].clone(), s["has_client_secret"].clone(), s["scopes"].clone()), (json!("https://idp.example.com"), json!(true), json!("")));
        assert_eq!(s["effective"]["team_host"], json!("idp.example.com"), "the issuer's host by default");
        assert_eq!(s["effective"]["redirect_uri"], json!("https://idp.example.com/cdn-cgi/access/callback"));
        assert_eq!(s["effective"]["scopes"], json!("openid email profile"));
        // a change that leaves the secret out keeps it; what GET answered may come back
        let (sc, b) = ask(&admin, "PATCH", "/access/settings", json!({ "team_host": "Team.Example.com", "has_client_secret": true, "effective": {} })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(st.store.access_settings().unwrap().client_secret, "s3cret-value");
        assert_eq!(st.store.access_settings().unwrap().team_host, "team.example.com");
        let (sc, b) = ask(&admin, "GET", "/access/settings", Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        assert!(!String::from_utf8_lossy(&b).contains("s3cret-value"));
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        assert_eq!(json_of(&b)["result"]["trust_email"], json!(false), "the issuer's addresses are not trusted by default");
        let (sc, b) = ask(&admin, "PATCH", "/access/settings", json!({ "trust_email": true })).await;
        assert_eq!((sc, json_of(&b)["result"]["trust_email"].clone()), (StatusCode::OK, json!(true)));
        assert!(crate::edge::access::keys::effective(st.store.access_settings().as_ref()).unwrap().trust_email);
        let (sc, _) = ask(&admin, "PATCH", "/access/settings", json!({ "trust_email": false })).await;
        assert_eq!(sc, StatusCode::OK);
        for bad in [
            json!({ "trust_email": "yes" }),
            json!({ "issuer": "http://idp.example.com" }),
            json!({ "issuer": "https://idp.example.com/?x=1" }),
            json!({ "scopes": "email profile" }),
            json!({ "client_id": "has space" }),
            json!({ "team_host": "*.example.com" }),
            json!({ "issuer": 5 }),
            json!({ "secret": "x" }),
        ] {
            let (sc, b) = ask(&admin, "PATCH", "/access/settings", bad.clone()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad}: {}", String::from_utf8_lossy(&b));
        }
        assert_eq!(st.store.access_settings().unwrap().issuer, "https://idp.example.com", "a refused change changes nothing");

        // the signing keys: made with the settings, ids only, rotated with a grace
        let (sc, b) = ask(&admin, "GET", "/access/keys", Value::Null).await;
        assert_eq!(sc, StatusCode::OK);
        let keys = json_of(&b)["result"]["keys"].clone();
        assert_eq!(keys.as_array().unwrap().len(), 1);
        assert!(!String::from_utf8_lossy(&b).contains("pkcs8"));
        let first = keys[0]["kid"].clone();
        for bad in [json!({ "grace_seconds": 999_999_999 }), json!({ "grace": 5 })] {
            assert_eq!(ask(&admin, "POST", "/access/keys/rotate", bad).await.0, StatusCode::BAD_REQUEST);
        }
        let (sc, b) = ask(&admin, "POST", "/access/keys/rotate", json!({ "grace_seconds": 600 })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let keys = json_of(&b)["result"]["keys"].clone();
        assert_eq!((keys[0]["current"].clone(), keys[1]["kid"].clone(), keys[1]["current"].clone()), (json!(true), first, json!(false)));

        // the test button reads the provider's discovery document
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let doc = json!({ "issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize"), "token_endpoint": format!("{issuer}/token"), "jwks_uri": format!("{issuer}/jwks") });
        let idp = Router::new().route("/.well-known/openid-configuration", get(move || async move { Json(doc) }));
        tokio::spawn(async move { axum::serve(listener, idp).await.unwrap() });
        let (sc, b) = ask(&admin, "POST", "/access/settings/test", json!({ "issuer": issuer })).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let t = json_of(&b)["result"].clone();
        assert_eq!((t["token_endpoint"].clone(), t["redirect_uri"].clone()), (json!(format!("{issuer}/token")), json!("https://team.example.com/cdn-cgi/access/callback")));
        assert_eq!(st.store.access_settings().unwrap().issuer, "https://idp.example.com", "a test saves nothing");
        let (sc, _) = ask(&admin, "POST", "/access/settings/test", json!({ "issuer": format!("{issuer}/elsewhere") })).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "no discovery there");

        // tokens: their own permission, read is not write, one zone is not another
        let mut token = async |group: &str, resource: String| {
            let spec = json!({ "name": group, "policies": [{ "effect": "allow", "resources": { resource: "*" }, "permission_groups": [{ "name": group }] }] });
            let (sc, b) = ask(&admin, "POST", "/user/tokens", spec).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap())
        };
        let zone_res = format!("com.cloudflare.api.account.zone.{alice_zone}");
        let account_res = format!("com.cloudflare.api.account.{}", crate::tokens::account_id());
        let apps_read = token("Access: Apps and Policies Read", zone_res.clone()).await;
        let apps_write = token("Access: Apps and Policies Write", zone_res.clone()).await;
        let dns = token("DNS Write", zone_res.clone()).await;
        let org_read = token("Access: Organizations, Identity Providers, and Groups Read", account_res.clone()).await;
        let org_write = token("Access: Organizations, Identity Providers, and Groups Write", account_res).await;
        let new = json!({ "name": "billing", "domain": "example.com", "paths": ["/billing"], "include": { "everyone": true } });
        assert_eq!(ask(&apps_read, "GET", &list, Value::Null).await.0, StatusCode::OK);
        assert_eq!(ask(&apps_read, "POST", &list, new.clone()).await.0, StatusCode::FORBIDDEN);
        for bearer in [&dns, &org_write] {
            assert_eq!(ask(bearer, "GET", &list, Value::Null).await.0, StatusCode::FORBIDDEN);
        }
        assert_eq!(ask(&apps_write, "GET", &format!("/zones/{bob_zone}/access/apps"), Value::Null).await.0, StatusCode::FORBIDDEN, "another zone");
        assert_eq!(ask(&apps_write, "GET", "/access/settings", Value::Null).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&apps_write, "POST", &list, new).await.0, StatusCode::OK);
        assert_eq!(ask(&org_read, "GET", "/access/settings", Value::Null).await.0, StatusCode::OK);
        assert_eq!(ask(&org_read, "PATCH", "/access/settings", json!({ "client_id": "y" })).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&org_read, "POST", "/access/keys/rotate", Value::Null).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&org_write, "PATCH", "/access/settings", json!({ "client_id": "y" })).await.0, StatusCode::OK);
        assert_eq!(st.store.access_settings().unwrap().client_id, "y");

        assert_eq!(ask(&alice, "DELETE", &format!("{list}/{id}"), Value::Null).await.0, StatusCode::OK);
        let left: Vec<String> = st.store.items::<AccessApp>(&alice_zone).unwrap().into_iter().map(|a| a.name).collect();
        assert_eq!(left, ["billing"]);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// The vulnerability patches through the API: settings, rules with their
    /// filters and hits, overrides, a fetch on request, the zone opt-out,
    /// and who may do what.
    #[tokio::test]
    async fn vulnerability_patches_are_read_by_everybody_changed_by_administrators_and_hit_per_zone() {
        let dir = std::env::temp_dir().join(format!("fucf-api-vulnpatch-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let (editor_user, _) = st.accounts.create_user("edit@example.com", Role::Editor, Some("editor-pass-123"), "edit@example.com", &Client::default()).unwrap();
        let editor = match st.accounts.login("edit@example.com", "editor-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let mut app = router(st.clone());
        let json_of = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap();
        let base = "/client/v4/vuln_patches";

        // before any fetch: the defaults, no rules
        let (sc, b) = call(&mut app, "GET", base, vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let got = json_of(&b)["result"].clone();
        assert_eq!((got["enabled"].clone(), got["kev_action"].clone(), got["other_action"].clone(), got["probation_hours"].clone()), (json!(true), json!("block"), json!("log"), json!(24)));
        assert_eq!(got["status"]["rules"], 0);

        // a rule set as the fetching node stores it: a KEV rule out of probation, a non-KEV one
        let rule = |template: &str, kev: bool| {
            let c = crate::vulnpatch::nuclei::convert(crate::vulnpatch::feed::tests::fixture(template)).unwrap();
            crate::vulnpatch::VulnRule {
                id: c.id.clone(),
                cve: c.cve,
                description: c.name,
                severity: c.severity,
                cvss: c.cvss,
                cvss_vector: c.cvss_vector,
                kev,
                kev_date: if kev { "2021-11-03".into() } else { String::new() },
                confidence: c.confidence,
                template: c.id,
                source: format!("https://templates.example.com/{template}"),
                added: 1_000_000,
                fetched: 1_000_000,
                signatures: c.signatures,
            }
        };
        let set = crate::vulnpatch::VulnRuleSet { version: 1, rules: vec![rule("CVE-2021-41773.yaml", true), rule("CVE-2019-9082.yaml", false)], ..Default::default() };
        st.store.put_vuln_rule_set_async(set).await.unwrap();

        let (sc, b) = call(&mut app, "GET", &format!("{base}/rules"), vec![]).await;
        assert_eq!(sc, StatusCode::OK);
        let page = json_of(&b);
        assert_eq!(page["result_info"]["total_count"], 2);
        let apache = page["result"].as_array().unwrap().iter().find(|r| r["id"] == "CVE-2021-41773").unwrap().clone();
        assert_eq!((apache["action"].clone(), apache["kev"].clone(), apache["on_probation"].clone()), (json!("block"), json!(true), json!(false)));
        assert!(apache["signatures"][0]["path"].as_str().unwrap().contains("/etc/passwd"));
        assert_eq!((apache["cvss"].clone(), apache["cvss_vector"].clone()), (json!(7.5), json!("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")));
        for (query, want) in [("kev=true", 1), ("kev=false", 1), ("action=block", 1), ("action=log", 1), ("action=disabled", 0), ("cve=2019", 1), ("search=apache", 1), ("hits=true", 0)] {
            let (sc, b) = call(&mut app, "GET", &format!("{base}/rules?{query}"), vec![]).await;
            assert_eq!((sc, json_of(&b)["result_info"]["total_count"].clone()), (StatusCode::OK, json!(want)), "{query}");
        }
        for query in ["kev=maybe", "action=allow", &format!("search={}", "a".repeat(201))] {
            let (sc, _) = call(&mut app, "GET", &format!("{base}/rules?{query}"), vec![]).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{query}");
        }
        let (sc, _) = call(&mut app, "GET", &format!("{base}/rules/CVE-1999-0001"), vec![]).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // the edge: two zones, one an editor's that opts out later
        let mine = st.store.create_zone("example.com").unwrap().id;
        let theirs = st.store.create_zone_owned("example.net", "full", editor_user["id"].as_str().map(str::to_string), false).unwrap().id;
        // (the managed ruleset off: the patches apply whatever `waf` says, and only they are seen here)
        for zone in [&mine, &theirs] {
            st.store.update_setting_async(zone, "waf", json!("off")).await.unwrap();
        }
        let attack = crate::expr::ReqInfo { ip: Some("198.51.100.7".parse().unwrap()), method: "GET".into(), path: "/icons/.%2e/%2e%2e/etc/passwd".into(), ..Default::default() };
        let check = |host: &str, ray: &str| {
            let snap = st.store.snapshot();
            let zone = snap.find_zone(host).unwrap();
            let info = crate::expr::ReqInfo { host: host.into(), ..attack.clone() };
            st.waf.check_patched(zone, &info, None, ray, snap.vuln_patches.as_deref())
        };
        assert_eq!(check("example.com", "ray1"), crate::edge::waf::Verdict::Block { rule_id: "CVE-2021-41773".into() });
        let events = st.waf.events(&mine, 10);
        assert_eq!((events[0].source.as_str(), events[0].rule_id.as_str(), events[0].action.as_str()), ("vuln_patch", "CVE-2021-41773", "block"));
        assert!(events[0].description.contains("[KEV]"), "{}", events[0].description);
        // hits: of the zones the caller may see
        let (_, b) = call(&mut app, "GET", &format!("{base}/rules/CVE-2021-41773"), vec![]).await;
        assert_eq!(json_of(&b)["result"]["hits"], 1);
        let as_editor = || vec![("authorization", editor.as_str()), ("content-type", "application/json")];
        let (sc, _, b) = call_raw(&mut app, "GET", &format!("{base}/rules/CVE-2021-41773"), as_editor(), vec![]).await;
        assert_eq!((sc, json_of(&b)["result"]["hits"].clone()), (StatusCode::OK, json!(0)), "the administrators' zone is not the editor's");
        assert_eq!(check("example.net", "ray2"), crate::edge::waf::Verdict::Block { rule_id: "CVE-2021-41773".into() });
        let (_, _, b) = call_raw(&mut app, "GET", &format!("{base}/rules?hits=true"), as_editor(), vec![]).await;
        assert_eq!(json_of(&b)["result"][0]["hits"], 1);
        // the zone opts out: nothing is checked there
        let (sc, _, b) = call_raw(&mut app, "PATCH", &format!("/client/v4/zones/{theirs}/settings/vuln_patches"), as_editor(), br#"{"value": "off"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert_eq!(check("example.net", "ray3"), crate::edge::waf::Verdict::Pass);
        assert_eq!(st.waf.events(&theirs, 10).len(), 1, "no event either");
        let (sc, _, _) = call_raw(&mut app, "PATCH", &format!("/client/v4/zones/{theirs}/settings/vuln_patches"), as_editor(), br#"{"value": "maybe"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);

        // an editor reads but changes nothing
        for (method, path, body) in [
            ("PATCH", base.to_string(), json!({ "enabled": false })),
            ("POST", format!("{base}/refresh"), json!({})),
            ("PATCH", format!("{base}/rules/CVE-2021-41773"), json!({ "enabled": false })),
        ] {
            let (sc, _, _) = call_raw(&mut app, method, &path, as_editor(), body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "{method} {path}");
        }
        assert!(st.store.vuln_config().enabled && st.store.vuln_config().overrides.is_empty());

        // overrides: off, then log at once, then back to the default
        let rule_path = format!("{base}/rules/CVE-2021-41773");
        let (sc, b) = call(&mut app, "PATCH", &rule_path, br#"{"enabled": false}"#.to_vec()).await;
        assert_eq!((sc, json_of(&b)["result"]["action"].clone()), (StatusCode::OK, Value::Null));
        assert_eq!(check("example.com", "ray4"), crate::edge::waf::Verdict::Pass, "a disabled rule is not evaluated");
        let (_, b) = call(&mut app, "PATCH", &rule_path, br#"{"enabled": true, "action": "log"}"#.to_vec()).await;
        assert_eq!(json_of(&b)["result"]["action"], "log");
        assert_eq!(check("example.com", "ray5"), crate::edge::waf::Verdict::Pass);
        assert_eq!(st.waf.events(&mine, 10)[0].action, "log");
        let (_, b) = call(&mut app, "PATCH", &rule_path, br#"{"action": "default"}"#.to_vec()).await;
        assert_eq!((json_of(&b)["result"]["action"].clone(), json_of(&b)["result"]["override"].clone()), (json!("block"), Value::Null));
        for bad_body in [&br#"{"action": "allow"}"#[..], br#"{"enabled": "no"}"#, br#"{"colour": 1}"#, b"[1]", b"not json"] {
            let (sc, _) = call(&mut app, "PATCH", &rule_path, bad_body.to_vec()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{}", String::from_utf8_lossy(bad_body));
        }
        let (sc, _) = call(&mut app, "PATCH", &format!("{base}/rules/CVE-1999-0001"), br#"{"enabled": false}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND, "only rules that exist get an override");

        // settings, refused ones changing nothing
        let (sc, b) = call(&mut app, "PATCH", base, br#"{"probation_hours": 0, "interval_hours": 12}"#.to_vec()).await;
        assert_eq!((sc, json_of(&b)["result"]["interval_hours"].clone()), (StatusCode::OK, json!(12)));
        for bad_body in [
            json!({ "kev_urls": ["http://kev.example.com/kev.json"] }),
            json!({ "index_url": "https://user:pw@example.com/cves.json" }),
            json!({ "templates_url": "https://example.com/no-slash" }),
            json!({ "interval_hours": 0 }),
            json!({ "max_rules": 1_000_000 }),
            json!({ "unknown": true }),
        ] {
            let (sc, _) = call(&mut app, "PATCH", base, bad_body.to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::BAD_REQUEST, "{bad_body}");
        }
        assert_eq!(st.store.vuln_config().interval_minutes(), 720);

        // a fetch on request: marked for the fetching node; refused while switched off
        let (sc, b) = call(&mut app, "POST", &format!("{base}/refresh"), vec![]).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        assert!(st.store.vuln_config().refresh_requested > 0);
        assert!(crate::vulnpatch::feed::due(&st.store.vuln_config(), &crate::vulnpatch::VulnRuleSet { status: crate::vulnpatch::FeedStatus { last_attempt: 1, last_success: 1, ..Default::default() }, ..Default::default() }, 2, 0));
        let (_, b) = call(&mut app, "GET", &format!("{base}/status"), vec![]).await;
        assert_eq!(json_of(&b)["result"]["rules"], 2);
        call(&mut app, "PATCH", base, br#"{"enabled": false}"#.to_vec()).await;
        let (sc, _) = call(&mut app, "POST", &format!("{base}/refresh"), vec![]).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        assert!(st.store.snapshot().vuln_patches.is_none(), "switched off for the account: nothing is evaluated");
        assert_eq!(check("example.com", "ray6"), crate::edge::waf::Verdict::Pass);

        // tokens: Account WAF Read reads, Write is needed to change
        let token_with = |group: &str| {
            json!({
                "name": group,
                "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.{}", crate::tokens::account_id()): "*" }, "permission_groups": [{ "name": group }] }],
            })
        };
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let admin = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let mut bearer = HashMap::new();
        for group in ["Firewall Services Write", "Account WAF Read", "Account WAF Write"] {
            let (sc, _, b) = call_raw(&mut app, "POST", "/client/v4/user/tokens", vec![("authorization", admin.as_str()), ("content-type", "application/json")], token_with(group).to_string().into_bytes()).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            bearer.insert(group, format!("Bearer {}", json_of(&b)["result"]["value"].as_str().unwrap()));
        }
        for (group, method, path, want) in [
            ("Firewall Services Write", "GET", format!("{base}/rules"), StatusCode::FORBIDDEN),
            ("Account WAF Read", "GET", format!("{base}/rules"), StatusCode::OK),
            ("Account WAF Read", "PATCH", base.to_string(), StatusCode::FORBIDDEN),
            ("Account WAF Write", "PATCH", base.to_string(), StatusCode::OK),
        ] {
            let (sc, _, b) = call_raw(&mut app, method, &path, vec![("authorization", bearer[group].as_str()), ("content-type", "application/json")], br#"{"enabled": true}"#.to_vec()).await;
            assert_eq!(sc, want, "{group} {method} {path}: {}", String::from_utf8_lossy(&b));
        }
        let (sc, _, _) = call_raw(&mut app, "GET", base, vec![("authorization", "Bearer fucf_forged_token")], vec![]).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Request with a bearer, answered as JSON.
    async fn ask_as(app: &mut Router, bearer: &str, method: &str, path: &str, body: &[u8]) -> (StatusCode, Value) {
        let h = vec![("authorization", bearer), ("content-type", "application/json")];
        let (sc, _, b) = call_raw(app, method, &format!("/client/v4{path}"), h, body.to_vec()).await;
        (sc, serde_json::from_slice::<Value>(&b).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn the_fleets_mail_its_proxy_rules_and_others_alerts_are_not_for_users() {
        let dir = std::env::temp_dir().join(format!("fucf-api-admins-reads-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let alice = signed_in_editor(&st, &mut app, "alice").await;
        let admin = "Bearer test-token";
        let rule = json!({ "name": "app", "hosts": ["app.example.com"], "upstreams": [{ "url": "http://127.0.0.1:9000" }], "set_request_headers": { "authorization": "Bearer secret" } });
        let (sc, v) = ask_as(&mut app, admin, "POST", "/proxy/rules", rule.to_string().as_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let id = v["result"]["id"].as_str().unwrap().to_string();
        let (_, v) = ask_as(&mut app, admin, "GET", "/proxy/rules", b"").await;
        assert_eq!(v["result"].as_array().unwrap().len(), 1);
        let (sc, _) = ask_as(&mut app, admin, "GET", &format!("/proxy/rules/{id}"), b"").await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _) = ask_as(&mut app, admin, "GET", "/email/status", b"").await;
        assert_eq!(sc, StatusCode::OK);
        // a user: none of the rules (the panel's page still opens), and no mail of the fleet's
        let (sc, v) = ask_as(&mut app, &alice, "GET", "/proxy/rules", b"").await;
        assert_eq!((sc, v["result"].clone()), (StatusCode::OK, json!([])));
        let (sc, v) = ask_as(&mut app, &alice, "GET", &format!("/proxy/rules/{id}"), b"").await;
        assert_eq!(sc, StatusCode::NOT_FOUND);
        assert!(!v.to_string().contains("secret"));
        let (sc, _) = ask_as(&mut app, &alice, "GET", "/email/status", b"").await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        assert!(!permitted(Role::Viewer, &axum::http::Method::GET, "/email/status"));
        assert!(!permitted(Role::Editor, &axum::http::Method::GET, "/email/status"));
        let (sc, _) = ask_as(&mut app, &alice, "POST", "/email/test", br#"{"to":"x@dest.example"}"#).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "only administrators send test mail");
        let (sc, v) = ask_as(&mut app, &alice, "GET", "/alerts/active", b"").await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        assert!(v["result"]["alerts"].is_array());

        // the alerts a user sees: their zones' and their zones' certificates', nothing of the nodes
        let alert = |event: &str, id: &str| json!({ "key": format!("{event}:{id}"), "event": event, "subject": id });
        let mut board = json!({ "evaluating": true, "alerts": [
            alert("node_offline", "eu"), alert("sync_lagging", "eu"), alert("traffic_limit", "eu"),
            alert("under_attack", "mine.example"), alert("under_attack", "theirs.example"),
            alert("origin_errors", "mine.example"), alert("new_script", "theirs.example"),
            alert("certificate_failing", "p1"), alert("certificate_failing", "p2"),
            alert("vuln_patch_kev", "mine.example"), alert("vuln_patch_kev", "theirs.example"),
        ] });
        let zones = std::collections::HashSet::from(["mine.example".to_string()]);
        let packs = std::collections::HashSet::from(["p1".to_string()]);
        keep_alerts_of(&mut board, &zones, &packs);
        let keys: Vec<&str> = board["alerts"].as_array().unwrap().iter().map(|a| a["key"].as_str().unwrap()).collect();
        assert_eq!(keys, ["under_attack:mine.example", "origin_errors:mine.example", "certificate_failing:p1", "vuln_patch_kev:mine.example"]);
        assert_eq!(board["evaluating"], true);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn certificate_packs_are_capped_per_zone_and_tried_again_on_request_at_most_every_ten_minutes() {
        let dir = std::env::temp_dir().join(format!("fucf-api-packs-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let alice = signed_in_editor(&st, &mut app, "alice").await;
        let admin = "Bearer test-token";
        let zone = st.store.create_zone("example.com").unwrap();
        give(&st, &zone.id, "alice@example.com").await;
        let base = format!("/zones/{}/ssl/certificate_packs", zone.id);
        for _ in 0..PACKS_PER_ZONE - 1 {
            st.store.save_item::<CertificatePack>(&zone.id, None, json!({}), true).unwrap();
        }
        let (sc, v) = ask_as(&mut app, &alice, "POST", &base, b"").await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let (sc, v) = ask_as(&mut app, &alice, "POST", &base, b"").await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["errors"][0]["message"].as_str().unwrap().contains("at most"), "{v}");
        assert_eq!(st.store.items::<CertificatePack>(&zone.id).unwrap().len(), PACKS_PER_ZONE);
        let (sc, v) = ask_as(&mut app, admin, "POST", &base, b"").await;
        assert_eq!(sc, StatusCode::OK, "an administrator is not held to it: {v}");

        // failed three times, the last a minute ago: not yet
        let pack = st.store.items::<CertificatePack>(&zone.id).unwrap().remove(0);
        let failed = |ago: i64| {
            let next = crate::acme::unix_now() - ago + crate::acme::backoff(3);
            st.store
                .update_pack(&pack.meta.id, move |p| (p.attempts, p.next_attempt, p.status) = (3, Some(crate::store::rfc3339(next)), "failed".into()))
                .unwrap();
        };
        failed(60);
        let one = format!("{base}/{}", pack.meta.id);
        let (sc, v) = ask_as(&mut app, &alice, "PATCH", &one, b"").await;
        assert_eq!((sc, v["errors"][0]["code"].clone()), (StatusCode::TOO_MANY_REQUESTS, json!(971)), "{v}");
        assert!(st.store.item::<CertificatePack>(&zone.id, &pack.meta.id).unwrap().next_attempt.is_some(), "unchanged");
        // eleven minutes ago: now, and the failures in a row are remembered
        failed(660);
        let (sc, v) = ask_as(&mut app, &alice, "PATCH", &one, b"").await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let p = st.store.item::<CertificatePack>(&zone.id, &pack.meta.id).unwrap();
        assert_eq!((p.next_attempt.clone(), p.attempts, p.status.as_str()), (None, 3, "pending"));
        // already due: asked again, nothing changes
        let version = st.store.version();
        let (sc, _) = ask_as(&mut app, &alice, "PATCH", &one, b"").await;
        assert_eq!((sc, st.store.version()), (StatusCode::OK, version));
        // a certificate issued five minutes ago is not asked for again either
        st.store.update_pack(&pack.meta.id, |p| (p.attempts, p.next_attempt) = (0, Some(crate::store::rfc3339(crate::acme::unix_now() + 3300)))).unwrap();
        let (sc, _) = ask_as(&mut app, &alice, "PATCH", &one, b"").await;
        assert_eq!(sc, StatusCode::TOO_MANY_REQUESTS);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_dns_batch_is_made_whole_or_not_at_all_and_answers_as_before() {
        let dir = std::env::temp_dir().join(format!("fucf-api-dns-batch-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let admin = "Bearer test-token";
        let zone = st.store.create_zone("example.com").unwrap();
        let rec = |name: &str, content: &str| crate::store::testutil::rec(name, "A", content);
        let (_, old) = st.store.create_record(&zone.id, rec("old.example.com", "192.0.2.3")).unwrap();
        let (_, www) = st.store.create_record(&zone.id, rec("www.example.com", "192.0.2.1")).unwrap();
        let (_, api) = st.store.create_record(&zone.id, rec("api.example.com", "192.0.2.2")).unwrap();
        let path = format!("/zones/{}/dns_records/batch", zone.id);
        let count = || st.store.list_records(&zone.id).unwrap().1.len();
        // the last post cannot be made (a CNAME beside www's A): nothing is
        let batch = json!({
            "deletes": [{ "id": old.id }],
            "patches": [{ "id": www.id, "content": "192.0.2.9" }],
            "posts": [{ "type": "A", "name": "new.example.com", "content": "192.0.2.4" }, { "type": "CNAME", "name": "www.example.com", "content": "x.example.net" }],
        });
        let (sc, v) = ask_as(&mut app, admin, "POST", &path, batch.to_string().as_bytes()).await;
        assert_ne!(sc, StatusCode::OK);
        let msg = v["errors"][0]["message"].as_str().unwrap();
        assert!(msg.starts_with("posts[1]: ") && msg.ends_with("(no change was made)"), "{msg}");
        assert_eq!(count(), 3);
        assert_eq!(st.store.get_record(&zone.id, &www.id).unwrap().1.content, "192.0.2.1");
        // checked first, as before
        let (sc, v) = ask_as(&mut app, admin, "POST", &path, json!({ "deletes": [{ "id": "nope" }] }).to_string().as_bytes()).await;
        assert_eq!((sc, v["errors"][0]["message"].clone()), (StatusCode::BAD_REQUEST, json!("deletes[0]: Record does not exist")));
        let (sc, v) = ask_as(&mut app, admin, "POST", &path, json!({ "patches": [{ "id": "nope", "ttl": 60 }] }).to_string().as_bytes()).await;
        assert_eq!((sc, v["errors"][0]["message"].clone()), (StatusCode::BAD_REQUEST, json!("patches: nope: Record does not exist")));
        // all of it, in one change
        let version = st.store.version();
        let batch = json!({
            "deletes": [{ "id": old.id }],
            "patches": [{ "id": www.id, "content": "192.0.2.9" }],
            "puts": [{ "id": api.id, "type": "A", "name": "api.example.com", "content": "192.0.2.8", "ttl": 300 }],
            "posts": [{ "type": "A", "name": "new.example.com", "content": "192.0.2.4" }],
        });
        let (sc, v) = ask_as(&mut app, admin, "POST", &path, batch.to_string().as_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let r = &v["result"];
        assert_eq!((r["deletes"][0]["id"].clone(), r["deletes"][0]["content"].clone()), (json!(old.id), json!("192.0.2.3")));
        assert_eq!((r["patches"][0]["content"].clone(), r["patches"][0]["name"].clone()), (json!("192.0.2.9"), json!("www.example.com")));
        assert_eq!((r["puts"][0]["content"].clone(), r["puts"][0]["ttl"].clone()), (json!("192.0.2.8"), json!(300)));
        assert_eq!((r["posts"][0]["name"].clone(), r["posts"][0]["zone_name"].clone()), (json!("new.example.com"), json!("example.com")));
        assert_ne!(st.store.version(), version);
        assert_eq!(count(), 3);

        // an import: what can be made in one change, the rest named
        let file = "$ORIGIN example.com.\na 300 IN A 192.0.2.20\nwww 300 IN CNAME x.example.net.\nb 300 IN A 192.0.2.21\n";
        let h = vec![("authorization", admin), ("content-type", "text/plain")];
        let (sc, _, b) = call_raw(&mut app, "POST", &format!("/client/v4/zones/{}/dns_records/import", zone.id), h, file.as_bytes().to_vec()).await;
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(sc, StatusCode::OK, "{v}");
        assert_eq!((v["result"]["recs_added"].clone(), v["result"]["total_records_parsed"].clone()), (json!(2), json!(3)));
        assert!(v["messages"][0]["message"].as_str().unwrap().starts_with("www.example.com CNAME x.example.net: "), "{v}");
        assert_eq!(count(), 5);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn patches_of_different_fields_at_the_same_time_both_stay() {
        let dir = std::env::temp_dir().join(format!("fucf-api-dns-patch-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let app = router(st.clone());
        let zone = st.store.create_zone("example.com").unwrap();
        for round in 0..5u32 {
            let (_, r) = st.store.create_record(&zone.id, crate::store::testutil::rec(&format!("r{round}.example.com"), "A", "192.0.2.1")).unwrap();
            let path = format!("/client/v4/zones/{}/dns_records/{}", zone.id, r.id);
            let (mut a, mut b) = (app.clone(), app.clone());
            let ((sa, _), (sb, _)) = tokio::join!(
                call(&mut a, "PATCH", &path, br#"{"ttl": 600}"#.to_vec()),
                call(&mut b, "PATCH", &path, br#"{"comment": "kept"}"#.to_vec()),
            );
            assert_eq!((sa, sb), (StatusCode::OK, StatusCode::OK));
            let (_, now) = st.store.get_record(&zone.id, &r.id).unwrap();
            assert_eq!((now.ttl, now.comment.as_deref()), (600, Some("kept")));
        }
        // a PUT keeps the origin options it does not name, from the record as it is then
        let (_, r) = st.store.create_record(&zone.id, crate::store::testutil::rec("p.example.com", "A", "192.0.2.1")).unwrap();
        let path = format!("/client/v4/zones/{}/dns_records/{}", zone.id, r.id);
        let mut a = app.clone();
        let (sc, _) = call(&mut a, "PUT", &path, br#"{"type": "A", "name": "p.example.com", "content": "192.0.2.5"}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(st.store.get_record(&zone.id, &r.id).unwrap().1.content, "192.0.2.5");
        let (sc, _) = call(&mut a, "PATCH", &format!("/client/v4/zones/{}/dns_records/nope", zone.id), br#"{"ttl": 60}"#.to_vec()).await;
        assert_eq!(sc, StatusCode::NOT_FOUND);

        // settings likewise
        let path = format!("/client/v4/zones/{}/page_shield", zone.id);
        let (mut a, mut b) = (app.clone(), app.clone());
        let ((sa, ba), (sb, bb)) = tokio::join!(
            call(&mut a, "PATCH", &path, br#"{"enabled": true}"#.to_vec()),
            call(&mut b, "PATCH", &path, br#"{"alerts": true}"#.to_vec()),
        );
        assert_eq!((sa, sb), (StatusCode::OK, StatusCode::OK), "{} {}", String::from_utf8_lossy(&ba), String::from_utf8_lossy(&bb));
        let (_, b) = call(&mut a, "GET", &path, vec![]).await;
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!((v["result"]["enabled"].clone(), v["result"]["alerts"].clone()), (json!(true), json!(true)), "{v}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn routes_made_at_the_same_time_stay_within_the_quota() {
        let dir = std::env::temp_dir().join(format!("fucf-api-route-quota-{}", uuid::Uuid::new_v4().simple()));
        let st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        let mut app = router(st.clone());
        let alice = signed_in_editor(&st, &mut app, "alice").await;
        let (sc, v) = ask_as(&mut app, "Bearer test-token", "PATCH", "/workers/limits", br#"{"routes": 2}"#).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let (sc, v) = ask_as(&mut app, &alice, "PUT", "/workers/scripts/w", b"export default { fetch() { return new Response('hi'); } }").await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let (sc, v) = ask_as(&mut app, &alice, "POST", "/zones", br#"{"name":"alice.example.com"}"#).await;
        assert_eq!(sc, StatusCode::OK, "{v}");
        let zone = v["result"]["id"].as_str().unwrap().to_string();
        let mut tasks = Vec::new();
        for i in 0..6 {
            let (mut app, alice, zone) = (app.clone(), alice.clone(), zone.clone());
            tasks.push(tokio::spawn(async move {
                let body = json!({ "pattern": format!("alice.example.com/{i}/*"), "script": "w" }).to_string();
                ask_as(&mut app, &alice, "POST", &format!("/zones/{zone}/workers/routes"), body.as_bytes()).await
            }));
        }
        let mut made = 0;
        for t in tasks {
            let (sc, v) = t.await.unwrap();
            match sc {
                StatusCode::OK => made += 1,
                _ => assert_eq!(v["errors"][0]["code"], json!(10050), "{v}"),
            }
        }
        assert_eq!(made, 2);
        assert_eq!(st.store.items::<crate::items::WorkerRoute>(&zone).unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn x_forwarded_for_names_the_client_only_when_this_nodes_edge_connected() {
        let mut h = header::HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("10.0.0.1, 198.51.100.7"));
        let peer = |remote: &str, local: &str| Some(Peer { remote: remote.parse().unwrap(), local: local.parse().unwrap() });
        assert_eq!(client(&h, None).ip, "198.51.100.7", "no connection (a tool call): the header");
        assert_eq!(client(&h, peer("127.0.0.1:50000", "127.0.0.1:8787")).ip, "198.51.100.7", "the edge on loopback");
        assert_eq!(client(&h, peer("[::1]:50000", "[::1]:8787")).ip, "198.51.100.7");
        assert_eq!(client(&h, peer("[::ffff:127.0.0.1]:50000", "[::]:8787")).ip, "198.51.100.7");
        // at this host's own address: its edge, or a Worker that asks that address
        let mut edge = h.clone();
        edge.insert(OWN_EDGE, own_edge().clone());
        assert_eq!(client(&edge, peer("10.0.0.5:50000", "10.0.0.5:8787")).ip, "198.51.100.7", "the edge of this node");
        assert_eq!(client(&h, peer("10.0.0.5:50000", "10.0.0.5:8787")).ip, "10.0.0.5", "anything else on this host");
        edge.insert(OWN_EDGE, HeaderValue::from_static("guessed"));
        assert_eq!(client(&edge, peer("10.0.0.5:50000", "10.0.0.5:8787")).ip, "10.0.0.5");
        assert_eq!(client(&h, peer("203.0.113.9:50000", "10.0.0.5:8787")).ip, "203.0.113.9", "anybody else is who connected");
        assert_eq!(client(&h, peer("[::ffff:203.0.113.9]:50000", "[::]:8787")).ip, "203.0.113.9");
        assert_eq!(client(&header::HeaderMap::new(), peer("127.0.0.1:50000", "127.0.0.1:8787")).ip, "local");
    }
}
