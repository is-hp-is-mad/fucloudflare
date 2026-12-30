//! Every route of the management API as data: method, path, a one-line
//! summary and the section of `docs/api.md` that documents it. What a
//! route needs (the permission group of an API token, the lowest panel
//! role) is not written here but worked out from the checks the API itself
//! makes (`crate::tokens::need`, `crate::api::permitted`,
//! `crate::tenancy::admins_only`), so it cannot say otherwise than they do.
//!
//! This table is what `GET /client/v4/api_catalogue` answers and what the
//! MCP endpoint (crate::mcp) offers agents. The tests below keep it true:
//! every `.route(` of `src/api.rs` must be in it (or in [`INTERNAL`], with
//! the reason), every entry must be a route the router answers, and every
//! entry must be documented in its section of `docs/api.md`. A new route is
//! one line here plus its line in the document.

use serde_json::{json, Value};

/// One route of the API.
pub struct Route {
    /// `GET`, `POST`, `PUT`, `PATCH` or `DELETE`.
    pub method: &'static str,
    /// Below `/client/v4`, with the router's `{name}` placeholders.
    pub path: &'static str,
    /// What it does, in one line.
    pub summary: &'static str,
    /// The heading of `docs/api.md` it is documented under.
    pub section: &'static str,
}

/// A route of `src/api.rs` that is not part of the documented API.
pub struct Internal {
    /// The method, or `ANY` for a route that takes every method.
    pub method: &'static str,
    /// The path as the router has it (the panel's own routes are not below `/client/v4`).
    pub path: &'static str,
    /// Why it is left out of the catalogue.
    pub reason: &'static str,
}

/// Routes of `src/api.rs` that are not in [`ROUTES`], and why.
pub static INTERNAL: &[Internal] = &[
    Internal { method: "GET", path: "/", reason: "the panel's page, not part of the API" },
    Internal { method: "GET", path: "/fonts/{name}", reason: "the panel's typefaces" },
    Internal { method: "GET", path: "/mcp/authorize.js", reason: "the script of the agent authorize page" },
    Internal { method: "GET", path: "/panel/live", reason: "the panel's live channel: a WebSocket that says when something changed (crate::panel_live)" },
    Internal { method: "GET", path: "/.well-known/oauth-protected-resource", reason: "OAuth metadata for MCP clients (\"MCP\" in docs/api.md)" },
    Internal { method: "GET", path: "/.well-known/oauth-protected-resource/client/v4/mcp", reason: "OAuth metadata for MCP clients (\"MCP\" in docs/api.md)" },
    Internal { method: "GET", path: "/.well-known/oauth-authorization-server", reason: "OAuth metadata for MCP clients (\"MCP\" in docs/api.md)" },
    Internal { method: "GET", path: "/.well-known/oauth-authorization-server/client/v4/mcp", reason: "OAuth metadata for MCP clients (\"MCP\" in docs/api.md)" },
    Internal {
        method: "ANY",
        path: "/client/v4/accounts/{account_id}/{*rest}",
        reason: "Cloudflare's account-level paths: the same routes as below /client/v4 (see \"API tokens\" in docs/api.md)",
    },
    Internal { method: "GET", path: "/replication/state", reason: "between nodes, with the fleet token (\"Between nodes\")" },
    Internal { method: "POST", path: "/replication/report", reason: "between nodes, with the fleet token (\"Between nodes\")" },
    Internal { method: "GET", path: "/replication/sync", reason: "between nodes, with the fleet token or an accelerate credential (\"Between nodes\")" },
    Internal { method: "POST", path: "/replication/sync", reason: "between nodes, with the fleet token or an accelerate credential (\"Between nodes\")" },
    Internal { method: "GET", path: "/replication/whoami", reason: "between nodes, with the fleet token or an accelerate credential (\"Between nodes\")" },
    Internal { method: "GET", path: "/replication/reqlog", reason: "between nodes, with the fleet token (\"Between nodes\"): one node's page of a zone's request log" },
    Internal { method: "GET", path: "/replication/view", reason: "between nodes, with the fleet token (\"Between nodes\"): what one node keeps for itself, asked when somebody looks" },
    Internal { method: "POST", path: "/replication/view", reason: "between nodes, with the fleet token (\"Between nodes\"): an Analytics Engine query for one node's own points, or URLs for a node to fetch into its cache" },
    Internal { method: "POST", path: "/replication/mail", reason: "between nodes, with the fleet token (\"Between nodes\"): a message handed to a mail sending node to send out" },
    Internal { method: "POST", path: "/replication/storage", reason: "between nodes, with the fleet token or an accelerate credential (\"Between nodes\")" },
];

macro_rules! routes {
    ($( $section:literal { $( $method:ident $path:literal $summary:literal ; )* } )*) => {
        /// The documented routes, by section of `docs/api.md`.
        pub static ROUTES: &[Route] = &[ $( $( Route { method: stringify!($method), path: $path, summary: $summary, section: $section }, )* )* ];
    };
}

routes! {
    "For agents" {
        GET "/api_catalogue" "This list: every route with the permission it needs, its summary and its section of the API document";
        POST "/mcp" "The MCP endpoint (Streamable HTTP, JSON answers): tools that call this API with the caller's credentials";
        GET "/mcp" "Answered 405: the MCP endpoint keeps no event stream";
        DELETE "/mcp" "Answered 405: the MCP endpoint keeps no sessions";
        POST "/mcp/register" "An MCP client registers itself (RFC 7591): its name and where to send the browser back";
        GET "/mcp/authorize" "The page where an agent's owner signs in to the panel again and allows the agent";
        POST "/mcp/authorize/approve" "Allow (or turn away) an agent, with a panel session opened in the last ten minutes";
        POST "/mcp/token" "Trade the code and its PKCE verifier for the agent's grant (90 days, MCP only)";
    }
    "API tokens" {
        GET "/user/tokens" "List your API tokens";
        POST "/user/tokens" "Create an API token; the answer carries its value, shown this once";
        GET "/user/tokens/verify" "Check the token the request is made with";
        GET "/user/tokens/permission_groups" "The permission groups a token's policies can give";
        GET "/user/tokens/{token_id}" "One of your API tokens";
        PUT "/user/tokens/{token_id}" "Replace a token's name, policies, condition and dates (the value stays)";
        DELETE "/user/tokens/{token_id}" "Delete an API token";
        PUT "/user/tokens/{token_id}/value" "Roll a token: a new value, the old one stops working";
        POST "/account/api_key" "Make, roll or remove your Global API Key";
        GET "/user" "Who the credentials belong to";
        GET "/accounts" "The one account (tools look up its id)";
        GET "/accounts/{account_id}" "The one account by its id";
    }
    "Signing in (no credentials needed)" {
        GET "/auth/status" "Whether the panel is set up, and this node's role";
        POST "/auth/setup" "Create the first administrator (only while there is none, with the node's API token)";
        POST "/auth/login" "Sign in with e-mail and password: a session, or a second step";
        POST "/auth/second_step" "Finish signing in with a TOTP code, a backup code or a passkey";
        POST "/auth/passkey/begin" "A challenge for signing in with a passkey alone";
        POST "/auth/passkey/finish" "Sign in with a passkey assertion";
        GET "/auth/oauth/login" "Start single sign-on with the configured OIDC provider";
        GET "/auth/oauth/callback" "Where the OIDC provider sends the browser back";
        POST "/auth/oauth/handoff" "Trade the single sign-on cookie for a session";
    }
    "Your account (panel sessions only)" {
        GET "/account" "Who is signed in: sessions, passkeys, two-step verification";
        POST "/account/logout" "Sign this session out";
        POST "/account/password" "Change your password";
        POST "/account/totp/begin" "Start setting up an authenticator app";
        POST "/account/totp/enable" "Turn the authenticator app on; answers ten backup codes";
        POST "/account/two_factor/disable" "Turn two-step verification off";
        POST "/account/backup_codes" "Ten new backup codes (the old ones stop working)";
        POST "/account/passkeys/begin" "Options for registering a passkey";
        POST "/account/passkeys" "Register a passkey";
        DELETE "/account/passkeys/{id}" "Remove a passkey";
        DELETE "/account/sessions/{id}" "Sign one of your sessions out";
    }
    "Users, single sign-on and the audit trail (admins)" {
        GET "/users" "List the panel's users";
        POST "/users" "Add a user with a role";
        PATCH "/users/{id}" "Change a user's role, disable them, reset their password or two-step verification";
        DELETE "/users/{id}" "Remove a user";
        GET "/oauth/config" "The OIDC provider for single sign-on (the secret masked)";
        PUT "/oauth/config" "Set the single sign-on configuration";
        GET "/audit" "The last 300 sign-ins, account and user changes and node actions";
    }
    "Zones and DNS records" {
        GET "/zones" "List zones (?name=, ?status=; paginated)";
        POST "/zones" "Add a zone";
        GET "/zones/{zone_id}" "One zone";
        PATCH "/zones/{zone_id}" "Change a zone's type, pause it, or give it to another user";
        DELETE "/zones/{zone_id}" "Delete a zone with everything in it";
        GET "/zones/{zone_id}/activation_check" "What is known of the zone's name servers at the registry";
        PUT "/zones/{zone_id}/activation_check" "Look at the zone's name servers at the registry now, and activate the zone when they are this fleet's";
        GET "/zones/{zone_id}/dns_records" "List DNS records (filters: type, name, content, proxied, ...; paginated)";
        POST "/zones/{zone_id}/dns_records" "Create a DNS record";
        POST "/zones/{zone_id}/dns_records/batch" "Delete, patch, replace and create DNS records in one request";
        GET "/zones/{zone_id}/dns_records/export" "The zone's records as a BIND zone file";
        POST "/zones/{zone_id}/dns_records/import" "Import records from a BIND zone file";
        GET "/zones/{zone_id}/dns_records/{record_id}" "One DNS record";
        PUT "/zones/{zone_id}/dns_records/{record_id}" "Replace a DNS record";
        PATCH "/zones/{zone_id}/dns_records/{record_id}" "Change the given fields of a DNS record";
        DELETE "/zones/{zone_id}/dns_records/{record_id}" "Delete a DNS record";
    }
    "Zone settings" {
        GET "/zones/{zone_id}/settings" "Every setting of a zone";
        GET "/zones/{zone_id}/settings/{name}" "One setting of a zone";
        PATCH "/zones/{zone_id}/settings/{name}" "Change one setting of a zone";
    }
    "AI crawlers" {
        GET "/zones/{zone_id}/bot_management" "Which AI crawlers are refused and asked off in robots.txt";
        PUT "/zones/{zone_id}/bot_management" "Change the AI crawler settings (as PATCH)";
        PATCH "/zones/{zone_id}/bot_management" "Change the AI crawler settings";
        GET "/zones/{zone_id}/bot_management/ai_crawlers" "The AI crawlers the edge knows";
    }
    "DNSSEC" {
        GET "/zones/{zone_id}/dnssec" "DNSSEC status and the DS record for the registrar";
        PATCH "/zones/{zone_id}/dnssec" "Turn DNSSEC on or off";
    }
    "DNS query counts" {
        GET "/zones/{zone_id}/dns_analytics" "The DNS queries this node answered for the zone (fleet=1: every node's, asked now and added up)";
    }
    "Cache" {
        POST "/zones/{zone_id}/purge_cache" "Purge the zone's cache: everything, files or prefixes";
        GET "/zones/{zone_id}/purge_cache/{purge_id}" "What a purge took on each node, as the nodes tell it";
        POST "/zones/{zone_id}/cache/prefetch" "Have every node fetch URLs of the zone into its cache now";
        GET "/zones/{zone_id}/cache/analysis" "What the cache did for the zone's latest requests here (fleet=1: on every node), and why the rest was not cached";
        POST "/warp/purge_cache" "Purge the edge's own /cdn-cgi/fucf-warp cache";
        GET "/warp/purge_cache/{purge_id}" "What a purge of that cache took on each node";
    }
    "Cache Reserve" {
        GET "/zones/{zone_id}/cache/cache_reserve" "Whether Cache Reserve is on";
        PATCH "/zones/{zone_id}/cache/cache_reserve" "Turn Cache Reserve on or off";
    }
    "Origins: health checks, weights and session affinity" {
        GET "/zones/{zone_id}/origins/health" "What this node's health checks say about the zone's origins (fleet=1: every node's, asked now)";
    }
    "Certificates" {
        GET "/zones/{zone_id}/ssl/certificate_packs" "List certificate packs (ACME certificates)";
        POST "/zones/{zone_id}/ssl/certificate_packs" "Order a certificate for some hosts";
        GET "/zones/{zone_id}/ssl/certificate_packs/{pack_id}" "One certificate pack";
        PATCH "/zones/{zone_id}/ssl/certificate_packs/{pack_id}" "Try ordering a certificate pack again now";
        DELETE "/zones/{zone_id}/ssl/certificate_packs/{pack_id}" "Delete a certificate pack";
        GET "/zones/{zone_id}/custom_certificates" "List uploaded certificates";
        POST "/zones/{zone_id}/custom_certificates" "Upload a certificate and its key";
        GET "/zones/{zone_id}/custom_certificates/{item_id}" "One uploaded certificate";
        PUT "/zones/{zone_id}/custom_certificates/{item_id}" "Replace an uploaded certificate";
        PATCH "/zones/{zone_id}/custom_certificates/{item_id}" "Change an uploaded certificate";
        DELETE "/zones/{zone_id}/custom_certificates/{item_id}" "Delete an uploaded certificate";
    }
    "Origin CA" {
        GET "/zones/{zone_id}/origin_ca" "The zone's own CA for origin certificates, if it has one";
        POST "/zones/{zone_id}/origin_ca" "Make the zone's origin CA";
        DELETE "/zones/{zone_id}/origin_ca" "Remove the zone's origin CA and its key";
        POST "/zones/{zone_id}/origin_ca/sign" "Sign a certificate for the origin";
    }
    "Custom hostnames (SSL for SaaS)" {
        GET "/zones/{zone_id}/custom_hostnames" "List custom hostnames";
        POST "/zones/{zone_id}/custom_hostnames" "Add a custom hostname";
        GET "/zones/{zone_id}/custom_hostnames/{item_id}" "One custom hostname, with its DCV delegation";
        PATCH "/zones/{zone_id}/custom_hostnames/{item_id}" "Change a custom hostname's origin";
        DELETE "/zones/{zone_id}/custom_hostnames/{item_id}" "Delete a custom hostname";
    }
    "Rules" {
        GET "/zones/{zone_id}/firewall/rules" "List firewall rules";
        POST "/zones/{zone_id}/firewall/rules" "Create a firewall rule";
        GET "/zones/{zone_id}/firewall/rules/{item_id}" "One firewall rule";
        PUT "/zones/{zone_id}/firewall/rules/{item_id}" "Replace a firewall rule";
        PATCH "/zones/{zone_id}/firewall/rules/{item_id}" "Change the given fields of a firewall rule";
        DELETE "/zones/{zone_id}/firewall/rules/{item_id}" "Delete a firewall rule";
        GET "/zones/{zone_id}/rate_limits" "List rate limits";
        POST "/zones/{zone_id}/rate_limits" "Create a rate limit";
        GET "/zones/{zone_id}/rate_limits/{item_id}" "One rate limit";
        PUT "/zones/{zone_id}/rate_limits/{item_id}" "Replace a rate limit";
        PATCH "/zones/{zone_id}/rate_limits/{item_id}" "Change the given fields of a rate limit";
        DELETE "/zones/{zone_id}/rate_limits/{item_id}" "Delete a rate limit";
        GET "/zones/{zone_id}/redirect_rules" "List redirect rules";
        POST "/zones/{zone_id}/redirect_rules" "Create a redirect rule";
        GET "/zones/{zone_id}/redirect_rules/{item_id}" "One redirect rule";
        PUT "/zones/{zone_id}/redirect_rules/{item_id}" "Replace a redirect rule";
        PATCH "/zones/{zone_id}/redirect_rules/{item_id}" "Change the given fields of a redirect rule";
        DELETE "/zones/{zone_id}/redirect_rules/{item_id}" "Delete a redirect rule";
        GET "/zones/{zone_id}/transform_rules" "List transform rules";
        POST "/zones/{zone_id}/transform_rules" "Create a transform rule";
        GET "/zones/{zone_id}/transform_rules/{item_id}" "One transform rule";
        PUT "/zones/{zone_id}/transform_rules/{item_id}" "Replace a transform rule";
        PATCH "/zones/{zone_id}/transform_rules/{item_id}" "Change the given fields of a transform rule";
        DELETE "/zones/{zone_id}/transform_rules/{item_id}" "Delete a transform rule";
        GET "/zones/{zone_id}/cache_rules" "List cache rules";
        POST "/zones/{zone_id}/cache_rules" "Create a cache rule";
        GET "/zones/{zone_id}/cache_rules/{item_id}" "One cache rule";
        PUT "/zones/{zone_id}/cache_rules/{item_id}" "Replace a cache rule";
        PATCH "/zones/{zone_id}/cache_rules/{item_id}" "Change the given fields of a cache rule";
        DELETE "/zones/{zone_id}/cache_rules/{item_id}" "Delete a cache rule";
        GET "/zones/{zone_id}/origin_rules" "List origin rules";
        POST "/zones/{zone_id}/origin_rules" "Create an origin rule";
        GET "/zones/{zone_id}/origin_rules/{item_id}" "One origin rule";
        PUT "/zones/{zone_id}/origin_rules/{item_id}" "Replace an origin rule";
        PATCH "/zones/{zone_id}/origin_rules/{item_id}" "Change the given fields of an origin rule";
        DELETE "/zones/{zone_id}/origin_rules/{item_id}" "Delete an origin rule";
    }
    "Rulesets" {
        GET "/zones/{zone_id}/rulesets" "The zone's phases that have rules (without the rules)";
        POST "/zones/{zone_id}/rulesets" "Create a phase's ruleset";
        GET "/zones/{zone_id}/rulesets/phases/{phase}/entrypoint" "One phase's rules";
        PUT "/zones/{zone_id}/rulesets/phases/{phase}/entrypoint" "Replace one phase's rules";
        GET "/zones/{zone_id}/rulesets/{ruleset_id}" "A ruleset by its id";
        PUT "/zones/{zone_id}/rulesets/{ruleset_id}" "Replace a ruleset's rules";
        DELETE "/zones/{zone_id}/rulesets/{ruleset_id}" "Remove all rules of a phase";
        POST "/zones/{zone_id}/rulesets/{ruleset_id}/rules" "Add one rule to a ruleset";
        PATCH "/zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule_id}" "Change one rule of a ruleset";
        DELETE "/zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule_id}" "Delete one rule of a ruleset";
    }
    "IP lists" {
        GET "/rules/lists" "List IP lists";
        POST "/rules/lists" "Create an IP list";
        GET "/rules/lists/bulk_operations/{operation_id}" "The state of a bulk change of list items (always completed)";
        GET "/rules/lists/{list_id}" "One IP list";
        PUT "/rules/lists/{list_id}" "Change an IP list's name or description";
        PATCH "/rules/lists/{list_id}" "Change an IP list's name or description";
        DELETE "/rules/lists/{list_id}" "Delete an IP list (refused while a rule uses it)";
        GET "/rules/lists/{list_id}/items" "The items of an IP list (?search=)";
        POST "/rules/lists/{list_id}/items" "Add items to an IP list";
        PUT "/rules/lists/{list_id}/items" "Replace all items of an IP list";
        DELETE "/rules/lists/{list_id}/items" "Delete items of an IP list";
        GET "/rules/lists/{list_id}/items/{item_id}" "One item of an IP list";
    }
    "Security events" {
        GET "/zones/{zone_id}/security/events" "The zone's newest security events from the whole fleet";
        GET "/zones/{zone_id}/security/events/search" "Filter, search and page the zone's security events, with the values each filter can take";
        GET "/zones/{zone_id}/security/bans" "Who the automatic firewall banned or blocked, ranked by IP, ASN or country";
        GET "/zones/{zone_id}/security/scraping" "How many pages a client may read now under the scraping limit, and who is held back here (fleet=1: on every node)";
        POST "/zones/{zone_id}/firewall/waf/score" "Score a request with the zone's managed ruleset (sensitivity, exceptions), sending nothing";
    }
    "Access" {
        GET "/access/settings" "The account's Access settings: the OpenID Connect provider visitors sign in with (the client secret is never returned)";
        PUT "/access/settings" "Replace the Access settings";
        PATCH "/access/settings" "Change some Access settings (an absent client secret keeps the stored one)";
        POST "/access/settings/test" "Fetch the provider's discovery document now, to check the settings (nothing saved)";
        POST "/access/settings/builtin" "Use the fleet's built-in auth service as the provider: register the client fucf-access there and save the settings";
        GET "/access/keys" "The public keys Access signs sessions with";
        POST "/access/keys/rotate" "A new signing key; the old one stays valid for a grace period";
        GET "/access/rules" "The sign-in rules: what an account that signs in in a given way has to pass besides, app by app";
        PUT "/access/rules" "Replace the sign-in rules; one that would shut every administrator out is refused (409) until sent with confirm";
        POST "/access/rules/check" "What saving these sign-in rules would do, account by account (nothing saved)";
        POST "/access/rules/test" "What happens when an account signs in to an app in a given way, and which rule decides (nothing saved)";
        GET "/access/people" "The accounts of the built-in auth service, with the ways to sign in and the steps each has";
        GET "/access/people/{id}/sessions" "Where an account is signed in at the built-in auth service, and how";
        POST "/access/people/{id}/end" "End everything an account has open: at the auth service, at Access and in the panel";
        POST "/access/people/{id}/enroll" "Let an account set up a step it lacks for a while, though a rule asks for it";
        GET "/access/log" "The latest decisions on sign-ins (fleet=1: of every node)";
        GET "/zones/{zone_id}/access/apps" "List the zone's Access applications (hosts and paths that need a sign-in)";
        POST "/zones/{zone_id}/access/apps" "Create an Access application";
        GET "/zones/{zone_id}/access/apps/{item_id}" "One Access application";
        PUT "/zones/{zone_id}/access/apps/{item_id}" "Replace an Access application";
        PATCH "/zones/{zone_id}/access/apps/{item_id}" "Change an Access application";
        DELETE "/zones/{zone_id}/access/apps/{item_id}" "Delete an Access application";
    }
    "Vulnerability patches" {
        GET "/vuln_patches" "The vulnerability patches' settings and the status of their feeds";
        PATCH "/vuln_patches" "Change the vulnerability patches' settings (on/off, actions, feed URLs, interval, probation)";
        GET "/vuln_patches/status" "How the last fetches of the feeds went: when, by which node, counts and errors";
        POST "/vuln_patches/refresh" "Ask for a fetch of the feeds now";
        GET "/vuln_patches/rules" "The rules made from the feeds (?search=, ?cve=, ?kev=, ?action=, ?hits=, ?on_probation=)";
        GET "/vuln_patches/rules/{rule_id}" "One rule: its signatures, provenance, action and hits";
        PATCH "/vuln_patches/rules/{rule_id}" "Disable a rule or give it an action of its own";
    }
    "Page Shield" {
        GET "/zones/{zone_id}/page_shield" "Page Shield settings";
        PATCH "/zones/{zone_id}/page_shield" "Change Page Shield settings";
        PUT "/zones/{zone_id}/page_shield" "Change Page Shield settings (as PATCH)";
        GET "/zones/{zone_id}/page_shield/scripts" "The scripts the zone's pages load";
        GET "/zones/{zone_id}/page_shield/scripts/{script_id}" "One script the zone's pages load";
    }
    "Leaked credential checks" {
        GET "/zones/{zone_id}/leaked-credential-checks" "Which logins are checked against leaked passwords";
        POST "/zones/{zone_id}/leaked-credential-checks" "Change leaked credential checks";
        PATCH "/zones/{zone_id}/leaked-credential-checks" "Change leaked credential checks";
    }
    "Signed URLs" {
        GET "/zones/{zone_id}/signed_urls" "The paths that need a signature, and the keys";
        PATCH "/zones/{zone_id}/signed_urls" "Set the paths that need a signature";
        GET "/zones/{zone_id}/signed_urls/keys" "List signing keys (without secrets)";
        POST "/zones/{zone_id}/signed_urls/keys" "Make a signing key; its secret is shown this once";
        GET "/zones/{zone_id}/signed_urls/keys/{key_id}" "One signing key (without its secret)";
        PATCH "/zones/{zone_id}/signed_urls/keys/{key_id}" "Retire or reactivate a signing key";
        DELETE "/zones/{zone_id}/signed_urls/keys/{key_id}" "Delete a signing key";
    }
    "Snippets" {
        GET "/zones/{zone_id}/snippets" "List snippets";
        POST "/zones/{zone_id}/snippets" "Create a snippet";
        GET "/zones/{zone_id}/snippets/{item_id}" "One snippet";
        PUT "/zones/{zone_id}/snippets/{item_id}" "Replace a snippet";
        PATCH "/zones/{zone_id}/snippets/{item_id}" "Change the given fields of a snippet";
        DELETE "/zones/{zone_id}/snippets/{item_id}" "Delete a snippet";
    }
    "Managed Transforms" {
        GET "/zones/{zone_id}/managed_headers" "Managed Transforms and whether each is on";
        PATCH "/zones/{zone_id}/managed_headers" "Turn Managed Transforms on or off";
        DELETE "/zones/{zone_id}/managed_headers" "Turn every Managed Transform off";
    }
    "Workers" {
        GET "/workers/scripts" "List Workers scripts";
        GET "/workers/limits" "The CPU limits and quotas, and what your account uses of them";
        PATCH "/workers/limits" "Change some of the CPU limits and quotas (administrators)";
        PUT "/workers/limits" "Change some of the CPU limits and quotas (administrators)";
        GET "/workers/scripts/{name}" "A script's JavaScript source (not for viewers)";
        PUT "/workers/scripts/{name}" "Upload a script: JavaScript source, or a wrangler-style multipart form";
        DELETE "/workers/scripts/{name}" "Delete a script";
        GET "/workers/scripts/{name}/settings" "A script's variables, bindings and crons";
        PATCH "/workers/scripts/{name}/settings" "Change a script's variables, bindings and crons";
        POST "/workers/scripts/{name}/scheduled" "Run a script's scheduled() handler now";
        GET "/workers/services/{name}" "A script as a service (what wrangler deploy asks)";
        GET "/workers/workers/{name}" "A script as a worker (what wrangler deploy asks)";
        GET "/workers/subdomain" "Answered 404: there is no workers.dev subdomain";
        GET "/workers/scripts/{name}/subdomain" "Always off: there is no workers.dev subdomain";
        POST "/workers/scripts/{name}/subdomain" "Accepts only off: there is no workers.dev subdomain";
        GET "/workers/scripts/{name}/secrets" "Always empty: variables are plain text, in the settings";
        GET "/workers/scripts/{name}/schedules" "A script's crons";
        PUT "/workers/scripts/{name}/schedules" "Replace a script's crons";
        PUT "/workers/scripts/{name}/routes" "Replace a script's routes";
        GET "/workers/scripts/{name}/deployments" "Always empty: there are no versions";
        POST "/workers/scripts/{name}/deployments" "Answered 400: there are no versions";
        POST "/workers/scripts/{name}/versions" "Answered 400: there are no versions";
        GET "/zones/{zone_id}/workers/routes" "List the zone's Workers routes";
        POST "/zones/{zone_id}/workers/routes" "Route a URL pattern of the zone to a script";
        GET "/zones/{zone_id}/workers/routes/{item_id}" "One Workers route";
        PUT "/zones/{zone_id}/workers/routes/{item_id}" "Replace a Workers route";
        PATCH "/zones/{zone_id}/workers/routes/{item_id}" "Change a Workers route";
        DELETE "/zones/{zone_id}/workers/routes/{item_id}" "Delete a Workers route";
    }
    "Worker custom domains" {
        GET "/workers/domains" "List Workers custom domains (filters: hostname, service, zone_id, zone_name)";
        PUT "/workers/domains" "Attach a host name to a script, with its DNS record";
        GET "/workers/domains/records" "List Workers custom domains (as wrangler asks)";
        GET "/workers/domains/records/{domain_id}" "One Workers custom domain (as wrangler asks)";
        GET "/workers/domains/{domain_id}" "One Workers custom domain";
        DELETE "/workers/domains/{domain_id}" "Detach a custom domain and remove its record";
        POST "/workers/scripts/{name}/domains/changeset" "What wrangler would change in a script's custom domains";
        PUT "/workers/scripts/{name}/domains/records" "Set a script's custom domains (as wrangler deploy does)";
    }
    "Workers KV" {
        GET "/kv/namespaces" "List KV namespaces";
        POST "/kv/namespaces" "Create a KV namespace";
        GET "/kv/namespaces/{ns_id}" "One KV namespace";
        PATCH "/kv/namespaces/{ns_id}" "Rename a KV namespace";
        DELETE "/kv/namespaces/{ns_id}" "Delete a KV namespace with its keys";
        GET "/kv/namespaces/{ns_id}/keys" "List keys (?prefix=, ?limit=, ?cursor=)";
        GET "/kv/namespaces/{ns_id}/values/{key}" "A value, as it was stored";
        PUT "/kv/namespaces/{ns_id}/values/{key}" "Store a value (the body); ?expiration=, ?expiration_ttl=, ?metadata=";
        DELETE "/kv/namespaces/{ns_id}/values/{key}" "Delete a key";
        GET "/kv/namespaces/{ns_id}/primary" "Which node takes the namespace's writes";
        PUT "/kv/namespaces/{ns_id}/primary" "Send the namespace's writes to another node";
    }
    "D1" {
        GET "/d1/database" "List D1 databases";
        POST "/d1/database" "Create a D1 database";
        GET "/d1/database/{db_id}" "One D1 database";
        DELETE "/d1/database/{db_id}" "Delete a D1 database";
        POST "/d1/database/{db_id}/query" "Run SQL; rows as objects";
        POST "/d1/database/{db_id}/raw" "Run SQL; rows as arrays";
        GET "/d1/database/{db_id}/primary" "Which node is the database's primary";
        PUT "/d1/database/{db_id}/primary" "Move the database's primary to another node";
    }
    "Hyperdrive (PostgreSQL)" {
        GET "/hyperdrive/configs" "List Hyperdrive configs (never their passwords)";
        POST "/hyperdrive/configs" "Create a Hyperdrive config";
        GET "/hyperdrive/configs/{hyperdrive_id}" "One Hyperdrive config, with this node's pool";
        PUT "/hyperdrive/configs/{hyperdrive_id}" "Replace a Hyperdrive config";
        PATCH "/hyperdrive/configs/{hyperdrive_id}" "Change the given fields of a Hyperdrive config";
        DELETE "/hyperdrive/configs/{hyperdrive_id}" "Delete a Hyperdrive config (refused while a Worker is bound to it)";
    }
    "Workflows" {
        GET "/workflows" "List workflows, with their instances counted by status";
        GET "/workflows/{name}" "One workflow";
        PUT "/workflows/{name}" "Create or change a workflow";
        DELETE "/workflows/{name}" "Delete a workflow and all its instances";
        GET "/workflows/{name}/instances" "A workflow's instances, newest first (?status=)";
        POST "/workflows/{name}/instances" "Start an instance of a workflow";
        GET "/workflows/{name}/instances/{id}" "One instance: status, params, output, error and steps";
        PATCH "/workflows/{name}/instances/{id}/status" "Pause, resume, terminate or restart an instance";
    }
    "The built-in auth service (OAuth 2.0 / OIDC)" {
        GET "/auth_service" "The built-in OIDC provider's settings and status (secret names only, never values)";
        PUT "/auth_service" "Turn the built-in OIDC provider on or off, set its host, vars and secrets";
        POST "/auth_service/migrate" "Copy an auth Worker's KV, D1, vars and secrets into the built-in provider and move its host (dry_run first)";
        POST "/auth_service/rollback" "Give the host back to the Worker the provider was migrated from";
        GET "/auth_service/clients" "The provider's apps, with who may sign in to each and how";
        POST "/auth_service/clients" "Register an app (OAuth / OIDC client); a confidential one's secret is answered this once";
        PATCH "/auth_service/clients/{client_id}" "Change an app's redirect URIs (the whole list)";
        POST "/auth_service/clients/{client_id}/secret" "A confidential app's new secret, answered this once (the old one stops working)";
        PATCH "/auth_service/clients/{client_id}/policy" "Change who may sign in to one app (list, URL), with which methods and second step";
    }
    "Workers Analytics Engine" {
        POST "/analytics_engine/sql" "Query this node's Analytics Engine data points with SQL (read-only; node=NAME: that node's, fleet=1: every node's)";
        GET "/analytics_engine/status" "This node's Analytics Engine: datasets, retention, size, counters (fleet=1: every node's)";
    }
    "E-mail routing" {
        GET "/email/status" "This node's SMTP listener, host names, relay and recent activity (fleet=1: every node's, asked now and merged)";
        POST "/email/test" "Send a short test message to an address, the way the fleet sends its own mail";
        GET "/zones/{zone_id}/email" "The zone's e-mail routing: rules, MX, SPF and DKIM";
        PATCH "/zones/{zone_id}/email" "Set, change or remove the zone's DKIM key";
        GET "/zones/{zone_id}/email/rules" "List e-mail routing rules";
        POST "/zones/{zone_id}/email/rules" "Create an e-mail routing rule";
        GET "/zones/{zone_id}/email/rules/{item_id}" "One e-mail routing rule";
        PUT "/zones/{zone_id}/email/rules/{item_id}" "Replace an e-mail routing rule";
        PATCH "/zones/{zone_id}/email/rules/{item_id}" "Change the given fields of an e-mail routing rule";
        DELETE "/zones/{zone_id}/email/rules/{item_id}" "Delete an e-mail routing rule";
        GET "/email/routing/addresses" "List the addresses mail may be forwarded to (also under /accounts/{account_id})";
        POST "/email/routing/addresses" "Add a destination address and mail it the link that verifies it";
        GET "/email/routing/addresses/{id}" "One destination address";
        PATCH "/email/routing/addresses/{id}" "Set an address verified or not (administrators)";
        DELETE "/email/routing/addresses/{id}" "Remove a destination address";
        GET "/email/verify" "The page the verification link opens: a button";
        POST "/email/verify" "Verify a destination address (the link's id and secret)";
    }
    "Spectrum" {
        GET "/zones/{zone_id}/spectrum/apps" "List Spectrum applications (TCP/UDP proxying)";
        POST "/zones/{zone_id}/spectrum/apps" "Create a Spectrum application";
        GET "/zones/{zone_id}/spectrum/apps/{item_id}" "One Spectrum application";
        PUT "/zones/{zone_id}/spectrum/apps/{item_id}" "Replace a Spectrum application";
        PATCH "/zones/{zone_id}/spectrum/apps/{item_id}" "Change the given fields of a Spectrum application";
        DELETE "/zones/{zone_id}/spectrum/apps/{item_id}" "Delete a Spectrum application";
    }
    "Analytics" {
        GET "/analytics" "Traffic of every zone you may see (?since=)";
        GET "/zones/{zone_id}/analytics" "Traffic of one zone (?since=, ?step=)";
    }
    "Web Analytics" {
        GET "/zones/{zone_id}/web_analytics" "Whether the zone's pages carry the Web Analytics beacon";
        PATCH "/zones/{zone_id}/web_analytics" "Turn Web Analytics on or off";
        PUT "/zones/{zone_id}/web_analytics" "Turn Web Analytics on or off (as PATCH)";
        GET "/zones/{zone_id}/web_analytics/summary" "Page views of a range of days (?since=, ?until=, ?limit=)";
    }
    "Request log" {
        GET "/zones/{zone_id}/logs/requests" "The zone's newest requests; fleet=1 merges every node's (filters: status, host, path, ip, node; cursor)";
        GET "/zones/{zone_id}/logpush/jobs" "List log push jobs";
        POST "/zones/{zone_id}/logpush/jobs" "Create a log push job";
        GET "/zones/{zone_id}/logpush/jobs/{item_id}" "One log push job";
        PUT "/zones/{zone_id}/logpush/jobs/{item_id}" "Replace a log push job";
        PATCH "/zones/{zone_id}/logpush/jobs/{item_id}" "Change the given fields of a log push job";
        DELETE "/zones/{zone_id}/logpush/jobs/{item_id}" "Delete a log push job";
    }
    "Waiting rooms" {
        GET "/zones/{zone_id}/waiting_rooms" "List waiting rooms";
        POST "/zones/{zone_id}/waiting_rooms" "Create a waiting room";
        GET "/zones/{zone_id}/waiting_rooms/{item_id}" "One waiting room";
        PUT "/zones/{zone_id}/waiting_rooms/{item_id}" "Replace a waiting room";
        PATCH "/zones/{zone_id}/waiting_rooms/{item_id}" "Change the given fields of a waiting room";
        DELETE "/zones/{zone_id}/waiting_rooms/{item_id}" "Delete a waiting room";
    }
    "API Shield" {
        GET "/zones/{zone_id}/api_gateway/operations" "List the zone's API operations";
        POST "/zones/{zone_id}/api_gateway/operations" "Add API operations (one, or a list of up to 2000)";
        DELETE "/zones/{zone_id}/api_gateway/operations" "Delete several API operations";
        GET "/zones/{zone_id}/api_gateway/operations/{item_id}" "One API operation";
        PUT "/zones/{zone_id}/api_gateway/operations/{item_id}" "Replace an API operation";
        PATCH "/zones/{zone_id}/api_gateway/operations/{item_id}" "Change an API operation";
        DELETE "/zones/{zone_id}/api_gateway/operations/{item_id}" "Delete an API operation";
        GET "/zones/{zone_id}/api_gateway/settings/schema_validation" "What API Shield does with requests that break the schema";
        PUT "/zones/{zone_id}/api_gateway/settings/schema_validation" "Change what API Shield does with requests that break the schema";
        PATCH "/zones/{zone_id}/api_gateway/settings/schema_validation" "Change what API Shield does with requests that break the schema";
        POST "/zones/{zone_id}/api_gateway/openapi" "Import the operations of an OpenAPI 3 document";
    }
    "The fleet" {
        GET "/system" "This node: role, build, configuration version, name servers, sync state";
        GET "/system/settings" "The fleet's own settings: the deployment's name and the name servers, with the node that answers for each";
        PUT "/system/settings" "Change the fleet's own settings";
        PATCH "/system/settings" "Change the fleet's own settings";
        POST "/system/settings/apply_name_servers" "Give every zone the name servers in effect";
        GET "/fleet" "Every node in detail: health, version, traffic, sync and release state";
        POST "/fleet/{node}/actions" "Restart a node or purge its cache";
        POST "/fleet/{node}/detect/apply" "Take fields a node detected about itself (colo, ipv4, ipv6, continents, dc) into its record";
        GET "/fleet/airports" "Look up an airport by IATA code (?code=) or the nearest ones to a point (?lat=&lon=)";
        POST "/fleet/locate" "Where an address is: place, nearest airport, suggested colo, dc and continents";
        GET "/fleet/security" "The fleet's security settings: strict relays and revoked accelerate credentials";
        PUT "/fleet/security" "Change the fleet's security settings";
        PATCH "/fleet/security" "Change the fleet's security settings";
        GET "/fleet/updates" "Rolling updates from GitHub releases: settings, what the coordinator found, the roll-outs";
        PUT "/fleet/updates" "Change the settings of rolling updates from GitHub releases";
        PATCH "/fleet/updates" "Change the settings of rolling updates from GitHub releases";
        POST "/fleet/updates/check" "Look at GitHub for a new release now (on the coordinator)";
        POST "/fleet/updates/retry" "Roll out again a release whose roll-out failed";
        GET "/nodes" "List the configured nodes";
        POST "/nodes" "Add a node";
        GET "/nodes/{node_id}" "One configured node";
        PUT "/nodes/{node_id}" "Change a node";
        PATCH "/nodes/{node_id}" "Change a node";
        DELETE "/nodes/{node_id}" "Remove a node";
        GET "/steering" "List steering rules";
        POST "/steering" "Create a steering rule";
        GET "/steering/test" "Where an address would be steered, and its threat score (?ip=, ?ua=)";
        GET "/steering/measured" "The handshake round trips the nodes measured";
        PUT "/steering/{rule_id}" "Change a steering rule";
        PATCH "/steering/{rule_id}" "Change a steering rule";
        DELETE "/steering/{rule_id}" "Delete a steering rule";
        GET "/proxy/rules" "List the nodes' local reverse proxy rules";
        POST "/proxy/rules" "Create a local proxy rule";
        POST "/proxy/rules/caddy_import" "Turn a Caddyfile into proxy rules (apply: save them)";
        GET "/proxy/rules/{rule_id}" "One local proxy rule";
        PUT "/proxy/rules/{rule_id}" "Change a local proxy rule";
        PATCH "/proxy/rules/{rule_id}" "Change a local proxy rule";
        DELETE "/proxy/rules/{rule_id}" "Delete a local proxy rule";
        GET "/releases" "The binary each node runs, and the roll-out";
        PUT "/releases/{sha256}" "Roll out a signed binary (the body)";
        DELETE "/releases/{sha256}" "Take a roll-out back";
        GET "/releases/{sha256}/binary" "A rolled-out binary, for peers";
    }
    "Tunnels" {
        GET "/cfd_tunnel" "List tunnels (also under /accounts/{account_id}/cfd_tunnel)";
        POST "/cfd_tunnel" "Create a tunnel; the answer holds its token, shown this once";
        GET "/cfd_tunnel/{tunnel_id}" "One tunnel and whether a client is connected";
        PUT "/cfd_tunnel/{tunnel_id}" "Change a tunnel (as PATCH)";
        PATCH "/cfd_tunnel/{tunnel_id}" "Change a tunnel";
        DELETE "/cfd_tunnel/{tunnel_id}" "Delete a tunnel (refused while a DNS record routes to it)";
        GET "/cfd_tunnel/{tunnel_id}/configurations" "A tunnel's ingress rules";
        PUT "/cfd_tunnel/{tunnel_id}/configurations" "Replace a tunnel's ingress rules; connected clients get them at once";
        GET "/cfd_tunnel/{tunnel_id}/token" "Always 400: tokens are not kept, rotate to get a new one";
        POST "/cfd_tunnel/{tunnel_id}/token" "Rotate a tunnel's token: the answer is the new token, the old one stops working";
        GET "/cfd_tunnel/{tunnel_id}/connections" "The tunnel's client connections, per node";
    }
    "Backups" {
        GET "/backup" "Everything the fleet replicates as one gzipped JSON bundle (secrets included)";
    }
    "Alerts" {
        GET "/alerts/channels" "List alert channels (secrets masked)";
        POST "/alerts/channels" "Create an alert channel (webhook, Telegram or e-mail)";
        GET "/alerts/channels/{channel_id}" "One alert channel";
        PUT "/alerts/channels/{channel_id}" "Change an alert channel (as PATCH)";
        PATCH "/alerts/channels/{channel_id}" "Change an alert channel";
        DELETE "/alerts/channels/{channel_id}" "Delete an alert channel";
        POST "/alerts/channels/{channel_id}/test" "Send one test message";
        GET "/alerts/active" "The alerts that fire now";
    }
    "Human-check widgets (Turnstile-like)" {
        GET "/challenges/widgets" "List human-check widgets (never their secrets)";
        POST "/challenges/widgets" "Create a widget; its secret is shown this once";
        GET "/challenges/widgets/{sitekey}" "One widget";
        PUT "/challenges/widgets/{sitekey}" "Change a widget (as PATCH)";
        PATCH "/challenges/widgets/{sitekey}" "Change a widget";
        DELETE "/challenges/widgets/{sitekey}" "Delete a widget";
        POST "/challenges/widgets/{sitekey}/rotate_secret" "Give a widget a new secret";
    }
}

/// The anchor GitHub gives a heading of `docs/api.md`: lower case, spaces
/// as hyphens, punctuation other than hyphens and underscores left out.
pub fn anchor(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
            _ => None,
        })
        .collect()
}

/// What a request with this method and path needs, from the API's own checks.
pub fn permission(method: &str, path: &str) -> Value {
    use crate::auth::Role;
    if path.starts_with("/auth/") || matches!(path, "/mcp/register" | "/mcp/authorize" | "/mcp/token" | "/email/verify") {
        return json!({ "credentials": "none", "token": null, "role": null, "scope": null });
    }
    let token = match crate::tokens::need(path) {
        crate::tokens::Need::Open => json!("any valid token"),
        crate::tokens::Need::Closed => Value::Null,
        _ if path.starts_with("/zones/{zone_id}/rulesets") => json!("the group of the phase's rules (see Rulesets)"),
        _ => match crate::tokens::needed_group(method, path) {
            Some(g) => json!(g.name),
            None => json!("any valid token"),
        },
    };
    let scope = crate::tokens::needed_group(method, path).map(|g| g.scope());
    let reads = matches!(method, "GET" | "HEAD");
    let parsed: axum::http::Method = method.parse().unwrap_or(axum::http::Method::GET);
    let role = [(Role::Viewer, "viewer"), (Role::Editor, "editor"), (Role::Admin, "admin")]
        .into_iter()
        .find(|(role, _)| crate::api::permitted(*role, &parsed, path) && (*role == Role::Admin || !crate::tenancy::admins_only(reads, path)))
        .map(|(_, name)| name);
    let credentials = if token.is_null() { "session" } else { "token" };
    json!({ "credentials": credentials, "token": token, "role": role, "scope": scope })
}

/// One route as `GET /api_catalogue` answers it.
pub fn entry(r: &Route) -> Value {
    json!({
        "method": r.method,
        "path": format!("/client/v4{}", r.path),
        "summary": r.summary,
        "permission": permission(r.method, r.path),
        "section": r.section,
        "doc": format!("fucf://docs/api.md#{}", anchor(r.section)),
    })
}

/// Every documented route, as `GET /api_catalogue` answers them.
pub fn entries() -> Vec<Value> {
    ROUTES.iter().map(entry).collect()
}

/// The routes with this method (any, if none) whose path, summary or
/// section holds every word of `search` (case ignored).
pub fn find(method: Option<&str>, search: Option<&str>) -> Vec<Value> {
    let words: Vec<String> = search.unwrap_or_default().split_whitespace().map(str::to_lowercase).collect();
    ROUTES
        .iter()
        .filter(|r| method.is_none_or(|m| m.trim().is_empty() || r.method.eq_ignore_ascii_case(m.trim())))
        .filter(|r| {
            let text = format!("{} {} {}", r.path, r.summary, r.section).to_lowercase();
            words.iter().all(|w| text.contains(w.as_str()))
        })
        .map(entry)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap};

    /// `{anything}` as `{}`, so that `{zone_id}` and `{id}` compare equal.
    fn shape(path: &str) -> String {
        let mut out = String::new();
        let mut depth = 0;
        for c in path.chars() {
            match c {
                '{' => {
                    if depth == 0 {
                        out.push_str("{}");
                    }
                    depth += 1;
                }
                '}' => depth -= 1,
                c if depth == 0 => out.push(c),
                _ => {}
            }
        }
        out
    }

    /// The text of a string literal starting at `s[0] == '"'`, and what follows it.
    fn literal(s: &str) -> Option<(String, &str)> {
        let rest = s.strip_prefix('"')?;
        let end = rest.find('"')?;
        Some((rest[..end].to_string(), &rest[end + 1..]))
    }

    /// The text from just after an opening parenthesis to its matching
    /// closing one (string literals in between taken as they are).
    fn balanced(s: &str) -> &str {
        let (mut depth, mut in_str) = (1, false);
        for (i, c) in s.char_indices() {
            match c {
                '"' => in_str = !in_str,
                '(' if !in_str => depth += 1,
                ')' if !in_str => {
                    depth -= 1;
                    if depth == 0 {
                        return &s[..i];
                    }
                }
                _ => {}
            }
        }
        panic!("unbalanced parentheses in src/api.rs");
    }

    /// Every (method, path) that `src/api.rs` registers, read from its
    /// source: the `.route(` calls (with a `let path = "..."` of the same
    /// function and `&format!("{path}/...")` worked out), and the six
    /// routes each `crud::<T>("...")` stands for. A route whose handler is
    /// not a `get(`/`post(`/... chain takes every method (`ANY`).
    fn routes_in_source() -> BTreeSet<(String, String)> {
        let src = include_str!("api.rs");
        // (the routes of the sign-in rules are in a file of their own, merged in by its router)
        assert!(src.contains(".merge(access_rules::routes())"));
        let mut found = routes_in(include_str!("api/access_rules.rs"), false);
        found.extend(routes_in(src, true));
        found
    }

    fn routes_in(src: &str, cruds: bool) -> BTreeSet<(String, String)> {
        // the tests below the router are not routes
        let src = &src[..src.find("#[cfg(test)]\nmod tests").or_else(|| src.find("#[cfg(test)]\npub(crate) mod tests")).expect("the tests module")];
        let crud_fn = src.find("fn crud<").unwrap_or(0);
        assert_eq!(crud_fn > 0, cruds, "fn crud");
        let crud_end = if cruds { crud_fn + src[crud_fn..].find("\n}\n").expect("end of fn crud") } else { 0 };
        let mut found = BTreeSet::new();
        let mut at = 0;
        while let Some(off) = src[at..].find(".route(") {
            let start = at + off;
            at = start + ".route(".len();
            // the latest `let path = "...";` before this call, in the same function
            let before = &src[..start];
            let fn_start = before.rfind("\nfn ").or_else(|| before.rfind("\npub fn ")).unwrap_or(0);
            let path_var: Option<String> = before[fn_start..].rfind("let path = \"").map(|i| literal(&before[fn_start + i + "let path = ".len()..]).unwrap().0);
            if (crud_fn..crud_end).contains(&start) {
                continue;
            }
            let call = balanced(&src[at..]);
            let call = call.trim_start();
            let (path, rest) = if let Some((p, rest)) = literal(call) {
                (p, rest)
            } else if let Some(f) = call.strip_prefix("&format!(") {
                let (p, rest) = literal(f).expect("format! with a literal");
                let var = path_var.clone().expect("a `let path` for format!");
                (p.replace("{path}", &var).replace("{{", "{").replace("}}", "}"), rest)
            } else if let Some(rest) = call.strip_prefix("path") {
                (path_var.clone().expect("a `let path`"), rest)
            } else {
                panic!("cannot read the path of .route({})", &call[..call.len().min(80)]);
            };
            // the methods: get( post( put( patch( delete(, alone or as `.x(` or `axum::routing::x(`
            let mut methods = vec![];
            let bytes = rest.as_bytes();
            for m in ["get", "post", "put", "patch", "delete"] {
                let needle = format!("{m}(");
                let mut from = 0;
                while let Some(i) = rest[from..].find(&needle) {
                    let i = from + i;
                    let prev = if i == 0 { b' ' } else { bytes[i - 1] };
                    if !(prev.is_ascii_alphanumeric() || prev == b'_') {
                        methods.push(m.to_ascii_uppercase());
                        break;
                    }
                    from = i + needle.len();
                }
            }
            if methods.is_empty() {
                methods.push("ANY".into());
            }
            for m in methods {
                found.insert((m, path.clone()));
            }
        }
        // crud::<T>("/x"): list and create at /x, the rest at /x/{item_id}
        let mut at = 0;
        while let Some(off) = src[at..].find("crud::<") {
            let start = at + off;
            at = start + 1;
            let after = &src[start..];
            let Some(open) = after.find(">(\"") else { continue };
            let (p, _) = literal(&after[open + 2..]).unwrap();
            for m in ["GET", "POST"] {
                found.insert((m.to_string(), p.clone()));
            }
            for m in ["GET", "PUT", "PATCH", "DELETE"] {
                found.insert((m.to_string(), format!("{p}/{{item_id}}")));
            }
        }
        found
    }

    #[test]
    fn every_route_of_the_router_is_in_the_catalogue_once_and_nothing_else_is() {
        let source = routes_in_source();
        assert!(source.len() > 300, "the parser found too few routes ({}): has the router's shape changed?", source.len());
        let mut listed = BTreeSet::new();
        for r in ROUTES {
            assert!(listed.insert((r.method.to_string(), r.path.to_string())), "{} {} is listed twice", r.method, r.path);
        }
        for i in INTERNAL {
            assert!(!i.reason.trim().is_empty(), "{} {} needs a reason", i.method, i.path);
            assert!(listed.insert((i.method.to_string(), i.path.to_string())), "{} {} is listed twice", i.method, i.path);
        }
        let missing: Vec<_> = source.difference(&listed).collect();
        assert!(missing.is_empty(), "routes of src/api.rs missing from crate::catalogue (add them to ROUTES, or INTERNAL with a reason): {missing:#?}");
        let stale: Vec<_> = listed.difference(&source).collect();
        assert!(stale.is_empty(), "catalogue entries that src/api.rs does not register: {stale:#?}");
    }

    #[test]
    fn the_route_parser_reads_every_shape_the_router_uses() {
        let source = routes_in_source();
        for (m, p) in [
            ("GET", "/zones/{zone_id}/firewall/rules"),
            ("DELETE", "/zones/{zone_id}/firewall/rules/{item_id}"),
            ("POST", "/zones/{zone_id}/api_gateway/openapi"),
            ("PATCH", "/zones/{zone_id}/custom_hostnames/{item_id}"),
            ("PUT", "/workers/scripts/{name}"),
            ("DELETE", "/account/passkeys/{id}"),
            ("ANY", "/client/v4/accounts/{account_id}/{*rest}"),
            ("POST", "/mcp"),
        ] {
            assert!(source.contains(&(m.to_string(), p.to_string())), "{m} {p} not found");
        }
        assert!(!source.contains(&("PUT".to_string(), "/zones/{zone_id}/custom_hostnames/{item_id}".to_string())), "custom hostnames have no PUT");
    }

    /// A path written in `docs/api.md`, as the route it stands for: below
    /// `/client/v4`, without a query, `{...}` as `{}`, and an account-level
    /// path (`/accounts/{account_id}/storage/kv/...`) as the one the API
    /// takes it for. `None` for something that is not an API path.
    fn doc_path(word: &str) -> Option<String> {
        let w = word.trim_matches(|c: char| matches!(c, '`' | ',' | ';' | ':' | '(' | ')' | '"' | '\''));
        let w = w.strip_prefix("$BASE").unwrap_or(w);
        let w = w.strip_prefix("/client/v4").unwrap_or(w);
        if !w.starts_with('/') || w.starts_with("//") {
            return None;
        }
        let w = w.split(['?', '[']).next().unwrap_or_default();
        let w = if w.len() > 1 { w.trim_end_matches('/') } else { w };
        let p = shape(w);
        if let Some(rest) = p.strip_prefix("/accounts/{}/") {
            let uri = format!("/client/v4/accounts/{}/{rest}", crate::tokens::account_id());
            let req = axum::http::Request::builder().uri(uri).body(axum::body::Body::empty()).unwrap();
            let mapped = crate::api::account_path(req).ok()?;
            return Some(mapped.uri().path().trim_start_matches("/client/v4").to_string());
        }
        Some(p)
    }

    fn methods_of(word: &str) -> Option<Vec<String>> {
        let w = word.trim_matches(|c: char| matches!(c, '`' | ',' | ';' | ':' | '(' | ')'));
        let ms: Vec<String> = w.split(['|', '/']).map(str::to_string).collect();
        (!w.is_empty() && ms.iter().all(|m| matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"))).then_some(ms)
    }

    /// What one line of the document documents. The line's words are read
    /// as `METHOD[|METHOD...] path [METHOD ...]`: methods before the first
    /// path are that path's (and those of any later path on the line that
    /// has none of its own); methods right after a path, before any other
    /// word, are that path's too (`GET /zones/{id}  PATCH  DELETE`).
    /// `CRUD /x` stands for list and create at `/x`, and the rest at `/x/{}`.
    fn documented_by(line: &str) -> Vec<(String, String)> {
        let words: Vec<&str> = line.split_whitespace().collect();
        let mut lead: Vec<String> = vec![];
        let mut paths: Vec<(String, Vec<String>)> = vec![];
        let mut crud = false;
        let mut trailing = false;
        for w in words {
            if let Some(ms) = methods_of(w) {
                match paths.last_mut() {
                    Some((_, own)) if trailing => own.extend(ms),
                    None => lead.extend(ms),
                    _ => {}
                }
            } else if w == "CRUD" && paths.is_empty() {
                crud = true;
            } else if let Some(p) = doc_path(w) {
                paths.push((p, vec![]));
                trailing = true;
                continue;
            }
            if methods_of(w).is_none() {
                trailing = false;
            }
        }
        let mut out = vec![];
        for (i, (p, own)) in paths.iter().enumerate() {
            if crud && i == 0 {
                for m in ["GET", "POST"] {
                    out.push((m.to_string(), p.clone()));
                }
                for m in ["GET", "PUT", "PATCH", "DELETE"] {
                    out.push((m.to_string(), format!("{p}/{{}}")));
                }
            }
            let ms: Vec<&String> = if i == 0 { lead.iter().chain(own).collect() } else if own.is_empty() { lead.iter().collect() } else { own.iter().collect() };
            for m in ms {
                out.push((m.clone(), p.clone()));
            }
        }
        out
    }

    #[test]
    fn the_document_line_reader_reads_the_styles_the_document_uses() {
        let has = |line: &str, m: &str, p: &str| documented_by(line).contains(&(m.to_string(), p.to_string()));
        assert!(has("GET    /zones/{id}  PATCH  DELETE", "PATCH", "/zones/{}"));
        assert!(has("GET    /zones/{id}  PATCH  DELETE", "GET", "/zones/{}"));
        assert!(!has("PUT    /rules/lists/{list_id}   what is given changes (PATCH too)", "PATCH", "/rules/lists/{}"));
        assert!(has("CRUD   /zones/{id}/firewall/rules   {\"expression\"}", "DELETE", "/zones/{}/firewall/rules/{}"));
        assert!(has("GET|PUT|PATCH /zones/{id}/api_gateway/settings/schema_validation", "PATCH", "/zones/{}/api_gateway/settings/schema_validation"));
        assert!(has("PUT/PATCH  /zones/{id}/bot_management", "PUT", "/zones/{}/bot_management"));
        assert!(has("GET    /accounts, /accounts/{id}   the one account", "GET", "/accounts/{}"));
        assert!(has("POST  /accounts/{account_id}/analytics_engine/sql   the SQL", "POST", "/analytics_engine/sql"));
        assert!(has("GET /zones?name=example.com&status=active", "GET", "/zones"));
        assert!(!has("the paths that need a signature; answers as GET", "GET", "/zones/{}/signed_urls"));
        assert!(documented_by("POST   https://{zone host}/cdn-cgi/rum   where browsers send beacons").is_empty());
    }

    /// The headings of the document, with the lines each one's section covers
    /// (up to the next heading of the same or a higher level).
    fn sections(doc: &str) -> HashMap<String, Vec<(usize, usize)>> {
        let lines: Vec<&str> = doc.lines().collect();
        let mut in_code = false;
        let mut heads = vec![];
        for (i, l) in lines.iter().enumerate() {
            if l.starts_with("```") {
                in_code = !in_code;
            }
            if !in_code && l.starts_with('#') {
                let level = l.chars().take_while(|c| *c == '#').count();
                heads.push((i, level, l[level..].trim().to_string()));
            }
        }
        let mut out: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
        for (k, (i, level, title)) in heads.iter().enumerate() {
            let end = heads[k + 1..].iter().find(|(_, l, _)| l <= level).map(|(j, _, _)| *j).unwrap_or(lines.len());
            out.entry(title.clone()).or_default().push((*i, end));
        }
        out
    }

    #[test]
    fn every_catalogue_route_is_documented_in_its_section_of_docs_api_md() {
        let doc = include_str!("../docs/api.md");
        let lines: Vec<&str> = doc.lines().collect();
        let sections = sections(doc);
        let mut problems = vec![];
        for r in ROUTES {
            let Some(ranges) = sections.get(r.section) else {
                problems.push(format!("{} {}: docs/api.md has no heading \"{}\"", r.method, r.path, r.section));
                continue;
            };
            if ranges.len() != 1 {
                problems.push(format!("{} {}: the heading \"{}\" is not unique, so its anchor is not either", r.method, r.path, r.section));
                continue;
            }
            let (from, to) = ranges[0];
            let want = (r.method.to_string(), shape(r.path));
            if !lines[from..to].iter().any(|l| documented_by(l).contains(&want)) {
                problems.push(format!("{} {} is not documented under \"{}\" in docs/api.md", r.method, r.path, r.section));
            }
        }
        assert!(problems.is_empty(), "{} undocumented routes:\n{}", problems.len(), problems.join("\n"));
    }

    #[test]
    fn the_catalogue_says_what_each_route_needs_as_the_api_decides_it() {
        let find = |m: &str, p: &str| entries().into_iter().find(|e| e["method"] == m && e["path"] == format!("/client/v4{p}")).unwrap();
        let p = |m: &str, path: &str| find(m, path)["permission"].clone();
        assert_eq!(p("GET", "/zones/{zone_id}/dns_records")["token"], "DNS Read");
        assert_eq!(p("POST", "/zones/{zone_id}/dns_records")["token"], "DNS Write");
        assert_eq!(p("POST", "/zones/{zone_id}/dns_records")["scope"], "com.cloudflare.api.account.zone");
        assert_eq!(p("POST", "/zones/{zone_id}/dns_records")["role"], "editor");
        assert_eq!(p("GET", "/zones/{zone_id}/dns_records")["role"], "viewer");
        assert_eq!(p("POST", "/zones/{zone_id}/purge_cache")["token"], "Cache Purge");
        assert_eq!(p("PUT", "/workers/scripts/{name}")["token"], "Workers Scripts Write");
        assert_eq!(p("PUT", "/workers/scripts/{name}")["role"], "editor", "a user's own Workers are theirs to change");
        assert_eq!(p("POST", "/zones/{zone_id}/workers/routes")["role"], "editor", "routes to their own Workers in their own zones");
        assert_eq!(p("GET", "/workers/limits")["role"], "viewer");
        assert_eq!(p("PATCH", "/workers/limits")["role"], "admin", "the limits are the administrators' to change");
        assert_eq!(p("PUT", "/steering/{rule_id}")["role"], "admin", "other account-level writes are still the administrators'");
        assert_eq!(p("POST", "/analytics_engine/sql")["token"], "Account Analytics Read", "a query is a read sent as a POST");
        assert_eq!(p("GET", "/users")["token"], Value::Null);
        assert_eq!(p("GET", "/users")["credentials"], "session");
        assert_eq!(p("GET", "/users")["role"], "admin");
        assert_eq!(p("POST", "/auth/login")["credentials"], "none");
        assert_eq!(p("GET", "/api_catalogue")["token"], "any valid token");
        assert_eq!(p("POST", "/mcp")["token"], "any valid token");
        assert_eq!(p("POST", "/mcp")["role"], "viewer");
        assert_eq!(p("GET", "/zones")["token"], "any valid token");
        assert_eq!(p("GET", "/backup")["token"], "Backup Read");
        assert_eq!(find("GET", "/zones")["doc"], "fucf://docs/api.md#zones-and-dns-records");
        assert_eq!(anchor("Origins: health checks, weights and session affinity"), "origins-health-checks-weights-and-session-affinity");
        assert_eq!(anchor("Human-check widgets (Turnstile-like)"), "human-check-widgets-turnstile-like");
        for e in entries() {
            assert!(e["summary"].as_str().is_some_and(|s| !s.is_empty() && s.len() <= 120), "{e}");
            assert!(e["path"].as_str().unwrap().starts_with("/client/v4/"), "{e}");
        }
    }
}
