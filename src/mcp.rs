//! The MCP endpoint, `POST /client/v4/mcp`: the API for AI agents, as the
//! Model Context Protocol has it (Streamable HTTP transport, protocol
//! version 2025-06-18, 2025-03-26 also taken), answering in plain JSON.
//!
//! Nothing here can do more than the API: a tool call becomes one request
//! of the caller's own, with the caller's own credentials, sent through the
//! API's router ([`crate::api::Dispatch`]), so the token's policies, the
//! panel role, the zone's owner and every check of the body are exactly
//! the API's. A tool is one entry of [`TOOLS`]: the route it calls and its
//! arguments, from which its JSON Schema, the request and the description
//! of what it needs (`crate::catalogue`) are made.
//!
//! `fucf mcp` ([`bridge`]) is the same endpoint for clients that only start
//! a process and talk to it over stdin and stdout.

use crate::api::{ApiState, Dispatch};
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::Duration;

/// The largest JSON-RPC message taken (a Worker's source travels as a string in one).
pub const MAX_BODY: usize = 4 << 20;
/// The protocol versions spoken, newest first: what `initialize` agrees on.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26"];
/// How much of an API answer a tool result carries before it is cut.
pub const MAX_TEXT: usize = 48 << 10;
/// The most messages in one batch (2025-03-26 has batches; 2025-06-18 does not).
const MAX_BATCH: usize = 32;
/// The largest API answer read for a tool call; anything bigger is refused.
const MAX_ANSWER: usize = 32 << 20;
/// How long one tool call may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(60);

/// The API document, as the `fucf://docs/api.md` resource.
pub const API_DOC: &str = include_str!("../docs/api.md");
const DOC_URI: &str = "fucf://docs/api.md";
const CATALOGUE_URI: &str = "fucf://api/catalogue.json";

// JSON-RPC's error codes, and MCP's for an unknown resource.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const RESOURCE_NOT_FOUND: i64 = -32002;

/// What the server tells an agent once, at `initialize`.
const INSTRUCTIONS: &str = "fucf (fucloudflare) is a self-hosted edge in Cloudflare's style: zones, DNS, \
cache, firewall rules and rulesets, Workers with KV and D1, a fleet of nodes. Every tool calls the \
management API (Cloudflare v4 dialect, below /client/v4) with your own credentials, so you can do exactly \
what your API token may do: a refusal comes back as an error result with the API's code (9109 or 2010: \
the token or the role may not do this; 1001: no such zone, or not yours). Start with fucf_zones_list to \
find zone ids. For anything without its own tool, use fucf_api_request; fucf_api_catalogue (or the \
resource fucf://api/catalogue.json) lists every route with the permission it needs, and fucf://docs/api.md \
documents the bodies. Lists are paged (page, per_page; result_info says how many there are); a result that \
is too long is cut, and says how to ask for less. Tools marked destructive change or remove things: say \
what you are about to do before you call them.";

// ------------------------------------------------------------- tools ----

/// The JSON type of a tool argument.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Ty {
    /// A string.
    Str,
    /// An integer.
    Int,
    /// true or false.
    Bool,
    /// An object.
    Obj,
    /// An array.
    Arr,
    /// Any JSON value.
    Any,
}

/// Where a tool argument goes in the API request.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum To {
    /// The `{name}` of the same name in the tool's path (one segment, encoded).
    Path,
    /// A query parameter of the same name.
    Query,
    /// An object whose entries are further query parameters.
    Params,
    /// A field of the same name in the JSON body.
    Field,
    /// The whole JSON body.
    Body,
    /// The whole body as it is (a string), sent with this content type.
    Text(&'static str),
}

/// One argument of a tool.
pub struct Arg {
    /// The argument's name (for a path or query argument, also its name there).
    pub name: &'static str,
    /// Its JSON type.
    pub ty: Ty,
    /// Where it goes in the request.
    pub to: To,
    /// Must it be given?
    pub required: bool,
    /// What it is, for the agent.
    pub description: &'static str,
}

/// What a tool may do, as MCP's tool annotations say it.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Hints {
    /// It changes nothing (`readOnlyHint`).
    pub read_only: bool,
    /// It may change or remove what is there (`destructiveHint`).
    pub destructive: bool,
    /// Asking twice comes to the same as asking once (`idempotentHint`).
    pub idempotent: bool,
}

/// Only reads.
pub const READ: Hints = Hints { read_only: true, destructive: false, idempotent: true };
/// Adds something; asked twice, adds it twice.
pub const CREATE: Hints = Hints { read_only: false, destructive: false, idempotent: false };
/// Changes or replaces something that is there (asked twice, the same outcome).
pub const CHANGE: Hints = Hints { read_only: false, destructive: true, idempotent: true };
/// Removes something.
pub const DELETE: Hints = Hints { read_only: false, destructive: true, idempotent: true };
/// May do anything the API can.
pub const ANY: Hints = Hints { read_only: false, destructive: true, idempotent: false };

/// One tool: an API route and how the tool's arguments make a request to it.
pub struct Tool {
    /// The tool's name (letters, digits, `_`; `fucf_` first).
    pub name: &'static str,
    /// A short title for people.
    pub title: &'static str,
    /// What it does, for the agent; what it needs is added from the catalogue.
    pub description: &'static str,
    /// The method of the API request.
    pub method: &'static str,
    /// The route below `/client/v4`, as `crate::catalogue` has it (`{name}`
    /// placeholders are filled from the [`To::Path`] arguments). Empty for
    /// the generic tool, whose request is its arguments.
    pub path: &'static str,
    /// Its arguments, which make its input schema.
    pub args: &'static [Arg],
    /// What it may do.
    pub hints: Hints,
}

const fn path(name: &'static str, description: &'static str) -> Arg {
    Arg { name, ty: Ty::Str, to: To::Path, required: true, description }
}
const fn query(name: &'static str, ty: Ty, description: &'static str) -> Arg {
    Arg { name, ty, to: To::Query, required: false, description }
}
const fn field(name: &'static str, ty: Ty, required: bool, description: &'static str) -> Arg {
    Arg { name, ty, to: To::Field, required, description }
}
const fn body(name: &'static str, ty: Ty, description: &'static str) -> Arg {
    Arg { name, ty, to: To::Body, required: true, description }
}

const ZONE: Arg = path("zone_id", "The zone's id (32 hexadecimal characters); fucf_zones_list finds it by name.");
const PAGE: Arg = query("page", Ty::Int, "Page of the list, from 1.");
const PER_PAGE: Arg = query("per_page", Ty::Int, "Entries per page (1 to 5000; keep it small, results are cut at 48 KiB).");
const SCRIPT: Arg = path("name", "The Worker script's name.");
const KV_NS: Arg = path("ns_id", "The KV namespace's id; fucf_api_request GET /client/v4/kv/namespaces lists them.");
const KV_KEY: Arg = path("key", "The key (any characters; it is encoded for the path).");
const RULE_ID: Arg = path("item_id", "The firewall rule's id.");
const PHASE: Arg = path(
    "phase",
    "The ruleset phase: http_request_firewall_custom, http_ratelimit, http_request_dynamic_redirect, http_request_transform, \
     http_request_late_transform, http_response_headers_transform, http_request_cache_settings or http_request_origin.",
);

/// The name of the tool that makes any API request.
pub const GENERIC: &str = "fucf_api_request";

/// Every tool. A new tool is one entry here; the tests check that its route
/// is a route of the API and that its schema is sound.
pub static TOOLS: &[Tool] = &[
    Tool {
        name: "fucf_zones_list",
        title: "List zones",
        description: "List the zones (domains) you may see, with their ids, status and name servers.",
        method: "GET",
        path: "/zones",
        args: &[query("name", Ty::Str, "Only the zone of this exact name (example.com)."), query("status", Ty::Str, "Only zones with this status (active, pending, moved)."), PAGE, PER_PAGE],
        hints: READ,
    },
    Tool {
        name: "fucf_zone_get",
        title: "Get a zone",
        description: "One zone by its id: name, status (pending: its domain is not handed to this fleet's name servers yet, `activation` says what is missing), type, name servers, owner.",
        method: "GET",
        path: "/zones/{zone_id}",
        args: &[ZONE],
        hints: READ,
    },
    Tool {
        name: "fucf_zone_activation_check",
        title: "Check a zone's name servers now",
        description: "Ask the registry which name servers the zone's domain is handed to, and make a pending zone active when at least two are this fleet's. Answers the zone's status, the name servers to set, those found now, and what else is missing.",
        method: "PUT",
        path: "/zones/{zone_id}/activation_check",
        args: &[ZONE, field("skip", Ty::Bool, false, "true (administrators): make the zone active without its name servers having been seen, for a domain only this network knows; it is not checked any more.")],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_dns_records_list",
        title: "List DNS records",
        description: "List a zone's DNS records. Filters as the API's: type, name, content, proxied, search; more (name.contains, order, direction, ...) through params.",
        method: "GET",
        path: "/zones/{zone_id}/dns_records",
        args: &[
            ZONE,
            query("type", Ty::Str, "Record type (A, AAAA, CNAME, NODE, MX, TXT, ...)."),
            query("name", Ty::Str, "Exact record name (www.example.com)."),
            query("content", Ty::Str, "Exact content."),
            query("proxied", Ty::Bool, "Only proxied (true) or DNS-only (false) records."),
            query("search", Ty::Str, "Text found in the name, content or comment."),
            Arg { name: "params", ty: Ty::Obj, to: To::Params, required: false, description: "Further query parameters of the API, such as {\"name.contains\": \"api\", \"order\": \"name\"}." },
            PAGE,
            PER_PAGE,
        ],
        hints: READ,
    },
    Tool {
        name: "fucf_dns_record_create",
        title: "Create a DNS record",
        description: "Create a DNS record in a zone. Only A, AAAA, CNAME and NODE (an origin on one of the fleet's nodes, zones of administrators only) can be proxied through the edge.",
        method: "POST",
        path: "/zones/{zone_id}/dns_records",
        args: &[
            ZONE,
            body(
                "record",
                Ty::Obj,
                "The record, as the API takes it: {\"type\", \"name\", \"content\", \"ttl\" (1 for automatic), \"proxied\", \"priority\" (MX), \"comment\", \"data\" (SRV, CAA), \"origin\" (proxied records; for NODE, content is the node's name and origin.address the address it connects to, 127.0.0.1 when not given)}.",
            ),
        ],
        hints: CREATE,
    },
    Tool {
        name: "fucf_dns_record_update",
        title: "Change a DNS record",
        description: "Change the given fields of a DNS record (PATCH); fields not given stay as they are.",
        method: "PATCH",
        path: "/zones/{zone_id}/dns_records/{record_id}",
        args: &[ZONE, path("record_id", "The DNS record's id."), body("changes", Ty::Obj, "The fields to change, such as {\"content\": \"192.0.2.20\", \"proxied\": false}.")],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_dns_record_delete",
        title: "Delete a DNS record",
        description: "Delete a DNS record.",
        method: "DELETE",
        path: "/zones/{zone_id}/dns_records/{record_id}",
        args: &[ZONE, path("record_id", "The DNS record's id.")],
        hints: DELETE,
    },
    Tool {
        name: "fucf_cache_purge",
        title: "Purge the cache",
        description: "Purge a zone's cache on every node: everything, or the files, URL prefixes, host names or cache tags given (at least one).",
        method: "POST",
        path: "/zones/{zone_id}/purge_cache",
        args: &[
            ZONE,
            field("purge_everything", Ty::Bool, false, "true: everything of the zone."),
            field("files", Ty::Arr, false, "Whole URLs with their query (https://www.example.com/app.js?v=2)."),
            field("prefixes", Ty::Arr, false, "URL prefixes (https://www.example.com/images/)."),
            field("hosts", Ty::Arr, false, "Host names: everything of these."),
            field("tags", Ty::Arr, false, "Cache-Tag values set by the origin."),
        ],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_cache_prefetch",
        title: "Fetch URLs into the cache",
        description: "Have every node that serves a zone fetch the given URLs into its cache now, before a visitor asks (after a release or a purge). Answers for each URL and node whether it was stored, was fresh already, is not cacheable (and why) or failed. Takes up to half a minute.",
        method: "POST",
        path: "/zones/{zone_id}/cache/prefetch",
        args: &[
            ZONE,
            field("files", Ty::Arr, true, "1 to 30 whole URLs of the zone's proxied names (https://www.example.com/app.js?v=2)."),
            field("nodes", Ty::Arr, false, "Names of nodes: only these."),
        ],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_cache_analysis",
        title: "Why requests are not cached",
        description: "What the edge cache did for a zone's latest requests (as many as the request log holds): the hit ratio, the counts by cache label and by the reason an answer was not cached, and the paths that cost the most trips to the origin, each with its reason.",
        method: "GET",
        path: "/zones/{zone_id}/cache/analysis",
        args: &[ZONE, query("fleet", Ty::Int, "1: every node's, asked now and added up (default: this node's alone).")],
        hints: READ,
    },
    Tool {
        name: "fucf_zone_settings_get",
        title: "Get zone settings",
        description: "Every setting of a zone (ssl, always_use_https, security_level, development_mode, ...) with its value.",
        method: "GET",
        path: "/zones/{zone_id}/settings",
        args: &[ZONE],
        hints: READ,
    },
    Tool {
        name: "fucf_zone_setting_patch",
        title: "Change a zone setting",
        description: "Change one setting of a zone, such as ssl to strict or development_mode to true. The values each setting takes are in the API document, section Zone settings.",
        method: "PATCH",
        path: "/zones/{zone_id}/settings/{name}",
        args: &[ZONE, path("name", "The setting's name (ssl, always_use_https, security_level, ...)."), field("value", Ty::Any, true, "The new value.")],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_waf_score",
        title: "Score a request with the managed WAF",
        description: "Show what a zone's managed WAF ruleset makes of a request, without sending it: the score, the threshold of the zone's sensitivity, which fields matched which rules and why, how much each field counts and why (an AI conversation, prose, an argument's name), what the request as a whole added (the client's threat score, recent attacks, several arguments hit), and whether the zone would block or log it. Use it to check that an API's requests (prompts with shell commands, SQL or HTML in their bodies) pass, to see why one was blocked, and to try another sensitivity or exceptions before setting them.",
        method: "POST",
        path: "/zones/{zone_id}/firewall/waf/score",
        args: &[
            ZONE,
            field("url", Ty::Str, true, "The path with its query (/v1/messages?beta=true), or a whole URL."),
            field("method", Ty::Str, false, "The method; POST when not given."),
            field("headers", Ty::Obj, false, "Header names and values, such as content-type and authorization."),
            field("body", Ty::Str, false, "The body as text."),
            field("waf_sensitivity", Ty::Str, false, "Try another sensitivity: high, medium or low."),
            field("waf_relax_authenticated", Ty::Bool, false, "Try with relaxing the bodies of requests with real-looking API credentials on or off (off by default)."),
            field("waf_exceptions", Ty::Arr, false, "Try other exceptions (the zone setting's format)."),
        ],
        // a POST that changes nothing
        hints: Hints { read_only: false, destructive: false, idempotent: true },
    },
    Tool {
        name: "fucf_firewall_rules_list",
        title: "List firewall rules",
        description: "List a zone's firewall rules (expression, action, priority, enabled).",
        method: "GET",
        path: "/zones/{zone_id}/firewall/rules",
        args: &[ZONE, PAGE, PER_PAGE],
        hints: READ,
    },
    Tool {
        name: "fucf_firewall_rule_create",
        title: "Create a firewall rule",
        description: "Add a firewall rule to a zone, such as {\"description\": \"block a network\", \"expression\": \"ip.src in {192.0.2.0/24}\", \"action\": \"block\"}.",
        method: "POST",
        path: "/zones/{zone_id}/firewall/rules",
        args: &[ZONE, body("rule", Ty::Obj, "The rule: {\"expression\", \"action\" (block, js_challenge, managed_challenge, log, skip), \"description\", \"priority\", \"enabled\"}.")],
        hints: CREATE,
    },
    Tool {
        name: "fucf_firewall_rule_update",
        title: "Change a firewall rule",
        description: "Change the given fields of a firewall rule (PATCH).",
        method: "PATCH",
        path: "/zones/{zone_id}/firewall/rules/{item_id}",
        args: &[ZONE, RULE_ID, body("changes", Ty::Obj, "The fields to change, such as {\"enabled\": false}.")],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_firewall_rule_delete",
        title: "Delete a firewall rule",
        description: "Delete a firewall rule.",
        method: "DELETE",
        path: "/zones/{zone_id}/firewall/rules/{item_id}",
        args: &[ZONE, RULE_ID],
        hints: DELETE,
    },
    Tool {
        name: "fucf_rulesets_list",
        title: "List rulesets",
        description: "The zone's ruleset phases that have rules (without the rules): what fucf_ruleset_get can read.",
        method: "GET",
        path: "/zones/{zone_id}/rulesets",
        args: &[ZONE],
        hints: READ,
    },
    Tool {
        name: "fucf_ruleset_get",
        title: "Get a phase's rules",
        description: "One phase's rules, as Cloudflare's rulesets (an empty phase answers with no rules).",
        method: "GET",
        path: "/zones/{zone_id}/rulesets/phases/{phase}/entrypoint",
        args: &[ZONE, PHASE],
        hints: READ,
    },
    Tool {
        name: "fucf_ruleset_put",
        title: "Replace a phase's rules",
        description: "Replace all rules of a phase with the ones given, in this order (read them first with fucf_ruleset_get). It lands whole or not at all; what the server cannot do is refused with a 400 naming the field.",
        method: "PUT",
        path: "/zones/{zone_id}/rulesets/phases/{phase}/entrypoint",
        args: &[ZONE, PHASE, field("rules", Ty::Arr, true, "The rules: [{\"expression\", \"action\", \"action_parameters\", \"description\", \"enabled\"}, ...].")],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_workers_list",
        title: "List Workers",
        description: "List the Worker scripts of your account (administrators: of every account).",
        method: "GET",
        path: "/workers/scripts",
        args: &[],
        hints: READ,
    },
    Tool {
        name: "fucf_workers_limits",
        title: "Workers limits and usage",
        description: "The CPU limits and the quotas of Workers, workflows, KV and D1, and what your account uses of them (only administrators change them).",
        method: "GET",
        path: "/workers/limits",
        args: &[],
        hints: READ,
    },
    Tool {
        name: "fucf_workers_limits_update",
        title: "Change Workers limits",
        description: "Administrators: change some of the CPU limits and quotas of users' accounts, or the multiplier that scales them all (1 = half of Cloudflare Workers Paid, 2 = all of it). Values not given stay as they are.",
        method: "PATCH",
        path: "/workers/limits",
        args: &[body("changes", Ty::Obj, "The limits to change, such as {\"multiplier\": 2} or {\"scripts\": 100, \"cpu_ms\": 5000}.")],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_worker_get",
        title: "Get a Worker's source",
        description: "A Worker script's JavaScript source (not for panel viewers).",
        method: "GET",
        path: "/workers/scripts/{name}",
        args: &[SCRIPT],
        hints: READ,
    },
    Tool {
        name: "fucf_worker_upload",
        title: "Upload a Worker",
        description: "Create or replace a Worker script with this JavaScript source (an ES module with export default { fetch }, or a service worker). It is syntax-checked first; variables and bindings stay.",
        method: "PUT",
        path: "/workers/scripts/{name}",
        args: &[SCRIPT, Arg { name: "script", ty: Ty::Str, to: To::Text("application/javascript"), required: true, description: "The JavaScript source." }],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_worker_routes_list",
        title: "List Workers routes",
        description: "List a zone's Workers routes (URL pattern to script).",
        method: "GET",
        path: "/zones/{zone_id}/workers/routes",
        args: &[ZONE],
        hints: READ,
    },
    Tool {
        name: "fucf_worker_route_create",
        title: "Route a URL pattern to a Worker",
        description: "Route a URL pattern of a zone of yours to a Worker script of yours (a user's Worker runs only in that user's zones).",
        method: "POST",
        path: "/zones/{zone_id}/workers/routes",
        args: &[ZONE, field("pattern", Ty::Str, true, "The URL pattern, such as example.com/api/*."), field("script", Ty::Str, true, "The script's name.")],
        hints: CREATE,
    },
    Tool {
        name: "fucf_worker_route_delete",
        title: "Delete a Workers route",
        description: "Delete a Workers route.",
        method: "DELETE",
        path: "/zones/{zone_id}/workers/routes/{item_id}",
        args: &[ZONE, path("item_id", "The route's id.")],
        hints: DELETE,
    },
    Tool {
        name: "fucf_worker_domains_list",
        title: "List Workers custom domains",
        description: "List the Workers custom domains (a whole host name given to a script).",
        method: "GET",
        path: "/workers/domains",
        args: &[query("hostname", Ty::Str, "Only this host name."), query("service", Ty::Str, "Only this script."), query("zone_id", Ty::Str, "Only this zone.")],
        hints: READ,
    },
    Tool {
        name: "fucf_worker_domain_attach",
        title: "Attach a custom domain to a Worker",
        description: "Give a host name of a zone to a Worker script, with the DNS record that brings its visitors to the edge.",
        method: "PUT",
        path: "/workers/domains",
        args: &[
            field("hostname", Ty::Str, true, "The host name (shop.example.com)."),
            field("service", Ty::Str, true, "The script's name."),
            field("zone_id", Ty::Str, false, "The zone (else the closest zone the host name is in)."),
            field("override_existing_dns_record", Ty::Bool, false, "Replace a DNS record already at that name."),
        ],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_worker_domain_detach",
        title: "Detach a custom domain",
        description: "Detach a Workers custom domain and remove its DNS record.",
        method: "DELETE",
        path: "/workers/domains/{domain_id}",
        args: &[path("domain_id", "The custom domain's id.")],
        hints: DELETE,
    },
    Tool {
        name: "fucf_kv_keys_list",
        title: "List KV keys",
        description: "List the keys of a Workers KV namespace.",
        method: "GET",
        path: "/kv/namespaces/{ns_id}/keys",
        args: &[KV_NS, query("prefix", Ty::Str, "Only keys starting with this."), query("limit", Ty::Int, "At most this many keys."), query("cursor", Ty::Str, "The cursor of an earlier answer: the keys after it.")],
        hints: READ,
    },
    Tool {
        name: "fucf_kv_get",
        title: "Get a KV value",
        description: "A KV value, as it was stored (text, or base64 when it is not UTF-8).",
        method: "GET",
        path: "/kv/namespaces/{ns_id}/values/{key}",
        args: &[KV_NS, KV_KEY],
        hints: READ,
    },
    Tool {
        name: "fucf_kv_put",
        title: "Store a KV value",
        description: "Store a text value under a key, replacing what was there.",
        method: "PUT",
        path: "/kv/namespaces/{ns_id}/values/{key}",
        args: &[
            KV_NS,
            KV_KEY,
            Arg { name: "value", ty: Ty::Str, to: To::Text("text/plain; charset=utf-8"), required: true, description: "The value." },
            query("expiration_ttl", Ty::Int, "Seconds until it expires."),
            query("expiration", Ty::Int, "When it expires (unix seconds)."),
            query("metadata", Ty::Obj, "Metadata kept with the value (JSON)."),
        ],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_kv_delete",
        title: "Delete a KV key",
        description: "Delete a key and its value.",
        method: "DELETE",
        path: "/kv/namespaces/{ns_id}/values/{key}",
        args: &[KV_NS, KV_KEY],
        hints: DELETE,
    },
    Tool {
        name: "fucf_d1_query",
        title: "Run SQL on D1",
        description: "Run SQL (SQLite) on a D1 database, with ? parameters; rows come back as objects. A statement that writes runs on the database's primary node, whichever node is asked. A statement can change or drop data: read with SELECT first.",
        method: "POST",
        path: "/d1/database/{db_id}/query",
        args: &[
            path("db_id", "The database's id; fucf_api_request GET /client/v4/d1/database lists them."),
            field("sql", Ty::Str, true, "The SQL."),
            field("params", Ty::Arr, false, "Values for the ? in the SQL, in order."),
        ],
        hints: ANY,
    },
    Tool {
        name: "fucf_analytics_summary",
        title: "Traffic summary",
        description: "Traffic of every zone you may see: requests, bytes, cache ratio, status classes, threats.",
        method: "GET",
        path: "/analytics",
        args: &[query("since", Ty::Str, "How far back: 90m, 24h, 7d (at most 30d; default 24h).")],
        hints: READ,
    },
    Tool {
        name: "fucf_zone_analytics",
        title: "Traffic of a zone",
        description: "Traffic of one zone over time.",
        method: "GET",
        path: "/zones/{zone_id}/analytics",
        args: &[ZONE, query("since", Ty::Str, "How far back: 90m, 24h, 7d (at most 30d)."), query("step", Ty::Int, "Minutes per data point.")],
        hints: READ,
    },
    Tool {
        name: "fucf_fleet_status",
        title: "Fleet status",
        description: "Every node of the fleet: health, the version it runs, traffic, sync and release state.",
        method: "GET",
        path: "/fleet",
        args: &[],
        hints: READ,
    },
    Tool {
        name: "fucf_system_info",
        title: "This node",
        description: "The node answering: role, build, configuration version, name servers, the peers' sync state.",
        method: "GET",
        path: "/system",
        args: &[],
        hints: READ,
    },
    Tool {
        name: "fucf_certificates_list",
        title: "List certificates",
        description: "List a zone's certificate packs (ACME certificates): hosts, status, expiry.",
        method: "GET",
        path: "/zones/{zone_id}/ssl/certificate_packs",
        args: &[ZONE],
        hints: READ,
    },
    Tool {
        name: "fucf_request_logs",
        title: "Query the request log",
        description: "The zone's newest requests on the node that answers (each node keeps its own 5000). Poll with since set to the last cursor. Entries hold visitors' addresses.",
        method: "GET",
        path: "/zones/{zone_id}/logs/requests",
        args: &[
            ZONE,
            query("since", Ty::Int, "The cursor of an earlier answer: entries after it."),
            query("limit", Ty::Int, "1 to 1000 (default 100)."),
            query("status", Ty::Str, "An exact status (404) or a class (5xx)."),
            query("host", Ty::Str, "Exact host name."),
            query("path", Ty::Str, "Path prefix, starting with /."),
            query("ip", Ty::Str, "The visitor's address."),
        ],
        hints: READ,
    },
    Tool {
        name: "fucf_tunnels_list",
        title: "List tunnels",
        description: "The tunnels (private services reached through the edge): their ingress rules and whether a client is connected. Tokens are never shown.",
        method: "GET",
        path: "/cfd_tunnel",
        args: &[],
        hints: READ,
    },
    Tool {
        name: "fucf_tunnel_create",
        title: "Create a tunnel",
        description: "Create a tunnel. The answer holds its token once (run `fucf tunnel run --token ...` inside the private network); a DNS record then routes to it with origin {\"tunnel\": id, \"tunnel_mode\": \"only\" or \"fallback\"}.",
        method: "POST",
        path: "/cfd_tunnel",
        args: &[body("tunnel", Ty::Obj, "The tunnel, as the API takes it: {\"name\", \"connect_host\" (the proxied host the client connects to), \"ingress\": [{\"hostname\", \"path\", \"service\"}]}.")],
        hints: CREATE,
    },
    Tool {
        name: "fucf_email_addresses_list",
        title: "List e-mail destination addresses",
        description: "The mailboxes your zones may forward mail to, and whether each is verified (mail goes only to verified ones).",
        method: "GET",
        path: "/email/routing/addresses",
        args: &[PAGE, PER_PAGE],
        hints: READ,
    },
    Tool {
        name: "fucf_email_address_add",
        title: "Add an e-mail destination address",
        description: "Add a mailbox mail may be forwarded to: it gets a mail with a link, and mail is forwarded to it once somebody there follows the link. Asking again for a pending one sends a new link (at most every few minutes). The answer says whether the mail went, and why not.",
        method: "POST",
        path: "/email/routing/addresses",
        args: &[field("email", Ty::Str, true, "The mailbox, such as someone@example.org.")],
        hints: CREATE,
    },
    Tool {
        name: "fucf_vuln_patches_list",
        title: "List vulnerability patches",
        description: "The WAF signatures made from published exploits (CISA KEV and nuclei templates): CVE, what each does now (block, log, disabled; new ones log while on probation), and how often it hit on the answering node.",
        method: "GET",
        path: "/vuln_patches/rules",
        args: &[
            query("search", Ty::Str, "Words of the id, CVE or description."),
            query("cve", Ty::Str, "Part of a CVE id, such as CVE-2021-."),
            query("kev", Ty::Bool, "Only rules of CVEs in CISA's KEV catalogue (true) or only others (false)."),
            query("action", Ty::Str, "What the rule does now: block, log or disabled."),
            query("hits", Ty::Bool, "Only rules that hit (true) or that did not (false)."),
            PAGE,
            PER_PAGE,
        ],
        hints: READ,
    },
    Tool {
        name: "fucf_vuln_patch_override",
        title: "Override a vulnerability patch",
        description: "Disable one vulnerability patch ({\"enabled\": false}), give it an action of its own at once ({\"action\": \"block\"} or \"log\"), or take the override back ({\"action\": \"default\", \"enabled\": true}). Administrators only.",
        method: "PATCH",
        path: "/vuln_patches/rules/{rule_id}",
        args: &[
            path("rule_id", "The rule's id (the CVE id, such as CVE-2021-41773); fucf_vuln_patches_list finds it."),
            body("changes", Ty::Obj, "{\"enabled\": true|false} and/or {\"action\": \"block\"|\"log\"|\"default\"}."),
        ],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_auth_clients_list",
        title: "List sign-in apps",
        description: "The apps of the built-in sign-in service (OAuth clients), with who may sign in to each (allow_all, allow_list, allow_url) and how (login_methods, mfa_policy, mfa_methods, passkey_skips_mfa). admins_not_listed says no administrator is on the list (they still get in). Administrators only.",
        method: "GET",
        path: "/auth_service/clients",
        args: &[],
        hints: READ,
    },
    Tool {
        name: "fucf_auth_client_update",
        title: "Change an app's redirect URIs",
        description: "Change the redirect URIs (callbacks) of one app of the built-in sign-in service. The list given replaces the one it has, so include those to keep; one left out stops working for sign-ins at once. Each must be exactly the address the app itself uses. fucf's own apps (dashboard-fucloudflare, fucf-access) gain some but lose none. Administrators only.",
        method: "PATCH",
        path: "/auth_service/clients/{client_id}",
        args: &[
            path("client_id", "The app's client id; fucf_auth_clients_list finds it."),
            body("changes", Ty::Obj, "{\"redirect_uris\": [\"https://app.example.com/callback\"]}: 1 to 10 https addresses (http only for localhost)."),
        ],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_auth_client_policy_update",
        title: "Change who may sign in to an app",
        description: "Change one app's sign-in policy in the built-in sign-in service: {\"allow_all\": false, \"allow_list\": [user names, user ids or verified e-mail addresses], \"allow_url\": a URL answering who may, \"allow_url_auth\": its Authorization value (\"-\" clears it), \"login_methods\": [\"password\", \"passkey\", \"qr\" (a QR code agreed to on a device that is signed in), \"oauth\" or \"oauth:<provider>\"], \"mfa_policy\": \"off\" | \"if_present\" | \"required\", \"mfa_methods\": [\"totp\", \"passkey\", \"password\", \"oauth\" or \"oauth:<provider>\"], \"passkey_skips_mfa\": true, \"consent\": \"ask\" (the default: the consent screen on every authorization, where a user may tick remember in this browser) | \"always\" (every time, nothing to remember; clears what browsers remembered) | \"skip\" (never: our own app), \"trusted\": true (the same as consent \"skip\"; false makes it \"ask\" and clears earlier consents)}. Only what is given changes; an app nobody could sign in to is refused. Administrators only.",
        method: "PATCH",
        path: "/auth_service/clients/{client_id}/policy",
        args: &[
            path("client_id", "The app's client id; fucf_auth_clients_list finds it."),
            body("changes", Ty::Obj, "The fields to change, as described above."),
        ],
        hints: CHANGE,
    },
    Tool {
        name: "fucf_api_catalogue",
        title: "Find API routes",
        description: "The API's routes: method, path, what each needs (token permission, panel role), summary and its section of the API document (resource fucf://docs/api.md). Search before calling fucf_api_request.",
        method: "GET",
        path: "/api_catalogue",
        args: &[query("search", Ty::Str, "Words found in the path, summary or section (all of them), such as \"kv keys\"."), query("method", Ty::Str, "Only this method."), PAGE, PER_PAGE],
        hints: READ,
    },
    Tool {
        name: GENERIC,
        title: "Call the API",
        description: "Any request of the management API, for what no other tool does: see fucf_api_catalogue for the routes and what they need. The path starts with /client/v4/ (the account-level form /client/v4/accounts/{account_id}/... works too); the request is checked as any API request made with your credentials.",
        method: "",
        path: "",
        args: &[
            Arg { name: "method", ty: Ty::Str, to: To::Field, required: true, description: "GET, POST, PUT, PATCH or DELETE." },
            Arg { name: "path", ty: Ty::Str, to: To::Field, required: true, description: "The path, such as /client/v4/zones/{zone_id}/rate_limits (no query: use query)." },
            Arg { name: "query", ty: Ty::Obj, to: To::Params, required: false, description: "Query parameters, such as {\"page\": 2}." },
            Arg { name: "body", ty: Ty::Any, to: To::Body, required: false, description: "The JSON body, if the route takes one." },
        ],
        hints: ANY,
    },
];

/// The tool of this name.
pub fn tool(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.name == name)
}

/// The JSON Schema of a tool's arguments.
pub fn input_schema(t: &Tool) -> Value {
    let mut props = Map::new();
    for a in t.args {
        let mut p = json!({ "description": a.description });
        let ty = match a.ty {
            Ty::Str => Some("string"),
            Ty::Int => Some("integer"),
            Ty::Bool => Some("boolean"),
            Ty::Obj => Some("object"),
            Ty::Arr => Some("array"),
            Ty::Any => None,
        };
        if let Some(ty) = ty {
            p["type"] = json!(ty);
        }
        if a.to == To::Path {
            p["minLength"] = json!(1);
        }
        if t.name == GENERIC && a.name == "method" {
            p["enum"] = json!(["GET", "POST", "PUT", "PATCH", "DELETE"]);
        }
        props.insert(a.name.to_string(), p);
    }
    let required: Vec<&str> = t.args.iter().filter(|a| a.required).map(|a| a.name).collect();
    json!({ "type": "object", "properties": props, "required": required, "additionalProperties": false })
}

/// What a tool needs, from the catalogue: a line for its description.
fn needs(t: &Tool) -> String {
    if t.path.is_empty() {
        return "Needs: whatever the route called needs (see fucf_api_catalogue).".into();
    }
    let p = crate::catalogue::permission(t.method, t.path);
    let token = p["token"].as_str().unwrap_or("no token (a panel session)");
    let role = p["role"].as_str().unwrap_or("admin");
    let section = crate::catalogue::ROUTES.iter().find(|r| r.method == t.method && r.path == t.path).map(|r| r.section).unwrap_or("Reference");
    format!(
        "API: {} /client/v4{}. Needs: token permission {token}; panel role {role} or above. Docs: {DOC_URI}#{}",
        t.method,
        t.path,
        crate::catalogue::anchor(section)
    )
}

/// A tool as `tools/list` answers it.
pub fn describe(t: &Tool) -> Value {
    json!({
        "name": t.name,
        "title": t.title,
        "description": format!("{}\n\n{}", t.description, needs(t)),
        "inputSchema": input_schema(t),
        "annotations": {
            "title": t.title,
            "readOnlyHint": t.hints.read_only,
            "destructiveHint": t.hints.destructive,
            "idempotentHint": t.hints.idempotent,
            "openWorldHint": false,
        },
    })
}

// ---------------------------------------------------- tool -> request ----

/// An API request a tool call stands for.
#[derive(Debug, PartialEq)]
pub struct Call {
    /// The method.
    pub method: Method,
    /// Below `/client/v4`, encoded, starting with `/`.
    pub path: String,
    /// Encoded, without the `?`.
    pub query: String,
    /// The body and its content type.
    pub body: Option<(Bytes, &'static str)>,
}

/// What may stand unencoded in one path segment.
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn type_ok(ty: Ty, v: &Value) -> bool {
    match ty {
        Ty::Str => v.is_string(),
        Ty::Int => v.is_i64() || v.is_u64(),
        Ty::Bool => v.is_boolean(),
        Ty::Obj => v.is_object(),
        Ty::Arr => v.is_array(),
        Ty::Any => true,
    }
}

fn push_query(query: &mut Vec<String>, name: &str, v: &Value) {
    if let Some(s) = scalar(v) {
        query.push(format!("{}={}", utf8_percent_encode(name, SEGMENT), utf8_percent_encode(&s, SEGMENT)));
    }
}

/// The API request of a tool call, or what is wrong with its arguments.
pub fn request(t: &Tool, args: &Map<String, Value>) -> Result<Call, String> {
    for (name, v) in args {
        let Some(a) = t.args.iter().find(|a| a.name == name) else {
            let known: Vec<&str> = t.args.iter().map(|a| a.name).collect();
            return Err(format!("unknown argument '{name}' (this tool takes: {})", known.join(", ")));
        };
        if !(v.is_null() && !a.required) && !type_ok(a.ty, v) {
            return Err(format!("argument '{name}' must be {}", match a.ty {
                Ty::Str => "a string",
                Ty::Int => "an integer",
                Ty::Bool => "true or false",
                Ty::Obj => "an object",
                Ty::Arr => "an array",
                Ty::Any => "JSON",
            }));
        }
    }
    for a in t.args.iter().filter(|a| a.required) {
        if args.get(a.name).is_none_or(Value::is_null) {
            return Err(format!("argument '{}' is required: {}", a.name, a.description));
        }
    }
    if t.name == GENERIC {
        return generic(args);
    }
    let mut path = String::new();
    for seg in t.path.split('/').skip(1) {
        path.push('/');
        match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            Some(name) => {
                let v = args.get(name).and_then(Value::as_str).unwrap_or_default();
                if v.is_empty() || v == "." || v == ".." || v.chars().any(char::is_control) {
                    return Err(format!("argument '{name}' is not a usable path segment"));
                }
                path.push_str(&utf8_percent_encode(v, SEGMENT).to_string());
            }
            None => path.push_str(seg),
        }
    }
    let mut query = vec![];
    let mut fields = Map::new();
    let mut body = None;
    for a in t.args {
        let Some(v) = args.get(a.name).filter(|v| !v.is_null()) else { continue };
        match a.to {
            To::Path => {}
            To::Query => push_query(&mut query, a.name, v),
            To::Params => {
                for (k, v) in v.as_object().into_iter().flatten() {
                    push_query(&mut query, k, v);
                }
            }
            To::Field => {
                fields.insert(a.name.to_string(), v.clone());
            }
            To::Body => body = Some((Bytes::from(v.to_string()), "application/json")),
            To::Text(content_type) => body = Some((Bytes::from(v.as_str().unwrap_or_default().to_string()), content_type)),
        }
    }
    if body.is_none() && !fields.is_empty() {
        body = Some((Bytes::from(Value::Object(fields).to_string()), "application/json"));
    }
    let method = t.method.parse().map_err(|_| "bad method".to_string())?;
    Ok(Call { method, path, query: query.join("&"), body })
}

/// The request of [`GENERIC`]: a path below `/client/v4/` that cannot step
/// out of it, nor come back to this endpoint.
fn generic(args: &Map<String, Value>) -> Result<Call, String> {
    let method = args["method"].as_str().unwrap_or_default().to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return Err("method must be GET, POST, PUT, PATCH or DELETE".into());
    }
    let full = args["path"].as_str().unwrap_or_default();
    let Some(rest) = full.strip_prefix("/client/v4/") else {
        return Err("path must start with /client/v4/ (the management API)".into());
    };
    if let Some(c) = full.chars().find(|c| !c.is_ascii_graphic() || matches!(c, '?' | '#' | '\\')) {
        return Err(format!("path may not hold {c:?}: percent-encode it, or give a query as the query argument"));
    }
    // what the path names once its %-escapes are read, segment by segment
    let decoded = percent_encoding::percent_decode_str(rest).decode_utf8_lossy();
    if decoded.split(['/', '\\']).any(|s| s.is_empty() || s == "." || s == "..") || decoded.chars().any(char::is_control) {
        return Err("path may not have empty, '.' or '..' segments".into());
    }
    if rest.split('/').next() == Some("mcp") {
        return Err("the MCP endpoint is not a tool".into());
    }
    let mut query = vec![];
    for (k, v) in args.get("query").and_then(Value::as_object).into_iter().flatten() {
        push_query(&mut query, k, v);
    }
    let body = args.get("body").filter(|b| !b.is_null()).map(|b| (Bytes::from(b.to_string()), "application/json"));
    Ok(Call { method: method.parse().map_err(|_| "bad method".to_string())?, path: format!("/{rest}"), query: query.join("&"), body })
}

// ---------------------------------------------------- request -> result ----

/// The headers of the MCP request that make up the caller: passed on to
/// every request a tool call makes, and nothing else.
/// What a tool call sends as its caller's: the credentials and agent of
/// the request to the MCP endpoint, and the address the API took it to
/// come from (crate::api's client), never what that request claimed.
fn credentials(headers: &HeaderMap, from: Option<&crate::auth::Client>) -> HeaderMap {
    let mut out = HeaderMap::new();
    for name in [header::AUTHORIZATION.as_str(), "x-auth-email", "x-auth-key", header::USER_AGENT.as_str()] {
        if let Some(v) = headers.get(name) {
            out.insert(header::HeaderName::from_static(name), v.clone());
        }
    }
    if let Some(v) = from.filter(|c| c.ip != "local").and_then(|c| HeaderValue::from_str(&c.ip).ok()) {
        out.insert(header::HeaderName::from_static("x-forwarded-for"), v);
    }
    out
}

/// A request a tool call makes: what an agent's grant (crate::mcp_auth) is
/// good for, besides the MCP endpoint itself. Set only here, never from
/// anything a request carries.
#[derive(Clone, Copy, Debug)]
pub(crate) struct McpCall;

/// Make the API request of a call, as the caller, and turn the answer into
/// a tool result.
async fn run(dispatch: &Dispatch, creds: &HeaderMap, call: Call) -> Value {
    let shown = format!("{} /client/v4{}", call.method, call.path);
    let uri = if call.query.is_empty() { format!("/client/v4{}", call.path) } else { format!("/client/v4{}?{}", call.path, call.query) };
    // the mark that lets an agent's grant through (crate::api::auth): only a tool call carries it
    let mut builder = Request::builder().method(call.method.clone()).uri(&uri).extension(McpCall);
    for (k, v) in creds {
        builder = builder.header(k, v);
    }
    let body = match call.body {
        Some((bytes, content_type)) => {
            builder = builder.header(header::CONTENT_TYPE, content_type);
            Body::from(bytes)
        }
        None => Body::empty(),
    };
    let Ok(req) = builder.body(body) else {
        return failure(&format!("{shown}: not a usable request"), json!({ "errors": [{ "message": "the path or query is not usable" }] }));
    };
    let resp = match tokio::time::timeout(CALL_TIMEOUT, dispatch.call(req)).await {
        Ok(resp) => resp,
        Err(_) => return failure(&format!("{shown}: no answer within {} s", CALL_TIMEOUT.as_secs()), json!({ "errors": [{ "message": "timed out" }] })),
    };
    let status = resp.status();
    let content_type = resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let bytes = match axum::body::to_bytes(resp.into_body(), MAX_ANSWER).await {
        Ok(b) => b,
        Err(_) => {
            return failure(
                &format!("{shown}: the answer is larger than {} MiB, too large to pass on", MAX_ANSWER >> 20),
                json!({ "status": status.as_u16(), "errors": [{ "message": "answer too large" }] }),
            )
        }
    };
    result_of(&shown, status, &content_type, &bytes)
}

/// A tool result from an API answer.
pub fn result_of(shown: &str, status: StatusCode, content_type: &str, bytes: &[u8]) -> Value {
    let parsed: Option<Value> = content_type.starts_with("application/json").then(|| serde_json::from_slice(bytes).ok()).flatten();
    let envelope = parsed.as_ref().filter(|v| v.get("success").is_some_and(Value::is_boolean));
    if !status.is_success() || envelope.is_some_and(|v| v["success"] == false) {
        let errors = envelope.map(|v| v["errors"].clone()).or_else(|| parsed.clone()).unwrap_or_else(|| json!([{ "message": String::from_utf8_lossy(&bytes[..bytes.len().min(2048)]) }]));
        let said: Vec<String> = errors
            .as_array()
            .into_iter()
            .flatten()
            .map(|e| match e.get("code") {
                Some(code) => format!("[{code}] {}", e["message"].as_str().unwrap_or_default()),
                None => e["message"].as_str().unwrap_or_default().to_string(),
            })
            .collect();
        let hint = match status.as_u16() {
            401 => " The credentials were not accepted.",
            403 => " Your token or panel role may not do this: fucf_api_catalogue says what each route needs.",
            404 => " Check the id (and that the object is yours to see).",
            _ => "",
        };
        let summary = format!("{shown} failed with HTTP {}: {}.{hint}", status.as_u16(), if said.is_empty() { "no reason given".into() } else { said.join("; ") });
        let messages = envelope.map(|v| v["messages"].clone()).unwrap_or(json!([]));
        return failure(&summary, json!({ "status": status.as_u16(), "errors": errors, "messages": messages }));
    }
    let (text, mut summary) = match (envelope, parsed.as_ref()) {
        (Some(v), _) => {
            let result = &v["result"];
            let mut summary = format!("{shown}: HTTP {}", status.as_u16());
            match result {
                Value::Array(items) => summary.push_str(&format!(", {} item(s)", items.len())),
                Value::Null => summary.push_str(", done (no result)"),
                _ => {}
            }
            if let Some(info) = v.get("result_info").filter(|i| i.is_object()) {
                let n = |k: &str| info.get(k).and_then(Value::as_u64);
                if let (Some(page), Some(pages), Some(total)) = (n("page"), n("total_pages"), n("total_count")) {
                    summary.push_str(&format!("; page {page} of {pages}, {total} in all"));
                    if page < pages {
                        summary.push_str(&format!(" (ask for page {} for more)", page + 1));
                    }
                } else {
                    summary.push_str(&format!("; result_info {info}"));
                }
            }
            let said: Vec<&str> = v["messages"].as_array().into_iter().flatten().filter_map(|m| m.get("message").and_then(Value::as_str).or(m.as_str())).collect();
            if !said.is_empty() {
                summary.push_str(&format!("; messages: {}", said.join("; ")));
            }
            (result.to_string(), summary)
        }
        (None, Some(v)) => (v.to_string(), format!("{shown}: HTTP {}", status.as_u16())),
        (None, None) => match std::str::from_utf8(bytes) {
            Ok(text) => (text.to_string(), format!("{shown}: HTTP {}, {} bytes of {}", status.as_u16(), bytes.len(), if content_type.is_empty() { "text" } else { content_type })),
            Err(_) => {
                use base64::Engine;
                (
                    base64::engine::general_purpose::STANDARD.encode(bytes),
                    format!("{shown}: HTTP {}, {} bytes of binary data ({content_type}), base64-encoded", status.as_u16(), bytes.len()),
                )
            }
        },
    };
    let text = if text.len() > MAX_TEXT {
        let cut = (0..=MAX_TEXT).rev().find(|i| text.is_char_boundary(*i)).unwrap_or(0);
        summary.push_str(&format!(
            ". The answer is {} bytes and was cut at {}: ask for less, with page and per_page (or limit and cursor) or a narrower filter",
            text.len(),
            cut
        ));
        format!("{}\n[... cut: {} more bytes]", &text[..cut], text.len() - cut)
    } else {
        text
    };
    json!({ "content": [{ "type": "text", "text": summary }, { "type": "text", "text": text }], "isError": false })
}

/// A tool result that says the call failed, with what the API said.
fn failure(summary: &str, detail: Value) -> Value {
    json!({ "content": [{ "type": "text", "text": summary }, { "type": "text", "text": detail.to_string() }], "isError": true })
}

// ------------------------------------------------------------ JSON-RPC ----

/// What one JSON-RPC message comes to.
enum Outcome {
    /// An answer to a request.
    Reply(Value),
    /// A message that is not JSON-RPC as MCP has it (answered 400 when alone).
    Invalid(Value),
    /// A notification or a response: nothing to answer.
    Accepted,
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message.into() } })
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn http_error(status: StatusCode, code: i64, message: &str) -> Response {
    (status, axum::Json(rpc_error(Value::Null, code, message))).into_response()
}

/// One MCP request's context: who asks, and how to ask the API as them.
struct Caller {
    dispatch: Dispatch,
    creds: HeaderMap,
}

async fn handle(caller: &Caller, msg: Value) -> Outcome {
    let Value::Object(msg) = msg else {
        return Outcome::Invalid(rpc_error(Value::Null, INVALID_REQUEST, "a JSON-RPC message is an object"));
    };
    let id = msg.get("id").cloned();
    let id_ok = match &id {
        None => true,
        Some(Value::String(_)) => true,
        Some(Value::Number(n)) => n.is_i64() || n.is_u64(),
        _ => false,
    };
    if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || !id_ok {
        let id = if id_ok { id.unwrap_or(Value::Null) } else { Value::Null };
        return Outcome::Invalid(rpc_error(id, INVALID_REQUEST, "not a JSON-RPC 2.0 message (jsonrpc must be \"2.0\"; an id is a string or an integer)"));
    }
    let Some(method) = msg.get("method") else {
        // a client's answer to a request of ours (we make none)
        if id.is_some() && (msg.contains_key("result") || msg.contains_key("error")) {
            return Outcome::Accepted;
        }
        return Outcome::Invalid(rpc_error(id.unwrap_or(Value::Null), INVALID_REQUEST, "neither a request, a notification nor a response"));
    };
    let Some(method) = method.as_str() else {
        return Outcome::Invalid(rpc_error(id.unwrap_or(Value::Null), INVALID_REQUEST, "method must be a string"));
    };
    let Some(id) = id else {
        // notifications (initialized, cancelled, ...) need nothing from a server that keeps no state
        return Outcome::Accepted;
    };
    let empty = Map::new();
    let params = match msg.get("params") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(p)) => p,
        Some(_) => return Outcome::Reply(rpc_error(id, INVALID_PARAMS, "params must be an object")),
    };
    Outcome::Reply(match method {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or_default();
            let version = PROTOCOL_VERSIONS.iter().find(|v| **v == asked).unwrap_or(&PROTOCOL_VERSIONS[0]);
            rpc_result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": false }, "resources": { "subscribe": false, "listChanged": false } },
                    "serverInfo": { "name": "fucf", "title": "fucloudflare", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": INSTRUCTIONS,
                }),
            )
        }
        "ping" => rpc_result(id, json!({})),
        "tools/list" => rpc_result(id, json!({ "tools": TOOLS.iter().map(describe).collect::<Vec<_>>() })),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Outcome::Reply(rpc_error(id, INVALID_PARAMS, "params.name (the tool) is required"));
            };
            let Some(t) = tool(name) else {
                return Outcome::Reply(rpc_error(id, INVALID_PARAMS, format!("Unknown tool: {name}")));
            };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => Map::new(),
                Some(Value::Object(a)) => a.clone(),
                Some(_) => return Outcome::Reply(rpc_error(id, INVALID_PARAMS, "params.arguments must be an object")),
            };
            // a mistake in the arguments is the agent's to correct: a result it reads, not a protocol error
            let result = match request(t, &args) {
                Ok(call) => run(&caller.dispatch, &caller.creds, call).await,
                Err(why) => failure(&format!("{name}: {why}"), json!({ "errors": [{ "message": why }] })),
            };
            rpc_result(id, result)
        }
        "resources/list" => rpc_result(
            id,
            json!({ "resources": [
                { "uri": DOC_URI, "name": "api.md", "title": "fucf API document", "description": "The management API: authentication, tokens and permissions, every route with its body and answer.", "mimeType": "text/markdown", "size": API_DOC.len() },
                { "uri": CATALOGUE_URI, "name": "catalogue.json", "title": "fucf API catalogue", "description": "Every route as JSON: method, path, the permission it needs, summary, section of the API document.", "mimeType": "application/json" },
            ] }),
        ),
        "resources/templates/list" => rpc_result(id, json!({ "resourceTemplates": [] })),
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or_default();
            // a section's anchor names the same document
            let (text, mime) = match uri.split('#').next().unwrap_or_default() {
                DOC_URI => (API_DOC.to_string(), "text/markdown"),
                CATALOGUE_URI => (serde_json::to_string_pretty(&crate::catalogue::entries()).unwrap_or_default(), "application/json"),
                _ => return Outcome::Reply(rpc_error(id, RESOURCE_NOT_FOUND, format!("Resource not found: {uri}"))),
            };
            rpc_result(id, json!({ "contents": [{ "uri": uri, "mimeType": mime, "text": text }] }))
        }
        other => rpc_error(id, METHOD_NOT_FOUND, format!("Method not found: {other}")),
    })
}

/// May a browser page of this origin use the endpoint? Only the panel's own
/// (or one on the node itself): a page of any other site that got its name
/// to point here (DNS rebinding) must not reach it with what it finds.
pub fn origin_allowed(origin: &str, panel_host: Option<&str>) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else { return false };
    if !matches!(scheme, "http" | "https") || authority.contains(['/', '@', '?', '#']) || authority.is_empty() {
        return false;
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        match v6.split_once(']') {
            Some((h, rest)) if rest.is_empty() || rest.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) => h,
            _ => return false,
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            Some(_) => return false,
            None => authority,
        }
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1")
        || panel_host.is_some_and(|p| !p.trim().is_empty() && p.trim().trim_end_matches('.').eq_ignore_ascii_case(&host))
}

/// `POST /mcp`.
pub async fn post(State(st): State<Arc<ApiState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let h = &parts.headers;
    if let Some(origin) = h.get(header::ORIGIN) {
        if !origin.to_str().is_ok_and(|o| origin_allowed(o, st.panel_host.as_deref())) {
            return http_error(StatusCode::FORBIDDEN, INVALID_REQUEST, "this Origin may not use the MCP endpoint");
        }
    }
    if let Some(v) = h.get("mcp-protocol-version") {
        if !v.to_str().is_ok_and(|v| PROTOCOL_VERSIONS.contains(&v.trim())) {
            return http_error(StatusCode::BAD_REQUEST, INVALID_REQUEST, &format!("unsupported MCP-Protocol-Version (this server speaks {})", PROTOCOL_VERSIONS.join(", ")));
        }
    }
    if let Some(accept) = h.get(header::ACCEPT).and_then(|v| v.to_str().ok()) {
        let takes = |t: &str| accept.split(',').any(|a| a.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case(t));
        if !(takes("application/json") || takes("application/*") || takes("*/*")) {
            return http_error(StatusCode::NOT_ACCEPTABLE, INVALID_REQUEST, "this server answers application/json");
        }
    }
    if let Some(ct) = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        if !ct.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("application/json") {
            return http_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, INVALID_REQUEST, "send JSON-RPC as application/json");
        }
    }
    // given only to a request from outside (crate::api::router): a tool call made through it gets none
    let Some(dispatch) = parts.extensions.get::<Dispatch>().cloned() else {
        return http_error(StatusCode::BAD_REQUEST, INVALID_REQUEST, "the MCP endpoint cannot be called from a tool");
    };
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
        return http_error(StatusCode::PAYLOAD_TOO_LARGE, INVALID_REQUEST, &format!("a message is at most {} MiB", MAX_BODY >> 20));
    };
    let Ok(msg) = serde_json::from_slice::<Value>(&bytes) else {
        return http_error(StatusCode::BAD_REQUEST, PARSE_ERROR, "Parse error: the body is not JSON");
    };
    let caller = Caller { dispatch, creds: credentials(h, parts.extensions.get::<crate::auth::Client>()) };
    let answer = |status: StatusCode, v: Value| (status, axum::Json(v)).into_response();
    match msg {
        Value::Array(items) => {
            if items.is_empty() || items.len() > MAX_BATCH {
                return http_error(StatusCode::BAD_REQUEST, INVALID_REQUEST, &format!("a batch holds 1 to {MAX_BATCH} messages"));
            }
            let mut out = vec![];
            for item in items {
                match handle(&caller, item).await {
                    Outcome::Reply(v) | Outcome::Invalid(v) => out.push(v),
                    Outcome::Accepted => {}
                }
            }
            if out.is_empty() {
                StatusCode::ACCEPTED.into_response()
            } else {
                answer(StatusCode::OK, Value::Array(out))
            }
        }
        msg => match handle(&caller, msg).await {
            Outcome::Reply(v) => answer(StatusCode::OK, v),
            Outcome::Invalid(v) => answer(StatusCode::BAD_REQUEST, v),
            Outcome::Accepted => StatusCode::ACCEPTED.into_response(),
        },
    }
}

/// `GET` and `DELETE /mcp`: this server keeps no event stream and no sessions.
pub async fn not_allowed() -> Response {
    let mut resp = http_error(StatusCode::METHOD_NOT_ALLOWED, INVALID_REQUEST, "use POST: this server keeps no event stream and no sessions");
    resp.headers_mut().insert(header::ALLOW, HeaderValue::from_static("POST"));
    resp
}

// --------------------------------------------------------- stdio bridge ----

/// Where the bridge sends what it reads.
struct Endpoint {
    https: bool,
    host: String,
    port: u16,
    /// The path and query, as sent.
    target: String,
    /// The `Host` header.
    authority: String,
}

impl Endpoint {
    fn parse(url: &str) -> anyhow::Result<Endpoint> {
        let uri: hyper::Uri = url.parse().map_err(|_| anyhow::anyhow!("'{url}' is not a URL"))?;
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => anyhow::bail!("the URL must start with https:// (or http:// on the node itself)"),
        };
        let host = uri.host().ok_or_else(|| anyhow::anyhow!("the URL names no host"))?.trim_start_matches('[').trim_end_matches(']').to_string();
        let local = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        anyhow::ensure!(https || local, "the token would cross the network in clear text: use https:// (http:// only to the node itself)");
        anyhow::ensure!(uri.authority().is_some_and(|a| !a.as_str().contains('@')), "the URL may not hold a user name or password");
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let target = uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
        let authority = uri.authority().map(|a| a.as_str().to_string()).unwrap_or_default();
        Ok(Endpoint { https, host, port, target, authority })
    }

    /// One POST on a connection of its own: the status, headers and body.
    async fn post(&self, headers: &[(&str, String)], body: String) -> anyhow::Result<(StatusCode, HeaderMap, Bytes)> {
        use http_body_util::BodyExt;
        let tcp = tokio::net::TcpStream::connect((self.host.as_str(), self.port)).await?;
        let mut req = hyper::Request::post(&self.target).header(header::HOST, &self.authority);
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        let req = req.body(http_body_util::Full::new(Bytes::from(body)))?;
        let resp = if self.https {
            let mut tls = (*crate::edge::tls::client_config(true)?).clone();
            tls.alpn_protocols = vec![b"http/1.1".to_vec()];
            let name = rustls::pki_types::ServerName::try_from(self.host.clone())?;
            let stream = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(name, tcp).await?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
            tokio::spawn(conn);
            sender.send_request(req).await?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp)).await?;
            tokio::spawn(conn);
            sender.send_request(req).await?
        };
        let (parts, body) = resp.into_parts();
        let bytes = http_body_util::Limited::new(body, MAX_ANSWER).collect().await.map_err(|e| anyhow::anyhow!("reading the answer: {e}"))?.to_bytes();
        Ok((parts.status, parts.headers, bytes))
    }
}

/// Where `fucf mcp --login` keeps the grant it was given (readable only by its owner).
fn grant_file() -> std::path::PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    base.join("fucf").join("mcp-grant")
}

/// `fucf mcp --url URL --login`: ask the panel for an agent's grant
/// (crate::mcp_auth) the way MCP clients do. Its owner opens the address
/// printed, signs in again there and allows it; the browser comes back to
/// this computer, and the grant is kept for the bridge.
pub async fn login(url: &str) -> anyhow::Result<()> {
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    Endpoint::parse(url)?;
    let base = url.strip_suffix("/client/v4/mcp").ok_or_else(|| anyhow::anyhow!("the URL must end in /client/v4/mcp"))?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let redirect = format!("http://127.0.0.1:{}/callback", listener.local_addr()?.port());
    let json = vec![("content-type", "application/json".to_string()), ("accept", "application/json".to_string())];
    let register = Endpoint { target: "/client/v4/mcp/register".into(), ..Endpoint::parse(url)? };
    let (status, _, body) = register.post(&json, json!({ "client_name": "fucf mcp bridge", "redirect_uris": [redirect] }).to_string()).await?;
    anyhow::ensure!(status == StatusCode::CREATED, "registering was refused: HTTP {status} {}", String::from_utf8_lossy(&body));
    let client_id = serde_json::from_slice::<Value>(&body)?["client_id"].as_str().unwrap_or_default().to_string();
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let random = |n: usize| {
        let mut bytes = vec![0u8; n];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).map(|_| b64(&bytes))
    };
    let (verifier, state) = (random(48).map_err(|_| anyhow::anyhow!("no randomness"))?, random(16).map_err(|_| anyhow::anyhow!("no randomness"))?);
    let challenge = b64(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    let address = format!(
        "{base}/client/v4/mcp/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state={state}",
        enc(&client_id),
        enc(&redirect)
    );
    eprintln!("Open this address in a browser, sign in to the panel again and allow the bridge:\n\n  {address}\n");
    // the browser comes back here; only the first answer with our state counts
    let code = tokio::time::timeout(std::time::Duration::from_secs(600), async {
        loop {
            let (mut conn, _) = listener.accept().await?;
            let mut buf = vec![0u8; 8192];
            let n = conn.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let target = head.split_whitespace().nth(1).unwrap_or_default().to_string();
            let query: std::collections::HashMap<String, String> = target
                .split_once('?')
                .map(|(_, q)| q)
                .unwrap_or_default()
                .split('&')
                .filter_map(|p| p.split_once('='))
                .filter_map(|(k, v)| Some((k.to_string(), percent_encoding::percent_decode_str(v).decode_utf8().ok()?.into_owned())))
                .collect();
            if !target.starts_with("/callback") || query.get("state").map(String::as_str) != Some(state.as_str()) {
                let _ = conn.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                continue;
            }
            let (text, code) = match query.get("code") {
                Some(code) => ("Allowed. You can close this tab.", Ok(code.clone())),
                None => ("Not allowed. You can close this tab.", Err(anyhow::anyhow!("the panel answered {}", query.get("error").map(String::as_str).unwrap_or("without a code")))),
            };
            let _ = conn.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len()).as_bytes()).await;
            return code;
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("nobody allowed the bridge within ten minutes"))??;
    let token = Endpoint { target: "/client/v4/mcp/token".into(), ..Endpoint::parse(url)? };
    let form = format!("grant_type=authorization_code&code={}&code_verifier={verifier}&client_id={}&redirect_uri={}", enc(&code), enc(&client_id), enc(&redirect));
    let (status, _, body) = token.post(&[("content-type", "application/x-www-form-urlencoded".to_string())], form).await?;
    anyhow::ensure!(status == StatusCode::OK, "the panel would not give the grant: HTTP {status} {}", String::from_utf8_lossy(&body));
    let grant = serde_json::from_slice::<Value>(&body)?["access_token"].as_str().unwrap_or_default().to_string();
    anyhow::ensure!(!grant.is_empty(), "the panel gave no grant");
    let path = grant_file();
    if let Some(dir) = path.parent() {
        crate::auth::private_dir(dir)?;
    }
    crate::auth::write_private(&path, grant.as_bytes())?;
    eprintln!("Done. The grant is kept in {} for `fucf mcp --url {url}`.", path.display());
    Ok(())
}

/// What the bridge writes for one answer of the endpoint: the JSON-RPC
/// messages in it, one per line, or an error for the request's id when the
/// answer is not JSON-RPC (an HTTP error of the API, say).
pub fn bridge_lines(line: &str, status: StatusCode, content_type: &str, bytes: &[u8]) -> Vec<String> {
    let id = serde_json::from_str::<Value>(line).ok().and_then(|v| v.get("id").cloned());
    let mut out = vec![];
    if content_type.starts_with("text/event-stream") {
        for event in String::from_utf8_lossy(bytes).split("\n\n") {
            let data: Vec<&str> = event.lines().filter_map(|l| l.strip_prefix("data:")).map(str::trim_start).collect();
            if let Ok(v) = serde_json::from_str::<Value>(&data.join("\n")) {
                out.push(v.to_string());
            }
        }
        return out;
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(v) if v.get("jsonrpc").is_some() || v.is_array() => out.push(v.to_string()),
        parsed => {
            if status == StatusCode::ACCEPTED || status.is_success() && bytes.is_empty() {
                return out;
            }
            // a notification gets no answer, even an error
            let Some(id) = id else { return out };
            let said = parsed
                .ok()
                .and_then(|v| v["errors"].as_array().map(|e| e.iter().map(|e| format!("[{}] {}", e["code"], e["message"].as_str().unwrap_or_default())).collect::<Vec<_>>().join("; ")))
                .unwrap_or_else(|| String::from_utf8_lossy(&bytes[..bytes.len().min(300)]).trim().to_string());
            out.push(rpc_error(id, -32000, format!("HTTP {}: {said}", status.as_u16())).to_string());
        }
    }
    out
}

/// `fucf mcp --url ...`: JSON-RPC lines from stdin, each POSTed to the MCP
/// endpoint with the token of `FUCF_MCP_TOKEN`, the answers written to
/// stdout one per line. Nothing else is written to stdout; problems go to
/// stderr.
pub async fn bridge(url: &str) -> anyhow::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let endpoint = Arc::new(Endpoint::parse(url)?);
    let saved = || std::fs::read_to_string(grant_file()).ok().map(|t| t.trim().to_string());
    let token = std::env::var("FUCF_MCP_TOKEN").ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).or_else(saved).unwrap_or_default();
    anyhow::ensure!(!token.is_empty(), "no grant yet: run `fucf mcp --url {url} --login` once (or set FUCF_MCP_TOKEN)");
    let token = Arc::new(token);
    // what initialize agreed on, and a session id should the server give one
    let agreed: Arc<std::sync::Mutex<(Option<String>, Option<String>)>> = Default::default();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = rx.recv().await {
            if stdout.write_all(format!("{line}\n").as_bytes()).await.is_err() || stdout.flush().await.is_err() {
                break;
            }
        }
    });
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    let mut tasks = tokio::task::JoinSet::new();
    while let Some(line) = lines.next_line().await? {
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        let (endpoint, token, agreed, tx) = (endpoint.clone(), token.clone(), agreed.clone(), tx.clone());
        let initialize = serde_json::from_str::<Value>(&line).ok().is_some_and(|v| v["method"] == "initialize");
        let job = async move {
            let mut headers = vec![
                ("authorization", format!("Bearer {token}")),
                ("content-type", "application/json".to_string()),
                ("accept", "application/json, text/event-stream".to_string()),
                ("user-agent", concat!("fucf-mcp-bridge/", env!("CARGO_PKG_VERSION")).to_string()),
            ];
            let (version, session) = agreed.lock().unwrap().clone();
            if let Some(v) = version {
                headers.push(("mcp-protocol-version", v));
            }
            if let Some(s) = session {
                headers.push(("mcp-session-id", s));
            }
            let answer = endpoint.post(&headers, line.clone()).await;
            let out = match answer {
                Ok((status, h, bytes)) => {
                    let text = |name: &str| h.get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
                    let out = bridge_lines(&line, status, &text("content-type").unwrap_or_default(), &bytes);
                    if initialize {
                        let version = out.iter().find_map(|l| serde_json::from_str::<Value>(l).ok()?["result"]["protocolVersion"].as_str().map(str::to_string));
                        *agreed.lock().unwrap() = (version, text("mcp-session-id"));
                    }
                    out
                }
                Err(e) => {
                    eprintln!("fucf mcp: {e}");
                    let id = serde_json::from_str::<Value>(&line).ok().and_then(|v| v.get("id").cloned());
                    id.map(|id| rpc_error(id, -32000, format!("the MCP endpoint could not be reached: {e}")).to_string()).into_iter().collect()
                }
            };
            for l in out {
                let _ = tx.send(l);
            }
        };
        // initialize first and alone: what follows needs what it agreed
        if initialize {
            job.await;
        } else {
            tasks.spawn(job);
        }
    }
    while tasks.join_next().await.is_some() {}
    drop(tx);
    let _ = writer.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{call_raw, give, make_test_state};
    use crate::auth::{Client, Login, Role};
    use axum::Router;

    /// A tool's input schema is a sound object schema.
    fn check_schema(name: &str, s: &Value) {
        assert_eq!(s["type"], "object", "{name}");
        assert_eq!(s["additionalProperties"], false, "{name}");
        let props = s["properties"].as_object().unwrap_or_else(|| panic!("{name}: properties"));
        for (p, d) in props {
            assert!(d.is_object(), "{name}.{p}");
            assert!(d["description"].as_str().is_some_and(|d| !d.is_empty()), "{name}.{p}: a description");
            if let Some(t) = d.get("type") {
                assert!(matches!(t.as_str(), Some("string" | "integer" | "boolean" | "object" | "array" | "number" | "null")), "{name}.{p}: type {t}");
            }
        }
        for r in s["required"].as_array().unwrap_or_else(|| panic!("{name}: required")) {
            assert!(props.contains_key(r.as_str().unwrap()), "{name}: required {r} is not a property");
        }
    }

    #[test]
    fn every_tool_has_a_sound_schema_a_route_of_the_api_and_a_unique_name() {
        let mut names = std::collections::HashSet::new();
        for t in TOOLS {
            assert!(names.insert(t.name), "{} twice", t.name);
            assert!(t.name.len() <= 64 && t.name.starts_with("fucf_") && t.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'), "{}", t.name);
            check_schema(t.name, &input_schema(t));
            assert!(!t.description.is_empty() && !t.title.is_empty());
            assert!(!(t.hints.read_only && t.hints.destructive), "{}", t.name);
            if t.name == GENERIC {
                continue;
            }
            assert_eq!(t.hints.read_only, t.method == "GET", "{}: read-only exactly when it reads", t.name);
            assert!(
                crate::catalogue::ROUTES.iter().any(|r| r.method == t.method && r.path == t.path),
                "{} calls {} {}, which is not a route of the catalogue",
                t.name,
                t.method,
                t.path
            );
            // every {placeholder} has its argument, and every path argument its placeholder
            for a in t.args.iter().filter(|a| a.to == To::Path) {
                assert!(t.path.contains(&format!("{{{}}}", a.name)), "{}: {} is not in the path", t.name, a.name);
                assert!(a.required);
            }
            let placeholders = t.path.matches('{').count();
            assert_eq!(placeholders, t.args.iter().filter(|a| a.to == To::Path).count(), "{}", t.name);
            assert!(t.args.iter().filter(|a| matches!(a.to, To::Body | To::Text(_))).count() <= 1, "{}: one body", t.name);
            assert!(!(t.args.iter().any(|a| a.to == To::Field) && t.args.iter().any(|a| matches!(a.to, To::Body | To::Text(_)))), "{}: fields or a body", t.name);
            assert!(describe(t)["description"].as_str().unwrap().contains("Needs: token permission"), "{}", t.name);
        }
        for t in TOOLS {
            assert!(API_DOC.contains(&format!("| `{}` |", t.name)), "{} is not in the tool table of docs/api.md (section MCP)", t.name);
        }
        for want in ["fucf_zones_list", "fucf_dns_record_create", "fucf_cache_purge", "fucf_ruleset_put", "fucf_worker_upload", "fucf_kv_put", "fucf_d1_query", "fucf_fleet_status", "fucf_request_logs", GENERIC] {
            assert!(tool(want).is_some(), "{want}");
        }
    }

    #[test]
    fn arguments_become_a_request_with_encoded_segments_and_are_checked() {
        let args = |v: Value| v.as_object().unwrap().clone();
        let t = tool("fucf_kv_put").unwrap();
        let call = request(t, &args(json!({ "ns_id": "ns1", "key": "a/b c", "value": "hi", "expiration_ttl": 60, "metadata": {"k": 1} }))).unwrap();
        assert_eq!(call.method, Method::PUT);
        assert_eq!(call.path, "/kv/namespaces/ns1/values/a%2Fb%20c");
        assert_eq!(call.query, "expiration_ttl=60&metadata=%7B%22k%22%3A1%7D");
        assert_eq!(call.body, Some((Bytes::from("hi"), "text/plain; charset=utf-8")));
        let t = tool("fucf_cache_purge").unwrap();
        let call = request(t, &args(json!({ "zone_id": "z", "files": ["https://example.com/a"] }))).unwrap();
        assert_eq!(call.body.unwrap().0, Bytes::from(r#"{"files":["https://example.com/a"]}"#));
        for (bad, why) in [
            (json!({ "zone_id": "z", "colour": "red" }), "unknown argument"),
            (json!({ "zone_id": 7 }), "must be a string"),
            (json!({}), "is required"),
            (json!({ "zone_id": ".." }), "path segment"),
            (json!({ "zone_id": "" }), "path segment"),
        ] {
            let e = request(tool("fucf_zone_get").unwrap(), &args(bad.clone())).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    #[test]
    fn the_generic_tool_stays_below_the_api_and_away_from_itself() {
        let args = |path: &str| json!({ "method": "GET", "path": path }).as_object().unwrap().clone();
        let t = tool(GENERIC).unwrap();
        let ok = request(t, &args("/client/v4/zones/abc/rate_limits")).unwrap();
        assert_eq!((ok.path.as_str(), ok.query.as_str()), ("/zones/abc/rate_limits", ""));
        for bad in [
            "/",
            "/etc/passwd",
            "zones",
            "/client/v4",
            "/client/v4x/zones",
            "https://example.com/client/v4/zones",
            "/client/v4/../client/v4/zones",
            "/client/v4/zones/../users",
            "/client/v4/zones/%2e%2e/users",
            "/client/v4/zones/%2E%2E/users",
            "/client/v4/zones/.%2e/users",
            "/client/v4/zones//users",
            "/client/v4/zones/./x",
            "/client/v4/zones/%2f..%2fusers",
            "/client/v4/zones\\..\\users",
            "/client/v4/zones?name=x",
            "/client/v4/zones with space",
            "/client/v4/mcp",
            "/client/v4/zones/\u{0}",
        ] {
            assert!(request(t, &args(bad)).is_err(), "{bad} was taken");
        }
        let bad_method = json!({ "method": "TRACE", "path": "/client/v4/zones" });
        assert!(request(t, bad_method.as_object().unwrap()).is_err());
        let with = json!({ "method": "post", "path": "/client/v4/zones", "query": {"a": "b c"}, "body": {"name": "example.com"} });
        let call = request(t, with.as_object().unwrap()).unwrap();
        assert_eq!((call.method, call.query.as_str()), (Method::POST, "a=b%20c"));
        assert_eq!(call.body.unwrap().0, Bytes::from(r#"{"name":"example.com"}"#));
    }

    #[test]
    fn only_the_panels_origin_or_the_node_itself_may_use_the_endpoint() {
        let panel = Some("panel.example.com");
        for ok in ["https://panel.example.com", "https://PANEL.example.com:443", "http://localhost:6274", "http://127.0.0.1:8787", "http://[::1]:3000"] {
            assert!(origin_allowed(ok, panel), "{ok}");
        }
        for bad in [
            "https://evil.example",
            "https://panel.example.com.evil.example",
            "https://evil.example/panel.example.com",
            "https://panel.example.com@evil.example",
            "null",
            "file://",
            "ftp://panel.example.com",
            "https://panel.example.com:x",
            "https://",
        ] {
            assert!(!origin_allowed(bad, panel), "{bad}");
        }
        assert!(!origin_allowed("https://panel.example.com", None), "no panel host: only the node itself");
    }

    #[test]
    fn api_answers_become_results_and_long_ones_are_cut_with_a_hint() {
        let ok = br#"{"success":true,"errors":[],"messages":[],"result":[{"id":"a"}],"result_info":{"page":1,"per_page":1,"count":1,"total_count":3,"total_pages":3}}"#;
        let r = result_of("GET /client/v4/zones", StatusCode::OK, "application/json", ok);
        assert_eq!(r["isError"], false);
        assert!(r["content"][0]["text"].as_str().unwrap().contains("page 1 of 3, 3 in all (ask for page 2"));
        assert_eq!(r["content"][1]["text"], r#"[{"id":"a"}]"#);
        let denied = br#"{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}],"messages":[],"result":null}"#;
        let r = result_of("POST /client/v4/zones", StatusCode::FORBIDDEN, "application/json", denied);
        assert_eq!(r["isError"], true);
        assert!(r["content"][0]["text"].as_str().unwrap().contains("[9109]"));
        let detail: Value = serde_json::from_str(r["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!((detail["status"].clone(), detail["errors"][0]["code"].clone()), (json!(403), json!(9109)));
        let big = json!({ "success": true, "errors": [], "messages": [], "result": "é".repeat(MAX_TEXT) }).to_string();
        let r = result_of("GET /client/v4/x", StatusCode::OK, "application/json", big.as_bytes());
        let text = r["content"][1]["text"].as_str().unwrap();
        assert!(text.len() < MAX_TEXT + 100 && text.contains("[... cut:"));
        assert!(r["content"][0]["text"].as_str().unwrap().contains("ask for less"));
        let r = result_of("GET /client/v4/kv", StatusCode::OK, "application/octet-stream", &[0xff, 0x00]);
        assert_eq!(r["content"][1]["text"], "/wA=");
        let r = result_of("GET /client/v4/w", StatusCode::OK, "application/javascript", b"export default {}");
        assert_eq!(r["content"][1]["text"], "export default {}");
    }

    #[test]
    fn the_bridge_writes_one_line_per_message_and_turns_http_errors_into_json_rpc_errors() {
        let line = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;
        let out = bridge_lines(line, StatusCode::OK, "application/json", b"{\n \"jsonrpc\": \"2.0\", \"id\": 3, \"result\": {}\n}");
        assert_eq!(out, vec![r#"{"id":3,"jsonrpc":"2.0","result":{}}"#.to_string()]);
        let out = bridge_lines(line, StatusCode::UNAUTHORIZED, "application/json", br#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#);
        let v: Value = serde_json::from_str(&out[0]).unwrap();
        assert_eq!(v["id"], 3);
        assert!(v["error"]["message"].as_str().unwrap().contains("HTTP 401: [10000] Authentication error"));
        assert!(bridge_lines(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, StatusCode::ACCEPTED, "", b"").is_empty());
        let sse = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{}}\n\n";
        assert_eq!(bridge_lines(line, StatusCode::OK, "text/event-stream", sse).len(), 1);
        assert!(Endpoint::parse("http://panel.example.com/client/v4/mcp").is_err(), "no token in clear text over the network");
        assert!(Endpoint::parse("http://127.0.0.1:8787/client/v4/mcp").is_ok());
        assert!(Endpoint::parse("https://user:pw@panel.example.com/client/v4/mcp").is_err());
        let e = Endpoint::parse("https://panel.example.com/client/v4/mcp").unwrap();
        assert_eq!((e.port, e.target.as_str(), e.authority.as_str()), (443, "/client/v4/mcp", "panel.example.com"));
    }

    // ---- through the API's router, as a client would ----

    struct Mcp {
        app: Router,
        auth: String,
        next: u64,
    }

    impl Mcp {
        async fn raw(&mut self, headers: Vec<(&str, &str)>, body: &str) -> (StatusCode, HeaderMap, Value) {
            // the defaults, unless the test gives its own
            let mut h: Vec<(&str, &str)> = [("content-type", "application/json"), ("accept", "application/json, text/event-stream")]
                .into_iter()
                .filter(|(k, _)| !headers.iter().any(|(name, _)| name == k))
                .collect();
            if !self.auth.is_empty() {
                h.push(("authorization", self.auth.as_str()));
            }
            h.extend(headers);
            let (sc, hd, b) = call_raw(&mut self.app, "POST", "/client/v4/mcp", h, body.as_bytes().to_vec()).await;
            (sc, hd, if b.is_empty() { Value::Null } else { serde_json::from_slice(&b).unwrap_or(Value::Null) })
        }
        async fn rpc(&mut self, method: &str, params: Value) -> Value {
            self.next += 1;
            let msg = json!({ "jsonrpc": "2.0", "id": self.next, "method": method, "params": params }).to_string();
            let (sc, _, v) = self.raw(vec![], &msg).await;
            assert_eq!(sc, StatusCode::OK, "{v}");
            assert_eq!(v["id"], self.next);
            v
        }
        async fn tool(&mut self, name: &str, arguments: Value) -> Value {
            self.rpc("tools/call", json!({ "name": name, "arguments": arguments })).await["result"].clone()
        }
    }

    fn text(result: &Value, i: usize) -> String {
        result["content"][i]["text"].as_str().unwrap_or_default().to_string()
    }

    async fn setup() -> (Arc<ApiState>, String, Mcp) {
        setup_with(None).await
    }

    async fn setup_with(panel_host: Option<&str>) -> (Arc<ApiState>, String, Mcp) {
        let dir = std::env::temp_dir().join(format!("fucf-mcp-{}", uuid::Uuid::new_v4().simple()));
        let mut st = make_test_state(&dir, crate::sync::NodeRole::Peer);
        Arc::get_mut(&mut st).expect("no other handle yet").panel_host = panel_host.map(str::to_string);
        st.accounts.create_user("admin@example.com", Role::Admin, Some("strong-pass-123"), "admin@example.com", &Client::default()).unwrap();
        let admin = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!("expected signed in"),
        };
        let app = crate::api::router(st.clone());
        let mcp = Mcp { app, auth: agent(&st, &admin), next: 0 };
        (st, admin, mcp)
    }

    /// An agent's grant (crate::mcp_auth) for whoever holds this session, as if they had just allowed it.
    fn agent(st: &ApiState, session: &str) -> String {
        let who = st.accounts.session(session.trim_start_matches("Bearer ")).expect("a session");
        let (_, value) = st.accounts.create_agent_token(who.user_id.as_deref().unwrap(), "test agent", 90, &Client::default()).unwrap();
        format!("Bearer {value}")
    }

    /// An agent's grant of the admin's, narrowed in the panel to these groups on this zone.
    async fn token(mcp: &mut Mcp, admin: &str, zone: &str, groups: &[&str]) -> String {
        let value = agent_of(mcp, admin).await;
        let h = vec![("authorization", value.as_str())];
        let (_, _, b) = call_raw(&mut mcp.app, "GET", "/client/v4/user/tokens/verify", h, vec![]).await;
        let id = serde_json::from_slice::<Value>(&b).unwrap()["result"]["id"].as_str().unwrap().to_string();
        let spec = json!({
            "name": "agent",
            "policies": [{ "effect": "allow", "resources": { format!("com.cloudflare.api.account.zone.{zone}"): "*" },
                           "permission_groups": groups.iter().map(|g| json!({ "name": g })).collect::<Vec<_>>() }],
        });
        let h = vec![("authorization", admin), ("content-type", "application/json")];
        let (sc, _, b) = call_raw(&mut mcp.app, "PUT", &format!("/client/v4/user/tokens/{id}"), h, spec.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        value
    }

    /// A new agent's grant for the holder of this session, made the way an agent gets one: the
    /// session allows it on the authorize page and the agent trades the code with its verifier.
    async fn agent_of(mcp: &mut Mcp, session: &str) -> String {
        use base64::Engine;
        let reg = json!({ "client_name": "Test agent", "redirect_uris": ["http://127.0.0.1:4321/cb"] });
        let (sc, _, b) = call_raw(&mut mcp.app, "POST", "/client/v4/mcp/register", vec![("content-type", "application/json")], reg.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
        let client_id = serde_json::from_slice::<Value>(&b).unwrap()["client_id"].as_str().unwrap().to_string();
        let verifier = "v".repeat(50);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
        let ask = json!({ "client_id": client_id, "redirect_uri": "http://127.0.0.1:9999/cb", "response_type": "code",
                          "code_challenge": challenge, "code_challenge_method": "S256", "state": "s1", "decision": "allow" });
        let h = vec![("authorization", session), ("content-type", "application/json")];
        let (sc, _, b) = call_raw(&mut mcp.app, "POST", "/client/v4/mcp/authorize/approve", h, ask.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        let redirect = serde_json::from_slice::<Value>(&b).unwrap()["result"]["redirect"].as_str().unwrap().to_string();
        assert!(redirect.starts_with("http://127.0.0.1:9999/cb?code=") && redirect.ends_with("&state=s1"), "{redirect}");
        let code = redirect.split("code=").nth(1).unwrap().split('&').next().unwrap().to_string();
        let form = format!("grant_type=authorization_code&code={code}&code_verifier={verifier}&client_id={}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb",
            percent_encoding::utf8_percent_encode(&client_id, percent_encoding::NON_ALPHANUMERIC));
        let h = vec![("content-type", "application/x-www-form-urlencoded")];
        let (sc, _, b) = call_raw(&mut mcp.app, "POST", "/client/v4/mcp/token", h, form.into_bytes()).await;
        assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
        format!("Bearer {}", serde_json::from_slice::<Value>(&b).unwrap()["access_token"].as_str().unwrap())
    }

    #[tokio::test]
    async fn only_an_agents_grant_given_by_a_fresh_sign_in_opens_the_endpoint() {
        use base64::Engine;
        let (st, admin, mut mcp) = setup().await;
        let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let grant = std::mem::take(&mut mcp.auth);
        // a panel session, an ordinary API token and the fleet token are all turned away, with where to ask
        let plain = {
            let spec = json!({ "name": "t", "policies": [{ "effect": "allow", "resources": { "com.cloudflare.api.account.*": "*" }, "permission_groups": [{ "name": "Zone Read" }] }] });
            let h = vec![("authorization", admin.as_str()), ("content-type", "application/json")];
            let (_, _, b) = call_raw(&mut mcp.app, "POST", "/client/v4/user/tokens", h, spec.to_string().into_bytes()).await;
            format!("Bearer {}", serde_json::from_slice::<Value>(&b).unwrap()["result"]["value"].as_str().unwrap())
        };
        for auth in [admin.clone(), plain.clone(), "Bearer test-token".to_string(), String::new()] {
            mcp.auth = auth.clone();
            let (sc, h, v) = mcp.raw(vec![], ping).await;
            assert_eq!((sc, v["errors"][0]["code"].clone()), (StatusCode::UNAUTHORIZED, json!(10000)), "{auth}");
            let challenge = h.get("www-authenticate").and_then(|v| v.to_str().ok()).unwrap_or_default();
            assert!(challenge.contains("resource_metadata=\"http://localhost/.well-known/oauth-protected-resource/client/v4/mcp\""), "{challenge}");
        }
        mcp.auth = grant.clone();
        let (sc, _, _) = mcp.raw(vec![], ping).await;
        assert_eq!(sc, StatusCode::OK);

        // the metadata an MCP client follows
        let (sc, _, b) = call_raw(&mut mcp.app, "GET", "/.well-known/oauth-protected-resource/client/v4/mcp", vec![], vec![]).await;
        let meta: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!((sc, meta["resource"].clone(), meta["authorization_servers"][0].clone()), (StatusCode::OK, json!("http://localhost/client/v4/mcp"), json!("http://localhost")));
        let (_, _, b) = call_raw(&mut mcp.app, "GET", "/.well-known/oauth-authorization-server", vec![], vec![]).await;
        let meta: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(meta["token_endpoint"], "http://localhost/client/v4/mcp/token");
        assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));

        // the grant is for MCP only: straight to the API it is refused, through a tool it works
        let (sc, _, _) = call_raw(&mut mcp.app, "GET", "/client/v4/zones", vec![("authorization", grant.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
        let r = mcp.tool("fucf_zones_list", json!({})).await;
        assert_eq!(r["isError"], false, "{r}");
        // and never mints credentials, changes the owner's sign-in or reads the users
        for (method, path) in [("POST", "/client/v4/user/tokens"), ("GET", "/client/v4/account"), ("POST", "/client/v4/account/api_key"), ("GET", "/client/v4/users"), ("GET", "/client/v4/backup")] {
            let r = mcp.tool(GENERIC, json!({ "method": method, "path": path, "body": { "name": "x" } })).await;
            assert_eq!(r["isError"], true, "{method} {path}: {r}");
        }
        let id = {
            let (_, _, b) = call_raw(&mut mcp.app, "GET", "/client/v4/user/tokens/verify", vec![("authorization", grant.as_str())], vec![]).await;
            serde_json::from_slice::<Value>(&b).unwrap()["result"]["id"].as_str().unwrap().to_string()
        };
        // nor is it rolled to a new value from the panel: only a fresh sign-in gives one
        let (sc, _, _) = call_raw(&mut mcp.app, "PUT", &format!("/client/v4/user/tokens/{id}/value"), vec![("authorization", admin.as_str())], vec![]).await;
        assert_eq!(sc, StatusCode::CONFLICT);

        // the approval takes a fresh panel session, not an API token, an agent's grant or an old session
        let reg = json!({ "client_name": "<b>Evil</b>", "redirect_uris": ["https://agent.example/cb"] });
        let (_, _, b) = call_raw(&mut mcp.app, "POST", "/client/v4/mcp/register", vec![("content-type", "application/json")], reg.to_string().into_bytes()).await;
        let client_id = serde_json::from_slice::<Value>(&b).unwrap()["client_id"].as_str().unwrap().to_string();
        let verifier = "w".repeat(43);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
        let ask = json!({ "client_id": client_id, "redirect_uri": "https://agent.example/cb", "response_type": "code",
                          "code_challenge": challenge, "code_challenge_method": "S256", "decision": "allow" });
        let routes = mcp.app.clone();
        let approve = |auth: String| {
            let body = ask.to_string().into_bytes();
            let mut app = routes.clone();
            async move { call_raw(&mut app, "POST", "/client/v4/mcp/authorize/approve", vec![("authorization", auth.as_str()), ("content-type", "application/json")], body).await }
        };
        for auth in [plain.clone(), grant.clone()] {
            let (sc, _, _) = approve(auth).await;
            assert_eq!(sc, StatusCode::FORBIDDEN);
        }
        let sid = st.accounts.session(admin.trim_start_matches("Bearer ")).unwrap().session_id.unwrap();
        st.accounts.age_session(&sid, 11 * 60);
        let (sc, _, b) = approve(admin.clone()).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        let fresh = match st.accounts.login("admin@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!(),
        };
        // somewhere the client never registered is refused, and nothing is sent there
        let mut wrong = ask.clone();
        wrong["redirect_uri"] = json!("https://evil.example/cb");
        let (sc, _, _) = call_raw(&mut mcp.app, "POST", "/client/v4/mcp/authorize/approve", vec![("authorization", fresh.as_str()), ("content-type", "application/json")], wrong.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        let (sc, _, b) = approve(fresh.clone()).await;
        assert_eq!(sc, StatusCode::OK);
        let redirect = serde_json::from_slice::<Value>(&b).unwrap()["result"]["redirect"].as_str().unwrap().to_string();
        let code = redirect.split("code=").nth(1).unwrap().to_string();
        let trade = |verifier: &str, uri: &str| {
            format!("grant_type=authorization_code&code={code}&code_verifier={verifier}&client_id={}&redirect_uri={}",
                percent_encoding::utf8_percent_encode(&client_id, percent_encoding::NON_ALPHANUMERIC),
                percent_encoding::utf8_percent_encode(uri, percent_encoding::NON_ALPHANUMERIC))
        };
        let form = vec![("content-type", "application/x-www-form-urlencoded")];
        // a wrong verifier spends the code too: it is good for one try
        let (sc, _, b) = call_raw(&mut mcp.app, "POST", "/client/v4/mcp/token", form.clone(), trade(&"x".repeat(43), "https://agent.example/cb").into_bytes()).await;
        assert_eq!((sc, serde_json::from_slice::<Value>(&b).unwrap()["error"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_grant")));
        let (sc, _, _) = call_raw(&mut mcp.app, "POST", "/client/v4/mcp/token", form.clone(), trade(&verifier, "https://agent.example/cb").into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "the code was spent");
        // turning the agent away sends it back with access_denied, and no code
        let mut deny = ask.clone();
        deny["decision"] = json!("deny");
        let (_, _, b) = call_raw(&mut mcp.app, "POST", "/client/v4/mcp/authorize/approve", vec![("authorization", fresh.as_str()), ("content-type", "application/json")], deny.to_string().into_bytes()).await;
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["result"]["redirect"], "https://agent.example/cb?error=access_denied");

        // the page: the agent's own name is shown as text, framing and inline scripts are refused
        let q = format!("client_id={}&redirect_uri=https%3A%2F%2Fagent.example%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256",
            percent_encoding::utf8_percent_encode(&client_id, percent_encoding::NON_ALPHANUMERIC));
        let (sc, h, b) = call_raw(&mut mcp.app, "GET", &format!("/client/v4/mcp/authorize?{q}"), vec![], vec![]).await;
        let html = String::from_utf8_lossy(&b);
        assert_eq!(sc, StatusCode::OK);
        assert!(html.contains("&lt;b&gt;Evil&lt;/b&gt;") && !html.contains("<b>Evil"), "{html}");
        let csp = h.get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or_default();
        assert!(csp.contains("frame-ancestors 'none'") && csp.contains("script-src 'self';"), "{csp}");
        let (sc, _, _) = call_raw(&mut mcp.app, "GET", &format!("/client/v4/mcp/authorize?{}", q.replace("agent.example", "evil.example")), vec![], vec![]).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        // a registration that is not this fleet's is not one
        let forged = format!("{}{}", &client_id[..client_id.len() - 2], if client_id.ends_with("AA") { "AB" } else { "AA" });
        let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
        let (sc, _, _) = call_raw(&mut mcp.app, "GET", &format!("/client/v4/mcp/authorize?{}", q.replace(&enc(&client_id), &enc(&forged))), vec![], vec![]).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        // nor does registration take somewhere to send the browser that is not https or this computer
        let reg = json!({ "redirect_uris": ["http://evil.example/cb"] });
        let (sc, _, _) = call_raw(&mut mcp.app, "POST", "/client/v4/mcp/register", vec![("content-type", "application/json")], reg.to_string().into_bytes()).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_handshake_agrees_on_a_version_and_lists_tools_and_resources() {
        let (_st, _admin, mut mcp) = setup().await;
        let v = mcp.rpc("initialize", json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } })).await;
        assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(v["result"]["serverInfo"]["name"], "fucf");
        assert!(v["result"]["capabilities"]["tools"].is_object() && v["result"]["capabilities"]["resources"].is_object());
        assert!(v["result"]["instructions"].as_str().unwrap().contains("fucf_api_request"));
        let v = mcp.rpc("initialize", json!({ "protocolVersion": "2025-03-26" })).await;
        assert_eq!(v["result"]["protocolVersion"], "2025-03-26", "the older version is taken");
        let v = mcp.rpc("initialize", json!({ "protocolVersion": "1999-01-01" })).await;
        assert_eq!(v["result"]["protocolVersion"], "2025-06-18", "an unknown one gets the newest");

        // the initialized notification, alone or after the version header
        let (sc, _, body) = mcp.raw(vec![("mcp-protocol-version", "2025-06-18")], r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await;
        assert_eq!((sc, body), (StatusCode::ACCEPTED, Value::Null));
        let (sc, _, _) = mcp.raw(vec![("mcp-protocol-version", "2024-01-01")], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST, "an unsupported version header");
        assert_eq!(mcp.rpc("ping", json!({})).await["result"], json!({}));

        let tools = mcp.rpc("tools/list", json!({})).await["result"]["tools"].clone();
        assert_eq!(tools.as_array().unwrap().len(), TOOLS.len());
        for t in tools.as_array().unwrap() {
            check_schema(t["name"].as_str().unwrap(), &t["inputSchema"]);
            for hint in ["readOnlyHint", "destructiveHint", "idempotentHint"] {
                assert!(t["annotations"][hint].is_boolean(), "{t}");
            }
        }
        let dns = tools.as_array().unwrap().iter().find(|t| t["name"] == "fucf_dns_record_delete").unwrap();
        assert_eq!((dns["annotations"]["destructiveHint"].clone(), dns["annotations"]["readOnlyHint"].clone()), (json!(true), json!(false)));
        assert!(dns["description"].as_str().unwrap().contains("DNS Write"));

        let resources = mcp.rpc("resources/list", json!({})).await["result"]["resources"].clone();
        assert_eq!(resources.as_array().unwrap().len(), 2);
        let doc = mcp.rpc("resources/read", json!({ "uri": "fucf://docs/api.md" })).await;
        assert!(doc["result"]["contents"][0]["text"].as_str().unwrap().starts_with("# fucf API"));
        assert_eq!(doc["result"]["contents"][0]["mimeType"], "text/markdown");
        let cat = mcp.rpc("resources/read", json!({ "uri": "fucf://api/catalogue.json" })).await;
        let entries: Value = serde_json::from_str(cat["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(entries.as_array().unwrap().len(), crate::catalogue::ROUTES.len());
        let missing = mcp.rpc("resources/read", json!({ "uri": "file:///etc/passwd" })).await;
        assert_eq!(missing["error"]["code"], RESOURCE_NOT_FOUND);
    }

    #[tokio::test]
    async fn malformed_messages_get_json_rpc_errors_and_notifications_nothing() {
        let (_st, _admin, mut mcp) = setup().await;
        let (sc, _, v) = mcp.raw(vec![], "{not json").await;
        assert_eq!((sc, v["error"]["code"].clone(), v["id"].clone()), (StatusCode::BAD_REQUEST, json!(PARSE_ERROR), Value::Null));
        for bad in [r#"{"id":1,"method":"ping"}"#, r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#, r#"{"jsonrpc":"2.0","id":1,"method":7}"#, r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#, r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, "42", r#"{"jsonrpc":"2.0","id":1}"#, "[]"] {
            let (sc, _, v) = mcp.raw(vec![], bad).await;
            assert_eq!((sc, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!(INVALID_REQUEST)), "{bad}");
        }
        let (sc, _, v) = mcp.raw(vec![], r#"{"jsonrpc":"2.0","id":"x","method":"prompts/list"}"#).await;
        assert_eq!((sc, v["error"]["code"].clone(), v["id"].clone()), (StatusCode::OK, json!(METHOD_NOT_FOUND), json!("x")));
        let (sc, _, v) = mcp.raw(vec![], r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":[1]}"#).await;
        assert_eq!((sc, v["error"]["code"].clone()), (StatusCode::OK, json!(INVALID_PARAMS)));
        // a notification of any name, and a response, are taken without an answer
        for quiet in [r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#, r#"{"jsonrpc":"2.0","id":5,"result":{}}"#] {
            let (sc, _, v) = mcp.raw(vec![], quiet).await;
            assert_eq!((sc, v), (StatusCode::ACCEPTED, Value::Null), "{quiet}");
        }
        // a batch (2025-03-26): answers for the requests only
        let (sc, _, v) = mcp.raw(vec![], r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#).await;
        assert_eq!((sc, v.as_array().map(Vec::len)), (StatusCode::OK, Some(1)));
        // unknown tool: a protocol error; bad arguments: a result the agent can read
        let v = mcp.rpc("tools/call", json!({ "name": "fucf_launch_rockets", "arguments": {} })).await;
        assert_eq!(v["error"]["code"], INVALID_PARAMS);
        let r = mcp.tool("fucf_zone_get", json!({ "zone_id": 5 })).await;
        assert_eq!(r["isError"], true);
        assert!(text(&r, 0).contains("must be a string"));
        // other content types, what cannot be answered, and the other methods
        let (sc, _, _) = mcp.raw(vec![("content-type", "text/plain")], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
        assert_eq!(sc, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let (sc, _, _) = mcp.raw(vec![("accept", "text/html")], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
        assert_eq!(sc, StatusCode::NOT_ACCEPTABLE);
        let big = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"x":"{}"}}}}"#, "a".repeat(MAX_BODY));
        let (sc, _, _) = mcp.raw(vec![], &big).await;
        assert_eq!(sc, StatusCode::PAYLOAD_TOO_LARGE);
        for method in ["GET", "DELETE"] {
            let (sc, h, _) = call_raw(&mut mcp.app, method, "/client/v4/mcp", vec![("authorization", mcp.auth.as_str())], vec![]).await;
            assert_eq!((sc, h.get("allow").and_then(|v| v.to_str().ok())), (StatusCode::METHOD_NOT_ALLOWED, Some("POST")), "{method}");
        }
    }

    #[tokio::test]
    async fn without_credentials_or_from_another_origin_the_endpoint_answers_as_the_api_does() {
        let (st, _admin, mut mcp) = setup().await;
        let auth = std::mem::take(&mut mcp.auth);
        let (sc, _, v) = mcp.raw(vec![], r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).await;
        assert_eq!((sc, v["errors"][0]["code"].clone()), (StatusCode::UNAUTHORIZED, json!(10000)), "the API's 401");
        mcp.auth = "Bearer not-a-token".into();
        let (sc, _, _) = mcp.raw(vec![], r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).await;
        assert_eq!(sc, StatusCode::UNAUTHORIZED);
        mcp.auth = auth;
        let (sc, _, v) = mcp.raw(vec![("origin", "https://evil.example")], r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).await;
        assert_eq!((sc, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!(INVALID_REQUEST)));
        let (sc, _, _) = mcp.raw(vec![("origin", "http://localhost:6274")], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = mcp.raw(vec![("origin", "https://panel.example.com")], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
        assert_eq!(sc, StatusCode::FORBIDDEN, "no panel host configured: only the node itself");
        drop((st, mcp));
        // the panel's own origin, once there is a panel host
        let (_st, _admin, mut mcp) = setup_with(Some("panel.example.com")).await;
        let (sc, _, _) = mcp.raw(vec![("origin", "https://panel.example.com")], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
        assert_eq!(sc, StatusCode::OK);
        let (sc, _, _) = mcp.raw(vec![("origin", "https://panel.example.com.evil.example")], r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
        assert_eq!(sc, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn tools_act_with_the_callers_token_and_nothing_more() {
        let (st, admin, mut mcp) = setup().await;
        let zone = st.store.create_zone("example.com").unwrap();
        let other = st.store.create_zone("example.net").unwrap();
        give(&st, &zone.id, "admin@example.com").await;
        give(&st, &other.id, "admin@example.com").await;
        let z = zone.id.clone();

        // the admin's session: a write through a tool lands
        let r = mcp.tool("fucf_dns_record_create", json!({ "zone_id": z, "record": { "type": "A", "name": "www", "content": "192.0.2.10", "ttl": 1 } })).await;
        assert_eq!(r["isError"], false, "{r}");
        let record: Value = serde_json::from_str(&text(&r, 1)).unwrap();
        let record_id = record["id"].as_str().unwrap().to_string();

        // a read-only token reads, and its writes come back as the API's 403
        let read_only = token(&mut mcp, &admin, &z, &["Zone Read", "DNS Read"]).await;
        mcp.auth = read_only.clone();
        let r = mcp.tool("fucf_dns_records_list", json!({ "zone_id": z, "type": "A" })).await;
        assert_eq!(r["isError"], false, "{r}");
        assert!(text(&r, 1).contains("192.0.2.10"));
        assert!(text(&r, 0).contains("1 item"));
        let r = mcp.tool("fucf_zones_list", json!({})).await;
        assert!(text(&r, 1).contains("example.com") && !text(&r, 1).contains("example.net"), "only the token's zone: {r}");
        let r = mcp.tool("fucf_dns_record_delete", json!({ "zone_id": z, "record_id": record_id })).await;
        assert_eq!(r["isError"], true);
        let detail: Value = serde_json::from_str(&text(&r, 1)).unwrap();
        assert_eq!((detail["status"].clone(), detail["errors"][0]["code"].clone()), (json!(403), json!(9109)), "{r}");
        assert!(st.store.get_record(&z, &record_id).is_ok(), "nothing was deleted");
        let r = mcp.tool(GENERIC, json!({ "method": "DELETE", "path": format!("/client/v4/zones/{z}/dns_records/{record_id}") })).await;
        assert_eq!(r["isError"], true, "the generic tool has no more rights: {r}");

        // a zone the token does not name is out of sight, by any tool
        let r = mcp.tool("fucf_zone_get", json!({ "zone_id": other.id })).await;
        assert_eq!(r["isError"], true, "{r}");
        let r = mcp.tool(GENERIC, json!({ "method": "GET", "path": format!("/client/v4/zones/{}/dns_records", other.id) })).await;
        assert_eq!(r["isError"], true, "{r}");
        // nor can it reach the panel's users, the replication or the endpoint itself
        for path in ["/client/v4/users", "/client/v4/replication/state", "/client/v4/mcp"] {
            let r = mcp.tool(GENERIC, json!({ "method": "GET", "path": path })).await;
            assert_eq!(r["isError"], true, "{path}: {r}");
        }
        let r = mcp.tool(GENERIC, json!({ "method": "GET", "path": "/etc/passwd" })).await;
        assert!(r["isError"] == true && text(&r, 0).contains("/client/v4/"));

        // a token for another user's zone: a viewer whose zone this is not
        st.accounts.create_user("viewer@example.com", Role::Viewer, Some("strong-pass-123"), "viewer@example.com", &Client::default()).unwrap();
        let viewer = match st.accounts.login("viewer@example.com", "strong-pass-123", &Client::default()).unwrap() {
            Login::Session(token, _) => format!("Bearer {token}"),
            _ => panic!(),
        };
        mcp.auth = agent_of(&mut mcp, &viewer).await;
        let r = mcp.tool("fucf_zone_get", json!({ "zone_id": z })).await;
        assert_eq!(r["isError"], true, "another user's zone: {r}");
        let r = mcp.tool("fucf_zones_list", json!({})).await;
        assert_eq!(text(&r, 1), "[]", "{r}");

        // the admin again: the generic tool and the account-level form, the catalogue's search
        mcp.auth = agent_of(&mut mcp, &admin).await;
        let r = mcp.tool(GENERIC, json!({ "method": "GET", "path": format!("/client/v4/accounts/{}/workers/scripts", crate::tokens::account_id()) })).await;
        assert_eq!(r["isError"], false, "{r}");
        let r = mcp.tool("fucf_api_catalogue", json!({ "search": "kv keys" })).await;
        assert_eq!(r["isError"], false, "{r}");
        let found: Value = serde_json::from_str(&text(&r, 1)).unwrap();
        assert!(found.as_array().unwrap().iter().any(|e| e["path"] == "/client/v4/kv/namespaces/{ns_id}/keys"), "{found}");
        assert!(found.as_array().unwrap().iter().all(|e| format!("{} {} {}", e["path"], e["summary"], e["section"]).to_lowercase().contains("kv")));
        let r = mcp.tool("fucf_dns_record_update", json!({ "zone_id": z, "record_id": record_id, "changes": { "content": "192.0.2.20" } })).await;
        assert_eq!(r["isError"], false, "{r}");
        assert_eq!(st.store.get_record(&z, &record_id).unwrap().1.content, "192.0.2.20");
        // a refused body comes back with the API's 400
        let r = mcp.tool("fucf_dns_record_create", json!({ "zone_id": z, "record": { "type": "A", "name": "x", "content": "not an address" } })).await;
        assert!(r["isError"] == true && text(&r, 0).contains("HTTP 400"), "{r}");
    }

    #[tokio::test]
    async fn workers_kv_and_d1_through_tools() {
        let (st, _admin, mut mcp) = setup().await;
        let r = mcp.tool("fucf_worker_upload", json!({ "name": "hello", "script": "export default { fetch() { return new Response('hi') } }" })).await;
        assert_eq!(r["isError"], false, "{r}");
        let r = mcp.tool("fucf_worker_get", json!({ "name": "hello" })).await;
        assert!(text(&r, 1).contains("new Response('hi')"), "{r}");
        let r = mcp.tool("fucf_worker_upload", json!({ "name": "broken", "script": "export default {" })).await;
        assert_eq!(r["isError"], true, "a syntax error is the API's 400");
        let r = mcp.tool(GENERIC, json!({ "method": "POST", "path": "/client/v4/kv/namespaces", "body": { "title": "cfg" } })).await;
        assert_eq!(r["isError"], false, "{r}");
        let ns = serde_json::from_str::<Value>(&text(&r, 1)).unwrap()["id"].as_str().unwrap().to_string();
        let r = mcp.tool("fucf_kv_put", json!({ "ns_id": ns, "key": "a/b", "value": "v1" })).await;
        assert_eq!(r["isError"], false, "{r}");
        let r = mcp.tool("fucf_kv_get", json!({ "ns_id": ns, "key": "a/b" })).await;
        assert_eq!(text(&r, 1), "v1", "{r}");
        let r = mcp.tool("fucf_kv_keys_list", json!({ "ns_id": ns })).await;
        assert!(text(&r, 1).contains("a/b"), "{r}");
        let r = mcp.tool("fucf_kv_delete", json!({ "ns_id": ns, "key": "a/b" })).await;
        assert_eq!(r["isError"], false, "{r}");
        let r = mcp.tool(GENERIC, json!({ "method": "POST", "path": "/client/v4/d1/database", "body": { "name": "app" } })).await;
        let db = serde_json::from_str::<Value>(&text(&r, 1)).unwrap()["uuid"].as_str().map(str::to_string);
        let db = db.unwrap_or_else(|| serde_json::from_str::<Value>(&text(&r, 1)).unwrap()["id"].as_str().unwrap().to_string());
        let r = mcp.tool("fucf_d1_query", json!({ "db_id": db, "sql": "SELECT ? + 1 AS n", "params": [41] })).await;
        assert!(r["isError"] == false && text(&r, 1).contains("42"), "{r}");
        let r = mcp.tool("fucf_fleet_status", json!({})).await;
        assert_eq!(r["isError"], false, "{r}");
        let _ = st;
    }
}
