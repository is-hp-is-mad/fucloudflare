//! AI crawler control: a zone can refuse the crawlers of AI companies, and
//! tell them in its `robots.txt` not to come. Settings named and valued as
//! Cloudflare's bot management ones where Cloudflare has them:
//!
//! - `ai_bots_protection`: `disabled` (the default) or `block`. When it
//!   blocks, a request whose User-Agent names one of [`AI_CRAWLERS`] gets
//!   `403` (the edge's block page, a security event of source `ai_bots`),
//!   checked in the WAF right after the custom rules and API Shield, so a
//!   `skip` rule can let one of them in. `/robots.txt` itself is never
//!   refused: a crawler has to be able to read what it is asked to do.
//! - `ai_bots_scope` (fcf's own): `all` (the default) or `training`, which
//!   leaves out the crawlers that fetch for a search index or for a person
//!   asking an assistant, and covers only those that gather training data.
//!   It applies to both the block and the robots.txt entries.
//! - `is_robots_txt_managed`: the edge answers `/robots.txt` with the
//!   origin's file and, below it, a marked block of `User-agent:` lines for
//!   the crawlers in scope with `Disallow: /` (see [`merge`]). An origin
//!   with no file (`404`, `410`) gets one made of that block alone. This is
//!   independent of `ai_bots_protection`: a zone can ask politely and not
//!   block (the todo's "only robots.txt rules"), block and not ask, or both.
//!
//! The rule field `fcf.bot.ai_crawler` is true for such a request whatever
//! the settings, and `fcf.bot.ai_crawler.purpose` says `training`,
//! `search` or `assistant` (empty otherwise), so a zone can write its own
//! policy instead (`fcf.bot.ai_crawler and not http.request.uri.path
//! wildcard "/blog/*"`).
//!
//! What is matched is the User-Agent alone. The operators that publish the
//! addresses their crawlers use (OpenAI, Anthropic, Perplexity, ...) do so
//! in lists of real networks, which this public repository does not carry
//! (it holds example addresses only); a zone that wants them can load them
//! into an IP list (crate::lists) and write `ip.src in $openai`. A
//! crawler that hides behind a browser's User-Agent is beyond this module;
//! the bot score (crate::edge::botscore) still sees most of them.
//!
//! Search engines must never be shut out by mistake: no entry is a search
//! engine's own crawler (Googlebot, Bingbot, Applebot, ...), tokens are
//! matched as whole words (`GPTBot` is not found in `NotGPTBot` or
//! `GPTBot-Fake`), and a request the reputation check verified as a
//! search engine's crawler (its User-Agent from that engine's own network)
//! is never taken for an AI crawler even if its User-Agent also names one.
//! Google-Extended and Applebot-Extended are robots.txt tokens only: Google
//! and Apple crawl with their search crawlers and read these tokens to know
//! what they may train on, so they appear in the robots.txt block and are
//! never matched against a User-Agent.

use super::{full, read_up_to, Body, Prefixed};
use crate::expr::ReqInfo;
use crate::items::Settings;
use crate::store::StoreError;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Response, StatusCode};
use serde_json::{json, Value};

/// What a crawler fetches for, as its operator documents it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Gathers pages to train models on.
    Training,
    /// Builds the index an AI search product answers from.
    Search,
    /// Fetches a page because a person asked an assistant about it.
    Assistant,
}

impl Purpose {
    /// The name rules and the API use (`fcf.bot.ai_crawler.purpose`).
    pub fn name(self) -> &'static str {
        match self {
            Purpose::Training => "training",
            Purpose::Search => "search",
            Purpose::Assistant => "assistant",
        }
    }
}

/// One AI crawler, by the product token its operator documents.
#[derive(Debug, PartialEq, Eq)]
pub struct AiCrawler {
    /// The token of `User-agent:` lines in robots.txt, and (where
    /// `in_user_agent`) the word its requests carry in their User-Agent.
    pub token: &'static str,
    pub operator: &'static str,
    pub purpose: Purpose,
    /// Its requests say so in their User-Agent. False for tokens that only
    /// mean something in robots.txt: nothing is ever blocked by them.
    pub in_user_agent: bool,
}

const fn crawler(token: &'static str, operator: &'static str, purpose: Purpose, in_user_agent: bool) -> AiCrawler {
    AiCrawler { token, operator, purpose, in_user_agent }
}

/// The AI crawlers this edge knows, the one place they are listed.
///
/// Where it came from: each operator's own documentation of its crawlers
/// and user agents, as of 2026-11 -- OpenAI's overview of its crawlers
/// (GPTBot, OAI-SearchBot, ChatGPT-User), Anthropic's page on its bots
/// (ClaudeBot, Claude-SearchBot, Claude-User), Google's list of its
/// crawlers (Google-Extended, a robots.txt token only), Apple's page on
/// Applebot (Applebot-Extended, robots.txt only), Common Crawl's CCBot
/// page, ByteDance's Bytespider page, Perplexity's crawler page
/// (PerplexityBot, Perplexity-User), Meta's web crawler page
/// (meta-externalagent, meta-externalfetcher), Amazon's Amazonbot page
/// (which says its data may train Amazon's models), DuckDuckGo's
/// DuckAssistBot page and Mistral's MistralAI-User page. Generic fetchers
/// that are not documented as AI crawlers (GoogleOther, FacebookBot) are
/// left out.
///
/// How to update it: add or change an entry here with the token exactly
/// as the operator writes it in its robots.txt examples, its operator, the
/// purpose it documents and whether its requests carry the token in their
/// User-Agent; never a search engine's own crawler (see the module notes).
/// Then add the token to the test `every_documented_user_agent_is_matched`
/// with a User-Agent the operator publishes, and to the README list. The
/// panel and the API read the list from here.
pub const AI_CRAWLERS: &[AiCrawler] = &[
    crawler("GPTBot", "OpenAI", Purpose::Training, true),
    crawler("OAI-SearchBot", "OpenAI", Purpose::Search, true),
    crawler("ChatGPT-User", "OpenAI", Purpose::Assistant, true),
    crawler("ClaudeBot", "Anthropic", Purpose::Training, true),
    crawler("Claude-SearchBot", "Anthropic", Purpose::Search, true),
    crawler("Claude-User", "Anthropic", Purpose::Assistant, true),
    crawler("Google-Extended", "Google", Purpose::Training, false),
    crawler("Applebot-Extended", "Apple", Purpose::Training, false),
    crawler("CCBot", "Common Crawl", Purpose::Training, true),
    crawler("Bytespider", "ByteDance", Purpose::Training, true),
    crawler("PerplexityBot", "Perplexity", Purpose::Search, true),
    crawler("Perplexity-User", "Perplexity", Purpose::Assistant, true),
    crawler("meta-externalagent", "Meta", Purpose::Training, true),
    crawler("meta-externalfetcher", "Meta", Purpose::Assistant, true),
    crawler("Amazonbot", "Amazon", Purpose::Training, true),
    crawler("DuckAssistBot", "DuckDuckGo", Purpose::Assistant, true),
    crawler("MistralAI-User", "Mistral AI", Purpose::Assistant, true),
];

/// `ai_bots_protection` values (Cloudflare's, without `only_on_ad_pages`:
/// the edge cannot tell which pages carry ads).
pub const PROTECTION: [&str; 2] = ["disabled", BLOCK];
/// The value that blocks.
pub const BLOCK: &str = "block";
/// `ai_bots_scope` values.
pub const SCOPES: [&str; 2] = ["all", TRAINING_ONLY];
/// The scope of training crawlers alone.
pub const TRAINING_ONLY: &str = "training";

/// The path whose answer is managed (exactly; paths are case-sensitive).
pub const ROBOTS_PATH: &str = "/robots.txt";
/// The largest robots.txt the edge hands out with its block in it: what
/// RFC 9309 asks crawlers to read at least (500 KiB). An origin's file that
/// would not fit with the block goes out as it came.
pub const MAX_ROBOTS: usize = 500 * 1024;
/// The lines around the block the edge adds (comments to crawlers).
pub const BEGIN_MARK: &str = "# BEGIN fucf managed AI crawler rules";
pub const END_MARK: &str = "# END fucf managed AI crawler rules";

// ------------------------------------------------------------ matching ----

/// A User-Agent names a token as a whole word (any case): a word ends
/// where a letter, digit, `-` or `_` does not follow, so `GPTBot/1.2` and
/// `(compatible; GPTBot)` name GPTBot, `NotGPTBot`, `GPTBotX` and
/// `GPTBot-Fake` do not. Bytes of other scripts count as word bytes, so a
/// look-alike glued to a non-ASCII letter does not match either. Every
/// token is made of word bytes only, so it is named when it is one whole
/// run of word bytes: the User-Agent is cut into such runs once (this runs
/// for every request).
fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b >= 0x80
}

/// The runs of word bytes of `s`.
fn words(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|&b| !is_word(b)).filter(|w| !w.is_empty())
}

/// A search engine's crawler from that engine's own network, by the
/// reputation check's list (crate::edge::reputation::CRAWLERS), the words
/// that are no AI crawler's: what [`detect`] must never take for one.
fn search_engine_at_home(user_agent: &str, asn: i64) -> bool {
    let ua = user_agent.to_ascii_lowercase();
    super::reputation::CRAWLERS.iter().any(|(word, asns)| {
        ua.contains(word) && asns.contains(&asn) && !AI_CRAWLERS.iter().any(|c| c.token.eq_ignore_ascii_case(word))
    })
}

/// The AI crawler a request's User-Agent names (the first of
/// [`AI_CRAWLERS`] it names), if any. `verified_crawler` is the reputation
/// check's word (crate::edge::reputation::Assessment::verified_crawler)
/// and `asn` the visitor's network: a search engine at home is never one.
pub fn detect(user_agent: &str, asn: i64, verified_crawler: bool) -> Option<&'static AiCrawler> {
    if user_agent.is_empty() || (verified_crawler && search_engine_at_home(user_agent, asn)) {
        return None;
    }
    debug_assert!(AI_CRAWLERS.iter().all(|c| c.token.bytes().all(is_word)));
    // the first crawler in the list that the User-Agent names
    let mut first: Option<usize> = None;
    for w in words(user_agent.as_bytes()) {
        if let Some(i) = AI_CRAWLERS.iter().position(|c| c.in_user_agent && c.token.len() == w.len() && w.eq_ignore_ascii_case(c.token.as_bytes())) {
            first = Some(first.map_or(i, |f| f.min(i)));
        }
    }
    first.map(|i| &AI_CRAWLERS[i])
}

/// Is `crawler` covered by the zone's scope?
pub fn in_scope(settings: &Settings, crawler: &AiCrawler) -> bool {
    settings.ai_bots_scope != TRAINING_ONLY || crawler.purpose == Purpose::Training
}

/// The crawler to refuse this request as, when the zone blocks AI crawlers
/// (in the WAF, crate::edge::waf, after the custom rules and API Shield).
pub fn mitigation(settings: &Settings, info: &ReqInfo) -> Option<&'static AiCrawler> {
    if settings.ai_bots_protection != BLOCK || info.path == ROBOTS_PATH {
        return None;
    }
    info.ai_crawler.filter(|c| in_scope(settings, c))
}

// ---------------------------------------------------------- robots.txt ----

/// Does this request get the managed robots.txt? (Before any rule changes
/// the path: it is the visitor's `/robots.txt` that is managed.)
pub fn robots_wanted(settings: &Settings, paused: bool, info: &ReqInfo) -> bool {
    settings.is_robots_txt_managed && !paused && info.path == ROBOTS_PATH && matches!(info.method.as_str(), "GET" | "HEAD")
}

/// Ask for the whole file, uncompressed, whatever the visitor asked: no
/// range, no validators (the answer is a different body from the origin's,
/// so the origin's `304` or entity tag would be wrong) and no compression
/// (the edge compresses its answer for the visitor itself). A `HEAD` is
/// fetched as a `GET` so that the length is known; true when it was one.
pub fn ask_whole(headers: &mut HeaderMap, method: &mut String) -> bool {
    for name in [
        header::ACCEPT_ENCODING,
        header::RANGE,
        header::IF_RANGE,
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_MATCH,
        header::IF_UNMODIFIED_SINCE,
    ] {
        headers.remove(name);
    }
    let head = method == "HEAD";
    if head {
        *method = "GET".into();
    }
    head
}

/// The product tokens of the `User-agent:` lines of a robots.txt, in lower
/// case (RFC 9309: the key in any case, a comment after `#`, the token up
/// to a space or `/`).
fn listed_agents(file: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(file);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    text.split('\n')
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("");
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case("user-agent").then(|| value.trim().split([' ', '\t', '/']).next().unwrap_or("").to_ascii_lowercase())
        })
        .filter(|token| !token.is_empty())
        .collect()
}

/// The origin's robots.txt with the edge's block below it: the origin's
/// bytes as they came, a line break if its last line had none, an empty
/// line, then [`BEGIN_MARK`], one `User-agent:` line for each crawler in
/// scope that the origin's file does not name already (its own rules for
/// an agent win, whatever they say), `Disallow: /` and [`END_MARK`]. Line
/// breaks follow the origin's (CRLF if its first line ends so). `None`
/// when there is nothing to add or the result would pass [`MAX_ROBOTS`].
pub fn merge(origin: &[u8], settings: &Settings) -> Option<Vec<u8>> {
    let listed = listed_agents(origin);
    let wanted: Vec<&AiCrawler> =
        AI_CRAWLERS.iter().filter(|c| in_scope(settings, c) && !listed.iter().any(|l| l.eq_ignore_ascii_case(c.token))).collect();
    if wanted.is_empty() {
        return None;
    }
    let crlf = origin.iter().position(|&b| b == b'\n').is_some_and(|i| i > 0 && origin[i - 1] == b'\r');
    let eol: &[u8] = if crlf { b"\r\n" } else { b"\n" };
    let mut out = origin.to_vec();
    if !out.is_empty() {
        if !out.ends_with(b"\n") {
            out.extend_from_slice(eol);
        }
        out.extend_from_slice(eol);
    }
    let mut line = |text: &str| {
        out.extend_from_slice(text.as_bytes());
        out.extend_from_slice(eol);
    };
    line(BEGIN_MARK);
    line("# Added by the edge: this site asks these AI crawlers not to fetch its pages.");
    for c in &wanted {
        line(&format!("User-agent: {}", c.token));
    }
    line("Disallow: /");
    line(END_MARK);
    (out.len() <= MAX_ROBOTS).then_some(out)
}

/// The answer to a managed `/robots.txt` (see [`robots_wanted`]): the
/// origin's (or the Worker's) `200` merged, its `404` / `410` replaced by
/// the block alone, anything else (a redirect, an error, a compressed body
/// the origin sent anyway, a file too large) as it came. `head`: the
/// visitor asked with `HEAD` ([`ask_whole`]), so the body is left out and
/// only its length told.
pub async fn robots_answer(resp: Response<Body>, settings: &Settings, head: bool) -> Response<Body> {
    let status = resp.status();
    let (mut parts, body) = resp.into_parts();
    let missing = matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE);
    let encoded = parts.headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()).is_some_and(|e| !e.trim().is_empty() && !e.trim().eq_ignore_ascii_case("identity"));
    let as_it_came = |parts: hyper::http::response::Parts, body: Body| Response::from_parts(parts, if head { full(Bytes::new()) } else { body });
    if !missing && (status != StatusCode::OK || encoded) {
        return as_it_came(parts, body);
    }
    // a missing file's page says nothing a crawler needs: the block alone
    let origin: Vec<u8> = if missing {
        Vec::new()
    } else {
        match read_up_to(body, MAX_ROBOTS).await {
            Ok((chunks, None)) => chunks.concat(),
            Ok((chunks, Some(rest))) => return as_it_came(parts, Prefixed { head: chunks.into(), rest }.boxed()),
            Err(e) => {
                tracing::debug!("reading the origin's robots.txt: {e}");
                // what was promised cannot be sent: an empty answer that says so
                parts.headers.remove(header::CONTENT_LENGTH);
                return Response::from_parts(parts, full(Bytes::new()));
            }
        }
    };
    let Some(file) = merge(&origin, settings) else {
        if missing {
            // (never happens: an empty file names no crawler) the page was dropped, so is its length
            parts.headers.remove(header::CONTENT_LENGTH);
        }
        return as_it_came(parts, full(origin));
    };
    parts.status = StatusCode::OK;
    for name in [header::CONTENT_ENCODING, header::ETAG, header::LAST_MODIFIED, header::CONTENT_RANGE, header::ACCEPT_RANGES, header::TRANSFER_ENCODING] {
        parts.headers.remove(name);
    }
    parts.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(file.len()));
    Response::from_parts(parts, full(if head { Bytes::new() } else { Bytes::from(file) }))
}

// ----------------------------------------------------------------- API ----

fn invalid<T>(msg: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Invalid(msg.into()))
}

/// `GET /zones/{id}/bot_management`: the fields of Cloudflare's that fucf
/// has, and its own scope.
pub fn view(settings: &Settings) -> Value {
    json!({
        "ai_bots_protection": settings.ai_bots_protection,
        "is_robots_txt_managed": settings.is_robots_txt_managed,
        "ai_bots_scope": settings.ai_bots_scope,
        // Cloudflare's Bot Fight Mode is fucf's bot_fight_mode (crate::edge::botfight)
        "fight_mode": settings.bot_fight_mode != "off",
        "bot_fight_mode": settings.bot_fight_mode,
    })
}

/// The settings a `PUT` / `PATCH` body changes, as zone settings, for
/// crate::store::Store::update_settings_async (which checks the values).
/// Fields left out keep their value. `fight_mode` turns bot fight mode
/// (crate::edge::botfight) on (at `low`, or the mode it had) or off;
/// `bot_fight_mode` sets the mode itself. Another field of Cloudflare's bot
/// management (`enable_js`, ...) is refused unless it is `null`: fucf has
/// none of them, and silently taking one would leave the zone believing it is on.
pub fn patch(body: &Value, current: &Settings) -> Result<Vec<(String, Value)>, StoreError> {
    let Some(fields) = body.as_object() else { return invalid("the body is a JSON object") };
    let mut changes = Vec::new();
    for (name, value) in fields {
        match name.as_str() {
            "ai_bots_protection" | "ai_bots_scope" if value.is_string() => changes.push((name.clone(), value.clone())),
            "is_robots_txt_managed" if value.is_boolean() => changes.push((name.clone(), value.clone())),
            "bot_fight_mode" if value.is_string() => changes.push((name.clone(), value.clone())),
            "fight_mode" if value.is_boolean() => {
                let on = if current.bot_fight_mode == "off" { "low" } else { current.bot_fight_mode.as_str() };
                changes.push(("bot_fight_mode".into(), json!(if value == &json!(true) { on } else { "off" })));
            }
            _ if value.is_null() => {}
            "ai_bots_protection" | "ai_bots_scope" | "is_robots_txt_managed" | "bot_fight_mode" | "fight_mode" => return invalid(format!("{name}: wrong type")),
            other => return invalid(format!("unsupported field '{other}' (supported: ai_bots_protection, is_robots_txt_managed, ai_bots_scope, fight_mode, bot_fight_mode)")),
        }
    }
    Ok(changes)
}

/// `GET /zones/{id}/bot_management/ai_crawlers`: the list, for the panel
/// and for anyone writing their own rules.
pub fn crawlers() -> Value {
    Value::Array(
        AI_CRAWLERS
            .iter()
            .map(|c| json!({ "token": c.token, "operator": c.operator, "purpose": c.purpose.name(), "user_agent": c.in_user_agent }))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(ua: &str) -> Option<&'static str> {
        detect(ua, 0, false).map(|c| c.token)
    }

    fn settings(protection: &str, scope: &str) -> Settings {
        Settings { ai_bots_protection: protection.into(), ai_bots_scope: scope.into(), ..Default::default() }
    }

    fn request(ua: &str, path: &str) -> ReqInfo {
        ReqInfo { path: path.into(), method: "GET".into(), ai_crawler: detect(ua, 0, false), headers: vec![("user-agent".into(), ua.into())], ..Default::default() }
    }

    #[test]
    fn every_documented_user_agent_is_matched() {
        for (ua, token) in [
            ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.example/gptbot)", "GPTBot"),
            ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.example/searchbot", "OAI-SearchBot"),
            ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.example/bot", "ChatGPT-User"),
            ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.example)", "ClaudeBot"),
            ("Mozilla/5.0 (compatible; Claude-SearchBot/1.0)", "Claude-SearchBot"),
            ("Mozilla/5.0 (compatible; Claude-User/1.0)", "Claude-User"),
            ("CCBot/2.0 (https://commoncrawl.example/faq/)", "CCBot"),
            ("Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.example)", "Bytespider"),
            ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.example/perplexitybot)", "PerplexityBot"),
            ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.example/perplexity-user)", "Perplexity-User"),
            ("meta-externalagent/1.1 (+https://developers.facebook.example/docs/sharing/webmasters/crawler)", "meta-externalagent"),
            ("meta-externalfetcher/1.1 (+https://developers.facebook.example/docs/sharing/webmasters/crawler)", "meta-externalfetcher"),
            ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1; +https://developer.amazon.example/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36", "Amazonbot"),
            ("DuckAssistBot/1.2; (+http://duckduckgo.example/duckassistbot.html)", "DuckAssistBot"),
            ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-User/1.0; +https://docs.mistral.example/robots)", "MistralAI-User"),
        ] {
            assert_eq!(agent(ua), Some(token), "{ua}");
        }
        // every entry with a User-Agent is in the list above
        let tested = 15;
        assert_eq!(AI_CRAWLERS.iter().filter(|c| c.in_user_agent).count(), tested);
    }

    #[test]
    fn tokens_match_in_any_case_and_only_as_whole_words() {
        assert_eq!(agent("gptbot"), Some("GPTBot"));
        assert_eq!(agent("GPTBOT/1.0"), Some("GPTBot"));
        assert_eq!(agent("x (gPtBoT; +url)"), Some("GPTBot"));
        assert_eq!(agent("META-EXTERNALAGENT/1.1"), Some("meta-externalagent"));
        for look_alike in [
            "NotGPTBot/1.0",
            "GPTBotX",
            "GPTBot-Fake/1.0",
            "GPTBot_2",
            "my-ccbot/1.0",
            "XClaudeBot",
            "Claude-Users/1.0",
            "\u{e9}GPTBot",
            "GPTBot\u{e9}",
            "GPT Bot",
            "GPT-Bot",
            "Claude",
            "Perplexity",
            "Amazon",
            "",
        ] {
            assert_eq!(agent(look_alike), None, "{look_alike:?}");
        }
    }

    #[test]
    fn robots_only_tokens_never_match_a_user_agent() {
        assert_eq!(agent("Google-Extended"), None);
        assert_eq!(agent("Mozilla/5.0 (compatible; Applebot-Extended/0.1)"), None);
        for c in AI_CRAWLERS.iter().filter(|c| !c.in_user_agent) {
            assert_eq!(agent(c.token), None, "{}", c.token);
        }
    }

    #[test]
    fn search_engine_crawlers_and_browsers_are_never_ai_crawlers() {
        for ua in [
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.example/bot.html)",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.example/bot.html) Chrome/125.0.0.0 Safari/537.36",
            "Googlebot-Image/1.0",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.example/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.example/go/applebot)",
            "DuckDuckBot/1.1; (+http://duckduckgo.example/duckduckbot.html)",
            "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.example/bots)",
            "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.example/search/spider.html)",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
            "curl/8.5.0",
        ] {
            assert_eq!(agent(ua), None, "{ua}");
            let blocking = settings(BLOCK, "all");
            assert_eq!(mitigation(&blocking, &request(ua, "/page")), None, "{ua}");
        }
    }

    #[test]
    fn a_verified_search_engine_is_never_taken_for_an_ai_crawler_even_if_it_names_one() {
        let mixed = "Mozilla/5.0 (compatible; Googlebot/2.1; GPTBot/1.0)";
        // from Google's network, as the reputation check verified it
        assert_eq!(detect(mixed, 15169, true), None);
        assert_eq!(detect("Mozilla/5.0 (compatible; bingbot/2.0) ClaudeBot", 8075, true), None);
        // the same claim from elsewhere is a script that says it is GPTBot
        assert_eq!(detect(mixed, 64496, false).map(|c| c.token), Some("GPTBot"));
        assert_eq!(detect(mixed, 64496, true).map(|c| c.token), Some("GPTBot"), "verified by another word, not as Google");
        // Bytespider is verified on its own network and is an AI crawler all the same
        assert_eq!(detect("Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.example)", 396986, true).map(|c| c.token), Some("Bytespider"));
        // a ByteDance address that also says Googlebot is no search engine at home
        assert_eq!(detect("Bytespider Googlebot", 396986, true).map(|c| c.token), Some("Bytespider"));
    }

    #[test]
    fn the_block_covers_the_scope_and_never_robots_txt() {
        let all = settings(BLOCK, "all");
        let training = settings(BLOCK, TRAINING_ONLY);
        let off = settings("disabled", "all");
        let gpt = request("GPTBot/1.2", "/a");
        let user = request("ChatGPT-User/1.0", "/a");
        assert_eq!(mitigation(&all, &gpt).map(|c| c.token), Some("GPTBot"));
        assert_eq!(mitigation(&all, &user).map(|c| c.token), Some("ChatGPT-User"));
        assert_eq!(mitigation(&training, &gpt).map(|c| c.token), Some("GPTBot"));
        assert_eq!(mitigation(&training, &user), None, "an assistant is not a training crawler");
        assert_eq!(mitigation(&training, &request("PerplexityBot/1.0", "/a")), None, "nor is a search crawler");
        assert_eq!(mitigation(&off, &gpt), None);
        assert_eq!(mitigation(&all, &request("GPTBot/1.2", ROBOTS_PATH)), None);
        assert_eq!(mitigation(&all, &request("GPTBot/1.2", "/robots.txt/x")).map(|c| c.token), Some("GPTBot"));
        assert_eq!(mitigation(&all, &request("GPTBot/1.2", "/ROBOTS.TXT")).map(|c| c.token), Some("GPTBot"));
        assert_eq!(mitigation(&all, &ReqInfo { path: "/a".into(), ..Default::default() }), None, "no User-Agent");
    }

    #[test]
    fn purposes_have_the_names_rules_use() {
        let names: Vec<&str> = [Purpose::Training, Purpose::Search, Purpose::Assistant].iter().map(|p| p.name()).collect();
        assert_eq!(names, ["training", "search", "assistant"]);
        let list = crawlers();
        assert_eq!(list.as_array().unwrap().len(), AI_CRAWLERS.len());
        assert_eq!(list[0], json!({ "token": "GPTBot", "operator": "OpenAI", "purpose": "training", "user_agent": true }));
        assert!(list.as_array().unwrap().iter().any(|c| c["token"] == "Google-Extended" && c["user_agent"] == false));
    }

    #[test]
    fn the_list_has_no_duplicate_and_no_search_engine_crawler() {
        for (i, c) in AI_CRAWLERS.iter().enumerate() {
            assert!(!AI_CRAWLERS[..i].iter().any(|d| d.token.eq_ignore_ascii_case(c.token)), "{} twice", c.token);
            assert!(c.token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'), "{} is a product token", c.token);
            for engine in ["googlebot", "bingbot", "applebot", "duckduckbot", "yandex", "baiduspider"] {
                assert!(!c.token.eq_ignore_ascii_case(engine), "{engine} is a search engine");
            }
        }
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[test]
    fn the_block_goes_below_the_origins_file_byte_for_byte() {
        let origin = b"User-agent: *\nDisallow: /private\n";
        let merged = merge(origin, &Settings::default()).unwrap();
        assert!(merged.starts_with(origin));
        let rest = text(&merged[origin.len()..]);
        assert!(rest.starts_with(&format!("\n{BEGIN_MARK}\n")), "{rest}");
        assert!(rest.ends_with(&format!("Disallow: /\n{END_MARK}\n")), "{rest}");
        for c in AI_CRAWLERS {
            assert_eq!(rest.matches(&format!("User-agent: {}\n", c.token)).count(), 1, "{}", c.token);
        }
        // the origin's last line had no line break: one is added, nothing else changes
        let bare = b"User-agent: *\nDisallow: /x";
        let merged = merge(bare, &Settings::default()).unwrap();
        assert!(merged.starts_with(b"User-agent: *\nDisallow: /x\n\n# BEGIN"), "{}", text(&merged));
        // nothing of the origin's is read as text: odd bytes stay as they were
        let odd = b"\xef\xbb\xbfUser-agent: *\nDisallow: /\xff\xfe\n";
        assert!(merge(odd, &Settings::default()).unwrap().starts_with(odd));
    }

    #[test]
    fn an_origin_without_a_file_gets_the_block_alone() {
        let made = text(&merge(b"", &Settings::default()).unwrap());
        assert!(made.starts_with(&format!("{BEGIN_MARK}\n")), "{made}");
        assert!(made.contains("User-agent: GPTBot\n") && made.contains("User-agent: Google-Extended\n"), "{made}");
        let training = text(&merge(b"", &settings("disabled", TRAINING_ONLY)).unwrap());
        assert!(training.contains("User-agent: GPTBot\n") && training.contains("User-agent: Applebot-Extended\n"), "{training}");
        assert!(!training.contains("ChatGPT-User") && !training.contains("PerplexityBot") && !training.contains("OAI-SearchBot"), "{training}");
    }

    #[test]
    fn agents_the_origin_already_names_are_left_to_the_origin() {
        let origin = b"# our rules\nUser-agent: gptbot  # we let it in\nAllow: /\n\nuser-AGENT:ClaudeBot/1.0\nUser-agent: CCBot\nDisallow: /secret\n";
        let merged = text(&merge(origin, &Settings::default()).unwrap());
        let block = &merged[origin.len()..];
        for named in ["GPTBot", "ClaudeBot", "CCBot"] {
            assert!(!block.contains(&format!("User-agent: {named}\n")), "{named}: {block}");
        }
        assert!(block.contains("User-agent: Bytespider\n"), "{block}");
        // a comment that only mentions an agent is not a rule for it
        let mention = b"# GPTBot is welcome\nUser-agent: *\nAllow: /\n";
        assert!(text(&merge(mention, &Settings::default()).unwrap()).contains("User-agent: GPTBot\n"));
        // every agent in scope named already: the origin's file as it is
        let all: String = AI_CRAWLERS.iter().map(|c| format!("User-agent: {}\nDisallow:\n", c.token)).collect();
        assert_eq!(merge(all.as_bytes(), &Settings::default()), None);
        let training: String = AI_CRAWLERS.iter().filter(|c| c.purpose == Purpose::Training).map(|c| format!("User-agent: {}\nDisallow: /\n", c.token)).collect();
        assert_eq!(merge(training.as_bytes(), &settings("disabled", TRAINING_ONLY)), None);
        assert!(merge(training.as_bytes(), &Settings::default()).is_some(), "the others still come for scope all");
    }

    #[test]
    fn a_crlf_file_gets_a_crlf_block() {
        let origin = b"User-agent: *\r\nDisallow: /tmp\r\nUser-agent: GPTBot\r\nAllow: /\r\n";
        let merged = merge(origin, &Settings::default()).unwrap();
        assert!(merged.starts_with(origin));
        let block = text(&merged[origin.len()..]);
        assert!(block.starts_with(&format!("\r\n{BEGIN_MARK}\r\n")), "{block:?}");
        assert!(!block.replace("\r\n", "").contains('\n'), "{block:?}");
        assert!(!block.contains("User-agent: GPTBot"), "{block:?}");
        // an unterminated last line of a CRLF file gets a CRLF
        let bare = b"User-agent: *\r\nDisallow: /tmp";
        assert!(merge(bare, &Settings::default()).unwrap().starts_with(b"User-agent: *\r\nDisallow: /tmp\r\n\r\n# BEGIN"));
    }

    #[test]
    fn a_file_that_would_grow_past_the_cap_is_left_alone() {
        let block_len = merge(b"", &Settings::default()).unwrap().len();
        let fits = [vec![b'#'; MAX_ROBOTS - block_len - 3], b"\n".to_vec()].concat();
        assert_eq!(merge(&fits, &Settings::default()).map(|m| m.len()), Some(MAX_ROBOTS - 1));
        let too_big = [vec![b'#'; MAX_ROBOTS - block_len], b"\n".to_vec()].concat();
        assert_eq!(merge(&too_big, &Settings::default()), None);
    }

    fn origin_answer(status: u16, headers: &[(&str, &str)], body: impl AsRef<[u8]>) -> Response<Body> {
        let mut resp = Response::new(full(Bytes::copy_from_slice(body.as_ref())));
        *resp.status_mut() = StatusCode::from_u16(status).unwrap();
        for (k, v) in headers {
            resp.headers_mut().insert(hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        resp
    }

    async fn read(resp: Response<Body>) -> (u16, HeaderMap, Vec<u8>) {
        let (parts, body) = resp.into_parts();
        (parts.status.as_u16(), parts.headers, body.collect().await.unwrap().to_bytes().to_vec())
    }

    #[tokio::test]
    async fn the_answer_has_the_right_type_length_and_no_stale_validators() {
        let s = Settings::default();
        let origin = origin_answer(200, &[("content-type", "text/plain"), ("etag", "\"v1\""), ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"), ("content-length", "24"), ("cache-control", "max-age=60")], b"User-agent: *\nAllow: /\n");
        let (status, headers, body) = read(robots_answer(origin, &s, false).await).await;
        assert_eq!(status, 200);
        assert!(body.starts_with(b"User-agent: *\nAllow: /\n\n# BEGIN"));
        assert_eq!(headers.get("content-type").unwrap(), "text/plain; charset=utf-8");
        assert_eq!(headers.get("content-length").unwrap().to_str().unwrap(), body.len().to_string());
        assert!(headers.get("etag").is_none() && headers.get("last-modified").is_none());
        assert_eq!(headers.get("cache-control").unwrap(), "max-age=60", "the origin's other headers stay");

        // HEAD: the length of the body a GET would get, and no body
        let origin = origin_answer(200, &[], b"User-agent: *\nAllow: /\n");
        let (_, headers, empty) = read(robots_answer(origin, &s, true).await).await;
        assert!(empty.is_empty());
        assert_eq!(headers.get("content-length").unwrap().to_str().unwrap(), body.len().to_string());
    }

    #[tokio::test]
    async fn a_missing_file_is_made_and_other_answers_pass_as_they_came() {
        let s = Settings::default();
        for status in [404, 410] {
            let (got, headers, body) = read(robots_answer(origin_answer(status, &[("content-type", "text/html")], b"<h1>Not found</h1>"), &s, false).await).await;
            assert_eq!(got, 200);
            assert_eq!(headers.get("content-type").unwrap(), "text/plain; charset=utf-8");
            assert!(body.starts_with(BEGIN_MARK.as_bytes()), "{}", text(&body));
        }
        for status in [301, 403, 500, 503] {
            let (got, _, body) = read(robots_answer(origin_answer(status, &[], b"as it came"), &s, false).await).await;
            assert_eq!((got, &body[..]), (status, &b"as it came"[..]));
        }
        // a body the origin compressed anyway is not touched
        let (_, headers, body) = read(robots_answer(origin_answer(200, &[("content-encoding", "gzip")], b"\x1f\x8bnot really"), &s, false).await).await;
        assert_eq!((headers.get("content-encoding").unwrap().to_str().unwrap(), &body[..]), ("gzip", &b"\x1f\x8bnot really"[..]));
        // nothing to add: the origin's bytes, its validators kept
        let all: String = AI_CRAWLERS.iter().map(|c| format!("User-agent: {}\nDisallow: /\n", c.token)).collect();
        let (_, headers, body) = read(robots_answer(origin_answer(200, &[("etag", "\"v2\"")], all.clone()), &s, false).await).await;
        assert_eq!((body, headers.get("etag").unwrap().to_str().unwrap()), (all.into_bytes(), "\"v2\""));
        // a file over the cap goes out whole, unchanged
        let (got, _, body) = read(robots_answer(origin_answer(200, &[], vec![b'#'; MAX_ROBOTS + 10]), &s, false).await).await;
        assert_eq!((got, body.len()), (200, MAX_ROBOTS + 10));
        // and a HEAD that passes on gets no body
        let (_, _, body) = read(robots_answer(origin_answer(500, &[], b"error"), &s, true).await).await;
        assert!(body.is_empty());
    }

    #[test]
    fn only_get_and_head_of_the_exact_path_are_managed_and_asked_whole() {
        let on = Settings { is_robots_txt_managed: true, ..Default::default() };
        let at = |method: &str, path: &str| ReqInfo { method: method.into(), path: path.into(), ..Default::default() };
        assert!(robots_wanted(&on, false, &at("GET", "/robots.txt")));
        assert!(robots_wanted(&on, false, &at("HEAD", "/robots.txt")));
        assert!(!robots_wanted(&on, true, &at("GET", "/robots.txt")), "a paused zone passes everything on");
        assert!(!robots_wanted(&Settings::default(), false, &at("GET", "/robots.txt")));
        for (method, path) in [("POST", "/robots.txt"), ("GET", "/Robots.txt"), ("GET", "/robots.txt/"), ("GET", "/a/robots.txt")] {
            assert!(!robots_wanted(&on, false, &at(method, path)), "{method} {path}");
        }
        let mut headers = HeaderMap::new();
        for (k, v) in [("accept-encoding", "gzip"), ("range", "bytes=0-9"), ("if-none-match", "\"v1\""), ("if-modified-since", "Wed, 21 Oct 2015 07:28:00 GMT"), ("user-agent", "GPTBot")] {
            headers.insert(hyper::header::HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        let mut method = "HEAD".to_string();
        assert!(ask_whole(&mut headers, &mut method));
        assert_eq!(method, "GET");
        assert_eq!(headers.keys().map(|k| k.as_str()).collect::<Vec<_>>(), ["user-agent"]);
        let mut get = "GET".to_string();
        assert!(!ask_whole(&mut headers, &mut get));
    }

    #[test]
    fn bot_management_bodies_change_only_what_they_name() {
        let d = Settings::default();
        assert_eq!(patch(&json!({}), &d).unwrap(), vec![]);
        let changes = patch(&json!({ "ai_bots_protection": "block", "is_robots_txt_managed": true, "fight_mode": null }), &d).unwrap();
        assert_eq!(changes, vec![("ai_bots_protection".to_string(), json!("block")), ("is_robots_txt_managed".to_string(), json!(true))]);
        assert_eq!(patch(&json!({ "ai_bots_scope": "training" }), &d).unwrap(), vec![("ai_bots_scope".to_string(), json!("training"))]);
        for bad in [
            json!([]),
            json!("block"),
            json!({ "ai_bots_protection": true }),
            json!({ "is_robots_txt_managed": "on" }),
            json!({ "ai_bots_scope": 1 }),
            json!({ "fight_mode": "on" }),
            json!({ "enable_js": false }),
        ] {
            assert!(patch(&bad, &d).is_err(), "{bad}");
        }
        let off = Settings { bot_fight_mode: "off".into(), ..Settings::default() };
        assert_eq!(patch(&json!({ "fight_mode": true }), &off).unwrap(), vec![("bot_fight_mode".to_string(), json!("low"))]);
        let high = Settings { bot_fight_mode: "high".into(), ..Settings::default() };
        assert_eq!(patch(&json!({ "fight_mode": true }), &high).unwrap(), vec![("bot_fight_mode".to_string(), json!("high"))]);
        assert_eq!(patch(&json!({ "fight_mode": false }), &high).unwrap(), vec![("bot_fight_mode".to_string(), json!("off"))]);
        let view = view(&Settings::default());
        assert_eq!(view, json!({ "ai_bots_protection": "disabled", "is_robots_txt_managed": false, "ai_bots_scope": "all", "fight_mode": true, "bot_fight_mode": "low" }));
    }
}
