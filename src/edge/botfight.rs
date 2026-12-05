//! Bot fight mode: requests that look automated get a JS challenge on their
//! own, without a firewall rule (the zone setting `bot_fight_mode`). A
//! browser passes it in the background and keeps the JS pass for 30
//! minutes; a script never gets one.
//!
//! ```text
//! mode    who is asked                                                 why
//! ------  -----------------------------------------------------------  -------------------------
//! off     nobody
//! low     a headless browser                                           headless
//! (the    a client whose User-Agent says browser but whose TLS          tls_mismatch
//! default) library is another browser's (JA4 over TCP)
//!         ... or whose TLS hello names no protocol (browsers always    tls_without_alpn
//!         do)
//!         ... sending neither Accept-Language nor Accept-Encoding     browser_headers_missing
//! medium  all of low, and:
//!         a recent Chrome over HTTPS without Sec-Fetch-Mode            fetch_metadata_missing
//!         GET / HEAD with a bot score under 20 (curl, scripts)         bot_score
//! high    all of medium, and any method with a bot score under 35      bot_score
//! ```
//!
//! Never asked: verified search engine crawlers, requests the edge makes
//! itself (no score), `/cdn-cgi/` and ACME paths, CORS preflights. A
//! firewall `skip` rule in front lets anything through (an API, webhooks).
//! Low only asks clients that pretend to be a browser, which no honest API
//! client or webhook does, so it is safe to leave on everywhere; medium and
//! high also ask honest scripts and belong on sites that are only visited
//! with a browser.
//!
//! Only what can show a challenge is challenged ([`decide`]): a page load
//! (the challenge page) or a call from a page, which says so with
//! `Sec-Fetch-Mode` or `X-Requested-With` (a JSON answer with
//! `fcf-mitigated: challenge` that the fcf script in the site's pages
//! settles and sends again). A WebSocket handshake, or a client that is no
//! browser (no fetch metadata, not asking for HTML: an agent, an RPC or API
//! client), could never pass one, so it is refused outright for what gives a
//! client away (headless, its TLS, missing headers, a bot score under the
//! mode's floor) and let on for `fetch_metadata_missing` alone: a Chrome
//! User-Agent on a tool that sends no Sec-Fetch headers is how many agents
//! and SDKs present themselves, and it is weak evidence once the TLS
//! already matched Chrome. A script that drops `Accept: text/html` to dodge
//! the page's challenge gains nothing: it is refused by the same signs, and
//! one that sends Sec-Fetch headers to look like a page's call only gets the
//! JSON challenge it cannot settle.

use crate::expr::ReqInfo;

pub const MODES: [&str; 4] = ["off", "low", "medium", "high"];

/// Why the request is to be asked, under the zone's mode; None to let it on.
/// `tcp_ja4` is the TLS fingerprint where this node took it over TCP (see
/// crate::edge::challenge::ja4_of).
pub fn suspect(mode: &str, info: &ReqInfo, tcp_ja4: Option<&str>) -> Option<&'static str> {
    let level = match mode {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        _ => return None,
    };
    if info.verified_crawler
        || info.bot_score == 0
        || info.method == "OPTIONS"
        || info.path.starts_with("/cdn-cgi/")
        || info.path.starts_with("/.well-known/acme-challenge/")
    {
        return None;
    }
    let ua = info.header("user-agent");
    if ua.contains("HeadlessChrome") || info.header("sec-ch-ua").contains("Headless") {
        return Some("headless");
    }
    if claims_browser(ua) {
        if let Some(ja4) = tcp_ja4 {
            if ja4.len() >= 10 && &ja4[8..10] == "00" {
                return Some("tls_without_alpn");
            }
            if let (Some(family), Some(claimed)) = (super::challenge::tls_family(ja4), super::challenge::claimed_engine(ua)) {
                if family != claimed {
                    return Some("tls_mismatch");
                }
            }
        }
        if info.header("accept-language").is_empty() && info.header("accept-encoding").is_empty() {
            return Some("browser_headers_missing");
        }
        if level >= 2 && info.ssl && info.header("sec-fetch-mode").is_empty() && recent_chrome(ua) {
            return Some("fetch_metadata_missing");
        }
    }
    let idempotent = matches!(info.method.as_str(), "GET" | "HEAD");
    match level {
        2 if idempotent && info.bot_score < 20 => Some("bot_score"),
        3 if info.bot_score < 35 => Some("bot_score"),
        _ => None,
    }
}

/// What bot fight mode does with a request it suspects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// A JS challenge (the page, or the JSON answer to a page's call).
    Challenge,
    /// Refused: the client could not show a challenge.
    Block,
}

/// Why the request is held up under the zone's mode, and how; None to let it on.
pub fn decide(mode: &str, info: &ReqInfo, tcp_ja4: Option<&str>) -> Option<(&'static str, Act)> {
    let why = suspect(mode, info, tcp_ja4)?;
    if can_show_challenge(info, tcp_ja4) {
        return Some((why, Act::Challenge));
    }
    match why {
        "fetch_metadata_missing" => None,
        _ => Some((why, Act::Block)),
    }
}

/// A page load, or a call made from a page (fetch / XHR): something a
/// browser can show or settle a challenge for. Not a WebSocket handshake
/// (a browser shows nothing of a refused one; the fcf script asks ahead
/// instead, see crate::edge::challenge). Fetch metadata, `X-Requested-With`
/// or asking for HTML say so; without them, all of a browser's other marks
/// together: a browser's User-Agent, `Accept-Language`, and a TLS handshake
/// of the engine the User-Agent names (a client that copied the headers
/// rarely copies that too). Fetch metadata alone is easy to copy, but a
/// copy of it only earns a challenge, never a pass.
pub fn can_show_challenge(info: &ReqInfo, tcp_ja4: Option<&str>) -> bool {
    if info.header("upgrade").trim().eq_ignore_ascii_case("websocket") {
        return false;
    }
    let accept = info.header("accept").to_ascii_lowercase();
    !info.header("sec-fetch-mode").is_empty()
        || !info.header("x-requested-with").is_empty()
        || accept.contains("text/html")
        || accept.contains("application/xhtml+xml")
        || looks_like_a_browser(info, tcp_ja4)
}

/// A browser by everything but fetch metadata (see [`can_show_challenge`]).
fn looks_like_a_browser(info: &ReqInfo, tcp_ja4: Option<&str>) -> bool {
    let ua = info.header("user-agent");
    let engine_fits = tcp_ja4
        .and_then(super::challenge::tls_family)
        .zip(super::challenge::claimed_engine(ua))
        .is_some_and(|(family, claimed)| family == claimed);
    claims_browser(ua) && !info.header("accept-language").is_empty() && engine_fits
}

/// A User-Agent that says it is a browser: "Mozilla/...", naming no tool
/// or crawler, and not one of the "(compatible; SomeBot/1.0)" kind (old
/// Internet Explorer aside).
fn claims_browser(ua: &str) -> bool {
    let lower = ua.to_ascii_lowercase();
    lower.starts_with("mozilla/")
        && !super::botscore::names_a_tool(&lower)
        && !(lower.contains("compatible;") && !lower.contains("msie") && !lower.contains("trident/"))
}

/// Chrome 90 and later sends Sec-Fetch-* on every request over HTTPS (not
/// Chrome on iOS, which is Safari underneath).
fn recent_chrome(ua: &str) -> bool {
    if ua.contains("CriOS/") || ua.contains("iPhone") || ua.contains("iPad") {
        return false;
    }
    let Some(at) = ua.find("Chrome/") else { return false };
    ua[at + 7..].split('.').next().and_then(|major| major.parse::<u32>().ok()).is_some_and(|major| major >= 90)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
    const CHROME_JA4: &str = "t13d1516h2_8daaf6152771_02713d6af862";
    const FIREFOX_JA4: &str = "t13d1715h2_5b57614c22b0_5c2c66f702b0";
    const PYTHON_JA4: &str = "t13d4907h1_0d8feac7bc37_7395dae3b2f3";

    fn req(method: &str, path: &str, score: i64, headers: &[(&str, &str)]) -> ReqInfo {
        ReqInfo {
            method: method.into(),
            path: path.into(),
            ssl: true,
            bot_score: score,
            headers: headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(),
            ..Default::default()
        }
    }

    fn browser(ua: &str) -> Vec<(&str, &str)> {
        vec![("user-agent", ua), ("accept", "text/html"), ("accept-language", "zh-CN"), ("accept-encoding", "gzip, br"), ("sec-fetch-mode", "navigate")]
    }

    #[test]
    fn real_browsers_are_never_asked_at_any_mode() {
        for mode in MODES {
            assert_eq!(suspect(mode, &req("GET", "/", 90, &browser(CHROME)), Some(CHROME_JA4)), None, "{mode}");
            assert_eq!(suspect(mode, &req("POST", "/form", 85, &browser(FIREFOX)), Some(FIREFOX_JA4)), None, "{mode}");
            // over HTTP/3 or behind the front there is no TCP fingerprint to hold against them
            assert_eq!(suspect(mode, &req("GET", "/", 90, &browser(CHROME)), None), None, "{mode}");
        }
    }

    #[test]
    fn low_asks_only_what_pretends_to_be_a_browser() {
        let ask = |info: &ReqInfo, ja4| suspect("low", info, ja4);
        // a script with a copied Chrome User-Agent: its TLS library tells
        assert_eq!(ask(&req("GET", "/", 60, &browser(CHROME)), Some(PYTHON_JA4)), None, "an unknown library is not held against it at low");
        assert_eq!(ask(&req("GET", "/", 60, &browser(CHROME)), Some(FIREFOX_JA4)), Some("tls_mismatch"));
        assert_eq!(ask(&req("GET", "/", 60, &browser(CHROME)), Some("t13d151600_8daaf6152771_02713d6af862")), Some("tls_without_alpn"));
        assert_eq!(ask(&req("GET", "/", 40, &[("user-agent", CHROME), ("accept", "*/*")]), None), Some("browser_headers_missing"));
        let headless = CHROME.replace("Chrome/", "HeadlessChrome/");
        assert_eq!(ask(&req("GET", "/", 60, &browser(&headless)), Some(CHROME_JA4)), Some("headless"));
        // honest clients are left alone at low, however low they score
        for ua in ["curl/8.5.0", "python-requests/2.32", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", ""] {
            assert_eq!(ask(&req("GET", "/", 5, &[("user-agent", ua)]), Some(PYTHON_JA4)), None, "{ua}");
        }
        // a Chrome without Sec-Fetch-Mode is only asked from medium on
        let mut no_fetch = browser(CHROME);
        no_fetch.retain(|(n, _)| *n != "sec-fetch-mode");
        assert_eq!(ask(&req("GET", "/", 80, &no_fetch), Some(CHROME_JA4)), None);
        assert_eq!(suspect("medium", &req("GET", "/", 80, &no_fetch), Some(CHROME_JA4)), Some("fetch_metadata_missing"));
        assert_eq!(suspect("off", &req("GET", "/", 5, &browser(&headless)), Some(FIREFOX_JA4)), None);
    }

    #[test]
    fn medium_and_high_ask_scripts_by_their_score() {
        let curl = req("GET", "/", 15, &[("user-agent", "curl/8.5.0"), ("accept", "*/*")]);
        assert_eq!(suspect("medium", &curl, None), Some("bot_score"));
        let webhook = req("POST", "/hook", 15, &[("user-agent", "GitHub-Hookshot/abc")]);
        assert_eq!(suspect("medium", &webhook, None), None, "medium leaves POSTs (webhooks) alone");
        assert_eq!(suspect("high", &webhook, None), Some("bot_score"));
        assert_eq!(suspect("high", &req("GET", "/", 34, &[("user-agent", "x")]), None), Some("bot_score"));
        assert_eq!(suspect("high", &req("GET", "/", 35, &[("user-agent", "x")]), None), None);
    }

    #[test]
    fn crawlers_the_edge_itself_and_its_own_paths_are_never_asked() {
        let mut crawler = req("GET", "/", 50, &[("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")]);
        crawler.verified_crawler = true;
        let headless = CHROME.replace("Chrome/", "HeadlessChrome/");
        for info in [
            crawler,
            req("GET", "/", 0, &[]),
            req("GET", "/cdn-cgi/challenge-platform/fcf.js", 5, &browser(&headless)),
            req("GET", "/.well-known/acme-challenge/x", 5, &[]),
            req("OPTIONS", "/api", 5, &browser(&headless)),
        ] {
            assert_eq!(suspect("high", &info, Some(FIREFOX_JA4)), None, "{} {}", info.method, info.path);
        }
    }

    #[test]
    fn only_what_can_show_a_challenge_is_challenged() {
        let headless = CHROME.replace("Chrome/", "HeadlessChrome/");
        let ws = |ua: &str, score: i64, extra: &[(&'static str, &'static str)]| {
            let mut h = vec![("upgrade", "websocket"), ("connection", "Upgrade"), ("accept-language", "zh-CN"), ("accept-encoding", "gzip")];
            h.extend_from_slice(extra);
            let mut info = req("GET", "/api/rpc2", score, &h);
            info.headers.push(("user-agent".into(), ua.into()));
            info
        };
        // the probe agent of the report: a Chrome User-Agent, no Sec-Fetch headers, over a WebSocket
        for mode in MODES {
            assert_eq!(decide(mode, &ws(CHROME, 55, &[]), Some(CHROME_JA4)), None, "{mode}");
        }
        // what gives a WebSocket client away still keeps it out, without a challenge it could not pass
        assert_eq!(decide("low", &ws(&headless, 55, &[]), Some(CHROME_JA4)), Some(("headless", Act::Block)));
        assert_eq!(decide("low", &ws(CHROME, 55, &[]), Some(FIREFOX_JA4)), Some(("tls_mismatch", Act::Block)));
        assert_eq!(decide("medium", &ws("Go-http-client/1.1", 10, &[]), None), Some(("bot_score", Act::Block)));
        assert_eq!(decide("medium", &ws("Go-http-client/1.1", 40, &[]), None), None);
        assert_eq!(decide("high", &ws("komari-agent", 30, &[]), None), Some(("bot_score", Act::Block)));
        // a browser's own WebSocket says Sec-Fetch-Mode: websocket; it is never challenged either
        let browser_ws = ws(&headless, 55, &[("sec-fetch-mode", "websocket")]);
        assert_eq!(decide("high", &browser_ws, Some(CHROME_JA4)), Some(("headless", Act::Block)));
        assert!(!can_show_challenge(&browser_ws, Some(CHROME_JA4)));

        // RPC and API clients: never challenged; refused only for what gives them away
        let rpc = |ua: &str, score: i64| req("POST", "/api/rpc", score, &[("user-agent", ua), ("content-type", "application/json"), ("accept-encoding", "gzip")]);
        assert_eq!(decide("high", &rpc(CHROME, 55), Some(CHROME_JA4)), None);
        assert_eq!(decide("high", &rpc(CHROME, 55), None), None);
        assert_eq!(decide("high", &rpc("python-requests/2.32", 20), None), Some(("bot_score", Act::Block)));
        let curl = req("GET", "/", 15, &[("user-agent", "curl/8.5.0"), ("accept", "*/*")]);
        assert_eq!(decide("medium", &curl, None), Some(("bot_score", Act::Block)));
        let api = req("GET", "/api/x", 80, &[("user-agent", CHROME), ("accept", "application/json"), ("accept-encoding", "gzip")]);
        assert_eq!(decide("high", &api, Some(CHROME_JA4)), None, "a Chrome User-Agent without fetch metadata on an API");
        // everything of a browser but fetch metadata: Chrome's own TLS and Accept-Language too. Chrome
        // sends fetch metadata, so this is a copy that also copied the handshake: a challenge, the
        // JSON one, which only a browser can settle
        let mut copied = api.clone();
        copied.headers.push(("accept-language".into(), "zh-CN,zh;q=0.9".into()));
        assert_eq!(decide("high", &copied, Some(CHROME_JA4)), Some(("fetch_metadata_missing", Act::Challenge)));
        // its handshake another engine's, or not seen here (behind a front): not a browser, let on as before
        assert_eq!(decide("high", &copied, Some(FIREFOX_JA4)), Some(("tls_mismatch", Act::Block)));
        assert_eq!(decide("high", &copied, None), None);

        // page loads and a page's own calls are challenged as before
        let mut no_fetch = browser(CHROME);
        no_fetch.retain(|(n, _)| *n != "sec-fetch-mode");
        assert_eq!(decide("medium", &req("GET", "/", 80, &no_fetch), Some(CHROME_JA4)), Some(("fetch_metadata_missing", Act::Challenge)));
        let page_call = req("GET", "/api/x", 10, &[("user-agent", "x"), ("sec-fetch-mode", "cors"), ("accept", "application/json")]);
        assert_eq!(decide("medium", &page_call, None), Some(("bot_score", Act::Challenge)));
        let xhr = req("POST", "/api/x", 10, &[("user-agent", "x"), ("x-requested-with", "XMLHttpRequest")]);
        assert_eq!(decide("high", &xhr, None), Some(("bot_score", Act::Challenge)));
        let scraper = req("GET", "/", 10, &[("user-agent", "curl/8.5.0"), ("accept", "text/html,application/xhtml+xml")]);
        assert_eq!(decide("medium", &scraper, None), Some(("bot_score", Act::Challenge)));
        // and real browsers are never held up
        for mode in MODES {
            assert_eq!(decide(mode, &req("GET", "/", 90, &browser(CHROME)), Some(CHROME_JA4)), None, "{mode}");
        }
    }
}
