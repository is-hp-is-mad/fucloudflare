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
//!         GET / HEAD with a bot score under 20 from a client that      bot_score
//!         does not say what it is (no User-Agent, half a browser's
//!         headers, a search engine's name from elsewhere)
//! high    all of medium, and any method with a bot score under 35,     bot_score
//!         programs that say what they are included (curl, agents)
//! ```
//!
//! Never asked: verified search engine crawlers, requests the edge makes
//! itself (no score), `/cdn-cgi/` and ACME paths, CORS preflights. A
//! firewall `skip` rule in front lets anything through (an API, webhooks).
//!
//! A program that says what it is ([`says_what_it_is`]: a monitoring agent,
//! curl, an SDK, a webhook) scores as low as programs do, and the score is
//! right: it is one. That is no reason to stop it, so low and medium do not,
//! and neither does the reputation of its address (the security level, short
//! of under attack mode, and the automatic firewall's challenge of a whole
//! network: see crate::edge::waf). It could never pass a check made for
//! browsers, so asking it is refusing it. What it does still counts: the
//! managed rules, the vulnerability patches, rate limits, bans of its own
//! address and the zone's own rules apply to it as to anybody. High is for
//! sites that only browsers have business on.
//!
//! Saying what it is takes no more than a User-Agent, and a scraper can
//! write any name there. It could before as well (an unknown name over a
//! modern TLS library scored over medium's floor); a script that wants to
//! pass for a browser is what low and medium are after.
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
        2 if idempotent && info.bot_score < 20 && !says_what_it_is(info) => Some("bot_score"),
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

/// Does the client say, in its User-Agent, that it is a program, and which?
/// "komari-agent/1.0", "Go-http-client/1.1", "curl/8.5.0",
/// "Mozilla/5.0 (compatible; UptimeRobot/2.0; ...)". Not one that says
/// nothing (a WebSocket handshake aside), that says it is a browser (in full or in part, or in its client
/// hints), or that takes the name of a search engine it is not (a real one
/// is told by its network: `verified_crawler`).
pub fn says_what_it_is(info: &ReqInfo) -> bool {
    let ua = info.header("user-agent");
    // a WebSocket without a name: many libraries send none (Node's ws, Rust's tungstenite), while
    // a browser always says who it is and from which page
    if ua.is_empty() && info.header("upgrade").trim().eq_ignore_ascii_case("websocket") {
        return ["origin", "sec-fetch-mode", "sec-ch-ua"].iter().all(|h| info.header(h).is_empty());
    }
    if !ua.bytes().any(|b| b.is_ascii_alphabetic()) || !info.header("sec-ch-ua").is_empty() {
        return false;
    }
    let lower = ua.to_ascii_lowercase();
    if lower.contains("headless") || (!info.verified_crawler && super::reputation::names_a_crawler(&lower)) {
        return false;
    }
    if super::botscore::names_a_tool(&lower) || (lower.contains("compatible;") && !lower.contains("msie") && !lower.contains("trident/")) {
        return true;
    }
    !lower.starts_with("mozilla") && !BROWSER_WORDS.iter().any(|word| lower.contains(word))
}

/// What browsers call themselves in a User-Agent, for the copies that leave
/// out "Mozilla/5.0".
const BROWSER_WORDS: &[&str] = &["applewebkit", "chrome/", "chromium/", "firefox/", "safari/", "gecko/", "edg/", "opera/", "opr/", "msie", "trident/"];

/// Why bot fight mode holds a request up, in words for the security events.
pub fn explain(why: &str, info: &ReqInfo) -> String {
    match why {
        "headless" => "a headless browser".into(),
        "tls_mismatch" => "the User-Agent names one browser, the TLS handshake is another's".into(),
        "tls_without_alpn" => "the User-Agent says browser, the TLS handshake is no browser's (no ALPN)".into(),
        "browser_headers_missing" => "the User-Agent says browser, but Accept-Language and Accept-Encoding are missing".into(),
        "fetch_metadata_missing" => "the User-Agent says Chrome, but Sec-Fetch-Mode is missing".into(),
        _ => format!("bot score {} ({})", info.bot_score, super::botscore::explain(info)),
    }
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
    fn medium_asks_who_does_not_say_what_it_is_and_high_every_program() {
        let curl = req("GET", "/", 15, &[("user-agent", "curl/8.5.0"), ("accept", "*/*")]);
        assert_eq!(suspect("medium", &curl, None), None, "a program that says so is no reason to ask");
        assert_eq!(suspect("high", &curl, None), Some("bot_score"));
        let nameless = req("GET", "/", 15, &[("accept", "*/*")]);
        assert_eq!(suspect("medium", &nameless, None), Some("bot_score"));
        assert_eq!(suspect("medium", &req("POST", "/hook", 15, &[]), None), None, "medium leaves POSTs (webhooks) alone");
        let webhook = req("POST", "/hook", 15, &[("user-agent", "GitHub-Hookshot/abc")]);
        assert_eq!(suspect("medium", &webhook, None), None);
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
    fn who_says_what_it_is() {
        let says = |ua: &str| says_what_it_is(&req("GET", "/", 5, &[("user-agent", ua)]));
        for ua in [
            "Go-http-client/1.1",
            "Go-http-client/2.0",
            "komari-agent/1.1.2",
            "curl/8.5.0",
            "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.22621.4391",
            "Mozilla/5.0 (Linux; Ubuntu 24.04; en-US) PowerShell/7.4.6",
            "python-requests/2.32.3",
            "Python/3.12 websockets/13.1",
            "Python-urllib/3.12",
            "okhttp/4.12.0",
            "node",
            "GitHub-Hookshot/044aadd",
            "Stripe/1.0 (+https://stripe.com/docs/webhooks)",
            "Uptime-Kuma/1.23.13",
            "Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
            "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
            "Dalvik/2.1.0 (Linux; U; Android 14; Pixel 8 Build/UQ1A)",
            "MyApp/3.2 CFNetwork/1494.0.7 Darwin/23.4.0",
            "git/2.43.0",
            "docker/26.1.0 go/go1.21.9",
            "Prometheus/2.53.0",
        ] {
            assert!(says(ua), "{ua}");
        }
        for ua in [
            "",
            "-",
            "  ",
            "12345",
            CHROME,
            FIREFOX,
            "Mozilla/5.0",
            "Mozilla",
            // a browser's name without the usual start
            "Chrome/131.0.0.0",
            "AppleWebKit/537.36 (KHTML, like Gecko)",
            "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)",
            // headless browsers, however they go on
            "HeadlessChrome/131.0.0.0",
            "python-playwright headless",
            // a search engine's name, from anywhere (the real ones are told by their network)
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Googlebot/2.1",
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
        ] {
            assert!(!says(ua), "{ua}");
        }
        // a browser's client hints next to a program's name: a copy of a browser
        assert!(!says_what_it_is(&req("GET", "/", 5, &[("user-agent", "curl/8.5.0"), ("sec-ch-ua", "\"Chromium\";v=\"131\"")])));
        let mut real = req("GET", "/", 50, &[("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")]);
        real.verified_crawler = true;
        assert!(says_what_it_is(&real));
    }

    #[test]
    fn the_reason_is_told_in_words() {
        let nameless = req("GET", "/", 12, &[("accept", "*/*")]);
        assert_eq!(explain("bot_score", &nameless), "bot score 12 (no User-Agent -30, no Accept-Language -15, no Accept-Encoding -5)");
        for why in ["headless", "tls_mismatch", "tls_without_alpn", "browser_headers_missing", "fetch_metadata_missing"] {
            assert!(!explain(why, &nameless).contains("bot score"), "{why} has words of its own");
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
        // a program that says what it is passes at medium, whatever its score; a nameless one does not
        assert_eq!(decide("medium", &ws("Go-http-client/1.1", 1, &[]), None), None);
        assert_eq!(decide("medium", &ws("", 10, &[]), None), None, "many WebSocket libraries send no name");
        assert_eq!(decide("medium", &ws("", 10, &[("origin", "https://example.com")]), None), Some(("bot_score", Act::Block)), "a page's, which always has one");
        assert_eq!(decide("medium", &ws("-", 10, &[]), None), Some(("bot_score", Act::Block)));
        assert_eq!(decide("high", &ws("Go-http-client/1.1", 10, &[]), None), Some(("bot_score", Act::Block)));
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
        assert_eq!(decide("medium", &curl, None), None);
        assert_eq!(decide("high", &curl, None), Some(("bot_score", Act::Block)));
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
        let page_call = req("GET", "/api/x", 10, &[("sec-fetch-mode", "cors"), ("accept", "application/json")]);
        assert_eq!(decide("medium", &page_call, None), Some(("bot_score", Act::Challenge)));
        let xhr = req("POST", "/api/x", 10, &[("user-agent", "x"), ("x-requested-with", "XMLHttpRequest")]);
        assert_eq!(decide("high", &xhr, None), Some(("bot_score", Act::Challenge)));
        let scraper = req("GET", "/", 10, &[("user-agent", "curl/8.5.0"), ("accept", "text/html,application/xhtml+xml")]);
        assert_eq!(decide("high", &scraper, None), Some(("bot_score", Act::Challenge)));
        // and real browsers are never held up
        for mode in MODES {
            assert_eq!(decide(mode, &req("GET", "/", 90, &browser(CHROME)), Some(CHROME_JA4)), None, "{mode}");
        }
    }
}
