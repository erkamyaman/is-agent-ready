use super::*;

/// Where a request ended after its redirects.
struct Followed {
    url: Url,
    reply: Reply,
    hops: Vec<Url>,
    /// Why the last redirect was not followed.
    stop: Option<String>,
}
/// Follows up to five redirects on the origin of `base`. A redirect to another origin,
/// without a location or beyond the fifth is kept as the reply and not followed.
fn follow(base: &Url, path: &str, mut get: impl FnMut(&Url) -> Result<Reply>) -> Result<Followed> {
    let mut url = resolve(base, path)?;
    url.set_fragment(None);
    let mut hops = Vec::new();
    loop {
        let reply = get(&url)?;
        if !matches!(reply.status, 301 | 302 | 303 | 307 | 308) {
            return Ok(Followed {
                url,
                reply,
                hops,
                stop: None,
            });
        }
        let next = match reply.header("location") {
            "" => Err("Redirect without location".to_owned()),
            _ if hops.len() == 5 => Err("Too many redirects".to_owned()),
            location => resolve(&url, location).map_err(|e| e.to_string()),
        };
        match next {
            Ok(mut next) => {
                next.set_fragment(None);
                hops.push(next.clone());
                url = next;
            }
            Err(stop) => {
                return Ok(Followed {
                    url,
                    reply,
                    hops,
                    stop: Some(stop),
                });
            }
        }
    }
}
impl Audit {
    pub(super) fn follow_get(&self, path: &str, accept: &str) -> Result<(Url, Reply, usize)> {
        let f = follow(&self.base, path, |url| {
            self.read(url.as_str(), accept, None)
        })?;
        if let Some(stop) = f.stop {
            bail!("{stop}")
        }
        Ok((f.url, f.reply, f.hops.len()))
    }
    // Resolve public skill links against the preview origin, then fetch only
    // from the local server. Never send the request to the public host.
    fn skill_url(&self, link: &str) -> Result<Url> {
        if self.local()
            && let Ok(origin) = std::env::var("IS_AGENT_READY_PREVIEW_ORIGIN")
        {
            let public = resolve(&Url::parse(&origin)?, link)?;
            let mut local = self.base.clone();
            local.set_path(public.path());
            local.set_query(public.query());
            return Ok(local);
        }
        resolve(&self.base, link)
    }
    fn discover(&self, path: &str, requested: &str) -> Result<Value> {
        let f = follow(&self.base, requested, |url| {
            self.read(url.as_str(), "*/*", None)
        })?;
        let r = &f.reply;
        let mut info = json!({"status":r.status,"type":r.mime()});
        if !f.hops.is_empty() || requested != path {
            info["resolvedPath"] = json!(f.url.path());
            if f.url.query().is_some() {
                info["resolvedHasQuery"] = json!(true);
            }
            info["redirects"] = json!(f.hops.len());
            info["redirectChain"] = json!(f.hops.iter().map(Url::path).collect::<Vec<_>>());
        }
        if let Some(stop) = f.stop {
            info["notFollowed"] = json!(stop);
        }
        if r.status == 200 {
            if r.html() {
                info["warning"] = json!("HTML fallback")
            } else if path == "/robots.txt" {
                robots(&self.base, &r.text(), &mut info);
            } else if path == "/sitemap.xml" {
                if !valid_map(&r.text()) {
                    info["warning"] = json!("Expected sitemap XML");
                }
            } else if (path.ends_with(".json") || path.ends_with("api-catalog"))
                && let Some(v) = fields(r, &mut info)
            {
                let skill = &v["skills"][0];
                if path.ends_with("agent-skills/index.json")
                    && let (Some(url), Some(digest)) =
                        (skill["url"].as_str(), skill["digest"].as_str())
                    && let url = self.skill_url(url)?
                    && url.path().starts_with("/.well-known/agent-skills/")
                {
                    let file = follow(&self.base, url.as_str(), |next| {
                        self.read(next.as_str(), "*/*", None)
                    })?;
                    info["firstDigestMatches"] = json!(
                        file.stop.is_none()
                            && file.reply.status == 200
                            && digest == fingerprint(&file.reply.body)
                    );
                }
            }
        }
        Ok(info)
    }
}

/// The first field names of a JSON discovery file. A body that is not JSON is a warning,
/// so the file counts as missing. Only a body that claims JSON and is broken is an error.
fn fields(r: &Reply, info: &mut Value) -> Option<Value> {
    match r.document() {
        Ok(Some(v)) if v.is_object() => {
            let keys = v.as_object().into_iter().flat_map(|o| o.keys().take(12));
            info["fields"] = json!(keys.collect::<Vec<_>>());
            return Some(v);
        }
        Ok(Some(_)) => info["error"] = json!("Expected JSON object"),
        Ok(None) => info["warning"] = json!("not JSON"),
        Err(e) => info["error"] = json!(e.to_string()),
    }
    None
}

// Use the same discovery evidence in the short audit and the full JSON output.
impl Audit {
    pub(super) fn discovery(&self) -> Value {
        let mut items = json!({});
        for path in DISCOVERY {
            items[path] = report(self.discover(path, path));
        }
        if !served_map(&items["/sitemap.xml"]) {
            let mut declared = Vec::new();
            for url in items["/robots.txt"]["sitemaps"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                let mut alt = report(self.discover("/sitemap.xml", url));
                let used = served_map(&alt);
                declared.push(json!({"url":url,"used":used,"result":alt}));
                if used {
                    alt["source"] = json!("robots.txt");
                    alt["originalStatus"] = items["/sitemap.xml"]["status"].clone();
                    alt["original"] = items["/sitemap.xml"].take();
                    items["/sitemap.xml"] = alt;
                    break;
                }
            }
            if !declared.is_empty() {
                items["/sitemap.xml"]["declared"] = json!(declared);
            }
        }
        items
    }
}

fn served_map(item: &Value) -> bool {
    item["status"] == 200 && item["warning"].is_null()
}

fn valid_map(xml: &str) -> bool {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return false;
    };
    let root = doc.root_element();
    let entry = match root.tag_name().name() {
        "urlset" => "url",
        "sitemapindex" => "sitemap",
        _ => return false,
    };
    root.children().any(|node| {
        node.tag_name().name() == entry
            && node.children().any(|child| {
                child.tag_name().name() == "loc"
                    && child.text().is_some_and(|s| !s.trim().is_empty())
            })
    })
}

fn robots(base: &Url, text: &str, info: &mut Value) {
    let mut maps = Vec::new();
    let mut agents = Vec::new();
    let mut policies = Vec::new();
    let mut group = false;
    let mut ai = false;
    let mut wildcard = false;
    let mut named_rules = false;
    let mut wildcard_rules = false;
    let mut rules = false;
    let mut saw_rule = false;
    for line in text.trim_start_matches('\u{feff}').lines() {
        let Some((key, value)) = line.split('#').next().unwrap_or("").split_once(':') else {
            continue;
        };
        let value = value.trim();
        if key.trim().eq_ignore_ascii_case("user-agent") {
            if saw_rule {
                agents.clear();
                ai = false;
                wildcard = false;
                saw_rule = false;
            }
            group = !value.is_empty();
            if group && agents.len() >= 32 {
                info["policiesTruncated"] = json!(true);
            }
            if group && agents.len() < 32 {
                agents.push(value.chars().take(128).collect::<String>());
            }
            // RFC 9309 section 2.2.1: a crawler without a matching group
            // uses the wildcard group. Keep both sources visible in mixed files.
            wildcard |= value == "*";
            ai |= matches!(
                value.to_ascii_lowercase().as_str(),
                "gptbot"
                    | "chatgpt-user"
                    | "oai-searchbot"
                    | "claudebot"
                    | "claude-user"
                    | "claude-searchbot"
                    | "google-extended"
                    | "perplexitybot"
                    | "ccbot"
                    | "applebot-extended"
                    | "bytespider"
            );
        } else if group
            && matches!(
                key.trim().to_ascii_lowercase().as_str(),
                "allow" | "disallow"
            )
        {
            saw_rule = true;
            rules = true;
            if value.starts_with('/') {
                named_rules |= ai;
                wildcard_rules |= wildcard;
            }
        }
        if value.is_empty() {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "sitemap" if maps.len() < 3 => {
                if let Ok(mut url) = resolve(base, value) {
                    url.set_fragment(None);
                    if (url.path() != "/sitemap.xml" || url.query().is_some())
                        && !maps.contains(&url.to_string())
                    {
                        maps.push(url.to_string());
                    }
                }
            }
            key @ ("content-signal" | "content-usage") => {
                saw_rule = true;
                if info["policy"].is_null() {
                    info["policy"] = json!(value);
                    info["policySource"] = json!(key);
                }
                if policies.len() < 32 {
                    let rule = if key == "content-signal" {
                        "Content-Signal"
                    } else {
                        "Content-Usage"
                    };
                    policies.push(json!({"rule":rule,"userAgents":agents,"value":value}));
                } else {
                    info["policiesTruncated"] = json!(true);
                }
            }
            _ => {}
        }
    }
    if !policies.is_empty() {
        info["policies"] = json!(policies);
    }
    info["rules"] = json!(rules);
    info["aiBotRules"] = json!(named_rules || wildcard_rules);
    info["aiBotRuleSource"] = json!(match (named_rules, wildcard_rules) {
        (true, true) => Some("mixed"),
        (true, false) => Some("explicit"),
        (false, true) => Some("wildcard"),
        _ => None,
    });
    if !maps.is_empty() {
        info["sitemaps"] = json!(maps);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn robots_sitemaps_and_policy_by_group() {
        let mut info = json!({});
        robots(
            &Url::parse("https://example.org").unwrap(),
            "\u{feff}# Content-Signal: ai-train=yes\n\
             sitemap:https://example.org/a.xml # first\n\
             User-Agent: *\n\
             Allow: /\n\
             \tcontent-signal :  search=yes, ai-input=yes, ai-train=no  \n\
             User-agent: Googlebot\r\n\
             USER-AGENT: bingbot\r\n\
             Content-Usage: /blog/ train-ai=n # not for the blog\r\n\
             Content-Signal:\n\
             SITEMAP: /b.xml\n",
            &mut info,
        );
        assert_eq!(
            info["sitemaps"],
            json!(["https://example.org/a.xml", "https://example.org/b.xml"])
        );
        assert_eq!(
            info["policies"],
            json!([
                json!({"rule": "Content-Signal", "userAgents": ["*"], "value": "search=yes, ai-input=yes, ai-train=no"}),
                json!({"rule": "Content-Usage", "userAgents": ["Googlebot", "bingbot"], "value": "/blog/ train-ai=n"}),
            ])
        );
    }
    #[test]
    fn redirects_are_followed_on_the_same_origin_only() {
        let base = Url::parse("https://example.org").unwrap();
        let reply = |status, location: &str| {
            let mut headers = HeaderMap::new();
            if !location.is_empty() {
                headers.insert("location", location.parse().unwrap());
            }
            Reply {
                status,
                version: Version::HTTP_11,
                headers,
                body: vec![],
            }
        };
        let f = follow(&base, "/sitemap.xml", |url| {
            Ok(match url.path() {
                "/sitemap.xml" => reply(301, "/sitemap-index.xml#top"),
                _ => reply(200, ""),
            })
        })
        .unwrap();
        assert_eq!(f.url.as_str(), "https://example.org/sitemap-index.xml");
        assert_eq!(f.hops, std::slice::from_ref(&f.url));
        assert!(f.stop.is_none() && f.reply.status == 200);
        let mut calls = 0;
        let f = follow(&base, "/llms.txt", |_| {
            calls += 1;
            Ok(reply(302, "https://other.example/llms.txt"))
        })
        .unwrap();
        assert_eq!((calls, f.reply.status, f.hops.len()), (1, 302, 0));
        assert!(f.stop.is_some());
        let mut calls = 0;
        let f = follow(&base, "/loop", |_| {
            calls += 1;
            Ok(reply(307, "/loop"))
        })
        .unwrap();
        assert_eq!((calls, f.hops.len()), (6, 5));
        assert_eq!(f.stop.as_deref(), Some("Too many redirects"));
        let f = follow(&base, "/", |_| Ok(reply(308, ""))).unwrap();
        assert_eq!(f.stop.as_deref(), Some("Redirect without location"));
    }

    #[test]
    fn ai_rules_include_wildcard_fallback() {
        let base = Url::parse("https://example.org/").unwrap();
        for (text, source) in [
            (
                "User-agent: *\nAllow: /\nContent-Signal: search=yes, ai-input=yes, ai-train=no",
                Some("wildcard"),
            ),
            (
                "USER-AGENT: * # default\r\nDisallow: /private/",
                Some("wildcard"),
            ),
            ("User-agent: GPTBot\nAllow: /", Some("explicit")),
            (
                "User-agent: *\nAllow: /\nUser-agent: GPTBot\nDisallow: /",
                Some("mixed"),
            ),
            (
                "User-agent: *\nUser-agent: Other\nAllow: /",
                Some("wildcard"),
            ),
            ("User-agent: *\n# Allow: /\nSitemap: /map.xml", None),
            (
                "User-agent: *\nDisallow:\nUser-agent: Other\nAllow: /",
                None,
            ),
            ("User-agent: *\nAllow: invalid", None),
            ("User-agent: Other\nAllow: /", None),
        ] {
            let mut info = json!({});
            robots(&base, text, &mut info);
            assert_eq!(info["aiBotRules"], source.is_some(), "{text}");
            assert_eq!(info["aiBotRuleSource"], json!(source), "{text}");
        }
    }

    #[test]
    fn distinct_sitemap_query() {
        let mut info = json!({});
        robots(
            &Url::parse("https://example.org/").unwrap(),
            "Sitemap: /sitemap.xml\nSitemap: /sitemap.xml?format=xml",
            &mut info,
        );
        assert_eq!(
            info["sitemaps"],
            json!(["https://example.org/sitemap.xml?format=xml"])
        );
    }
    #[test]
    fn the_declared_sitemap_that_was_used_is_marked() {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                let request = lines.next().unwrap().unwrap();
                while lines.next().is_some_and(|l| !l.unwrap().is_empty()) {}
                let (status, body) = match request.split(' ').nth(1).unwrap() {
                    "/robots.txt" => (
                        200,
                        "Sitemap: /sitemap.xml?format=old\nSitemap: /sitemap.xml?key=s3cret",
                    ),
                    "/sitemap.xml?key=s3cret" => (
                        200,
                        "<urlset><url><loc>https://a.test/</loc></url></urlset>",
                    ),
                    _ => (404, ""),
                };
                write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let found = open(&Url::parse(&base).unwrap()).unwrap().discovery();
        let map = &found["/sitemap.xml"];
        assert_eq!(map["resolvedPath"], "/sitemap.xml");
        assert_eq!(map["resolvedHasQuery"], true);
        let declared = map["declared"].as_array().unwrap();
        let used: Vec<_> = declared.iter().map(|d| &d["used"]).collect();
        assert_eq!(used, [false, true]);
        assert_eq!(declared[1]["url"], format!("{base}/sitemap.xml?key=s3cret"));
    }
    #[test]
    fn robots_directives_are_bounded_and_same_origin() {
        let mut info = json!({});
        let base = Url::parse("https://example.org/").unwrap();
        robots(
            &base,
            "# Content-Signal: ignored\nContent-Signal: # empty\ncOnTeNt-Usage: ai=n # note\nSitemap: //evil.test/map\nSitemap: https://user@example.org/test\nSitemap: /index.xml\nSitemap: /index.xml\nSitemap: /two\nSitemap: /three\nSitemap: /four",
            &mut info,
        );
        assert_eq!(info["policy"], "ai=n");
        assert_eq!(info["policySource"], "content-usage");
        assert_eq!(
            info["sitemaps"],
            json!([
                "https://example.org/index.xml",
                "https://example.org/two",
                "https://example.org/three"
            ])
        );
    }
    #[test]
    fn a_body_that_is_not_json_is_missing() {
        use crate::tests::reply;
        for body in ["", "Not found"] {
            let mut info = json!({"status": 200, "type": "text/plain"});
            assert!(fields(&reply(200, "text/plain", body), &mut info).is_none());
            assert_eq!(info["warning"], "not JSON");
            assert!(info["error"].is_null() && info["status"] == 200);
        }
        let mut info = json!({});
        fields(&reply(200, "application/json", "{\"skills\":"), &mut info);
        assert!(info["error"].as_str().unwrap().starts_with("invalid JSON"));
        let mut info = json!({});
        fields(&reply(200, "application/json", "[]"), &mut info);
        assert_eq!(info["error"], "Expected JSON object");
        let mut info = json!({});
        assert!(fields(&reply(200, "text/plain", "{\"name\":1}"), &mut info).is_some());
        assert_eq!(info["fields"], json!(["name"]));
    }
    #[test]
    fn sitemap_structures() {
        assert!(valid_map(
            "<sitemapindex><sitemap><loc>https://site.test/x.xml</loc></sitemap></sitemapindex>"
        ));
        assert!(valid_map(
            "<urlset><url><loc>https://site.test/</loc></url></urlset>"
        ));
        for invalid in [
            "",
            "<html/>",
            "<urlset/>",
            "<urlset><url><loc/></url></urlset>",
        ] {
            assert!(!valid_map(invalid));
        }
    }
}
