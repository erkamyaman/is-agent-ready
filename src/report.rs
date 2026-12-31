use crate::{Audit, open, page_of, report, resolve};
use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use serde_json::{Value, json};

struct Plan {
    target: Url,
    paths: Vec<String>,
    categories: Vec<&'static str>,
    pages: bool,
    a2a: bool,
    auth: bool,
    poppy: bool,
    commerce: bool,
    interfaces: bool,
    dns: bool,
    level: bool,
    content: bool,
    active: bool,
    json: bool,
}

fn plan(args: impl IntoIterator<Item = String>) -> Result<Plan> {
    let mut args = args.into_iter();
    let target = Url::parse(&args.next().context("audit needs an address")?)
        .context("The address must be complete, such as https://example.com")?;
    resolve(&target, target.as_str())?;
    let mut p = Plan {
        paths: vec!["/".into()],
        target,
        categories: vec![],
        pages: false,
        a2a: false,
        auth: false,
        poppy: false,
        commerce: false,
        interfaces: false,
        dns: false,
        level: false,
        content: false,
        active: false,
        json: false,
    };
    let mut authorized = None;
    let own = page_of(&p.target);
    if own != "/" {
        p.paths.push(own);
    }
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--seo" => p.categories.push("seo"),
            "--aeo" => p.categories.push("aeo"),
            "--geo" => p.categories.push("geo"),
            "--a2a" => p.a2a = true,
            "--commerce" => p.commerce = true,
            "--poppy" => p.poppy = true,
            "--auth" => p.auth = true,
            "--interfaces" => p.interfaces = true,
            "--dns" => p.dns = true,
            "--json" => p.json = true,
            "--active" => p.active = true,
            "--authorized" => authorized = Some(args.next().context("--authorized needs a host")?),
            "--profile" => {
                ensure!(
                    args.next().as_deref() == Some("content"),
                    "Expected --profile content"
                );
                p.content = true;
            }
            "--level" => {
                ensure!(
                    args.next().as_deref() == Some("5"),
                    "Only --level 5 is supported"
                );
                p.level = true;
            }
            flag if flag.starts_with('-') => bail!("Unknown audit option {flag}. See --help"),
            _ if p.paths.contains(&arg) => {}
            _ => p.paths.push(arg),
        }
    }
    ensure!(
        !p.content || p.level,
        "--profile content requires --level 5"
    );
    if p.active {
        let host = p.target.host_str().unwrap_or_default();
        ensure!(
            authorized.as_deref() == Some(host),
            "--active makes real calls. Add --authorized {host} if you own this site or may test it"
        );
        p.a2a = true;
        p.auth = true;
    }
    if p.level
        || p.categories.is_empty()
            && !(p.a2a || p.auth || p.poppy || p.commerce || p.dns || p.interfaces)
    {
        p.poppy = true;
        (p.pages, p.a2a, p.auth) = (true, true, true);
    }
    p.categories.sort_unstable();
    p.categories.dedup();
    p.pages |= p.categories.is_empty() && !p.commerce && p.paths.len() > 1;
    Ok(p)
}

pub fn run(args: impl IntoIterator<Item = String>) -> Result<()> {
    let p = plan(args)?;
    let a = open(&p.target)?;
    let out = audit(&a, &p);
    if p.json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        print!("{}", words(&out));
    }
    if out["ok"] != true {
        std::process::exit(1);
    }
    Ok(())
}

fn audit(a: &Audit, p: &Plan) -> Value {
    let mut out = json!({
        "base": a.base.origin().ascii_serialization(),
        "checked": chrono::Utc::now().to_rfc3339(),
        "ok": false,
    });
    if !p.categories.is_empty() {
        a.search(&p.paths, &p.categories, &mut out);
    }
    if p.pages {
        out["pages"] = p
            .paths
            .iter()
            .map(|path| {
                let mut page = report(a.page(path));
                page["path"] = json!(path);
                page
            })
            .collect();
        out["discovery"] = a.discovery();
    }
    if p.a2a {
        out["a2a"] = report(a.a2a());
    }
    if p.auth {
        out["auth"] = report(a.auth());
    }
    if p.commerce {
        out["commerce"] = report(a.commerce(&p.paths));
    }
    if p.poppy {
        out["poppy"] = report(a.poppy());
    }
    if p.interfaces {
        out["interfaces"] = a.interfaces();
    }
    if p.dns {
        out["dnsAid"] = report(a.dns());
    }
    if p.active {
        out["active"] = report(a.active());
    }
    if p.level {
        out["level"] = if p.content {
            content_level(&out)
        } else {
            level(&out)
        };
    }
    out["ok"] = json!(passed(&out));
    if p.content {
        out["hasErrors"] = json!(rows(&out).iter().any(|row| row.0 == Mark::Wrong));
    }
    out
}

/// Nothing is wrong, and a requested level is met.
fn passed(out: &Value) -> bool {
    !rows(out).iter().any(|r| r.0 == Mark::Wrong) && out["level"]["met"] != false
}

fn served(out: &Value, path: &str) -> bool {
    let d = &out["discovery"][path];
    d["status"] == 200 && d["warning"].is_null() && d["error"].is_null()
}

fn content_level(out: &Value) -> Value {
    let page = &out["pages"][0];
    let robots = &out["discovery"]["/robots.txt"];
    let needs = [
        (
            "Robots rules",
            served(out, "/robots.txt") && robots["rules"] == true,
        ),
        ("Sitemap", served(out, "/sitemap.xml")),
        ("Discovery Link header", page["discoveryLink"] == true),
        (
            "Markdown negotiation",
            page["status"][0] == 200
                && page["types"][0]
                    .as_str()
                    .and_then(|t| t.split(';').next())
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/html"))
                && page["status"][2] == 200
                && page["markdown"] == true
                && page["varies"] == true
                && page["htmlVaries"] == true
                && page["htmlRestored"] == true,
        ),
        ("AI bot rules", robots["aiBotRules"] == true),
        (
            "Content use policy",
            page["policy"].is_string() || robots["policy"].is_string(),
        ),
    ];
    json!({
        "target":5,"profile":"content",
        "basis":"Local static content checks. DNS-AID and Search for Agents are advisory.",
        "met":needs.iter().all(|n|n.1),
        "needs":needs.iter().map(|(name,ok)|json!({"name":name,"ok":ok})).collect::<Vec<_>>(),
        "advisory":{
            "dnsAid":out["dnsAid"]["ok"],
            "searchForAgents":page["searchAdvertised"]==true && served(out,"/.well-known/search?q=about"),
        }
    })
}

/// Our own reading of what Level 5 needs. Cloudflare's scanner decides its own level.
fn level(out: &Value) -> Value {
    let page = &out["pages"][0];
    let served = |path: &str| served(out, path);
    let needs = [
        ("Pages as Markdown", page["markdown"] == true),
        (
            "robots.txt and a sitemap",
            served("/robots.txt") && served("/sitemap.xml"),
        ),
        (
            "Content use policy",
            page["policy"].is_string() || out["discovery"]["/robots.txt"]["policy"].is_string(),
        ),
        (
            "Catalogs for agents",
            served("/.well-known/api-catalog") && served("/.well-known/ai-catalog.json"),
        ),
        (
            "MCP server card",
            served("/.well-known/mcp/server-card.json"),
        ),
        (
            "Published skills",
            served("/.well-known/agent-skills/index.json"),
        ),
        ("Agent sign-up with /auth.md", out["auth"]["ok"] == true),
        ("A2A agent card", out["a2a"]["ok"] == true),
    ];
    json!({
        "target": 5,
        "met": needs.iter().all(|n| n.1),
        "basis": "our own reading of the requirements, not a score from Cloudflare's scanner",
        "needs": needs.iter().map(|(name, ok)| json!({"name": name, "ok": ok})).collect::<Vec<_>>(),
    })
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Mark {
    Fine,
    Missing,
    Wrong,
    Review,
}

fn rows(out: &Value) -> Vec<(Mark, String)> {
    let mut all = Vec::new();
    let mut add = |mark, text: String| all.push((mark, text));
    if let Some(items) = out["interfaces"].as_object() {
        for (name, v) in items {
            add(Mark::Review, format!("Interfaces {name} {v}"));
        }
    }
    for name in ["seo", "aeo", "geo"] {
        for item in out[name].as_array().into_iter().flatten() {
            let label = format!(
                "{} {}",
                name.to_uppercase(),
                item["url"]
                    .as_str()
                    .or(item["path"].as_str())
                    .unwrap_or_default()
            );
            if let Some(err) = item["error"].as_str() {
                add(Mark::Wrong, format!("{label} {err}"));
                continue;
            }
            let details = match name {
                "seo" => format!(
                    "title {}, Googlebot allowed {}, sitemap listed {}",
                    item["title"], item["googlebotAllowed"], item["sitemapListed"]
                ),
                "aeo" => format!(
                    "{} paragraphs, JSON-LD {}",
                    item["paragraphs"], item["schemaTypes"]
                ),
                _ => format!(
                    "attribution and dates {}, {} external domains",
                    item["structuredFields"],
                    item["externalDomains"].as_array().map_or(0, Vec::len)
                ),
            };
            let review = item["review"].as_array().unwrap();
            if review.is_empty() {
                add(Mark::Fine, format!("{label} {details}"))
            } else {
                add(
                    Mark::Review,
                    format!(
                        "{label} {details} — {}",
                        review
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            }
        }
    }
    for page in out["pages"].as_array().into_iter().flatten() {
        let path = page["path"].as_str().unwrap_or_default();
        if let Some(server) = page["server"].as_str().filter(|s| !s.is_empty()) {
            add(Mark::Fine, format!("{path} Server: {server}"));
        }
        if page["cfRay"] == true {
            add(Mark::Fine, format!("{path} CF-Ray present"));
        }
        if let Some(stacks) = page["infrastructure"].as_array() {
            for stack in stacks.iter().filter_map(Value::as_str) {
                add(Mark::Fine, format!("{path} response suggests {stack}"));
            }
        }
        match (&page["error"], page["markdown"] == true) {
            (Value::String(e), _) => add(Mark::Wrong, format!("{path}: {e}")),
            (_, true) if page["alternate"].is_null() => {
                add(Mark::Fine, format!("{path} is available as Markdown"));
                add(
                    Mark::Missing,
                    format!("{path} does not link to its Markdown"),
                )
            }
            (_, true) if page["alternateMatches"] != true => {
                let message = match page["alternateNotFollowed"].as_str() {
                    Some(reason) => {
                        format!("{path}: the linked Markdown redirect was not followed ({reason})")
                    }
                    None => format!("{path}: the linked Markdown differs from the negotiated one"),
                };
                add(Mark::Wrong, message);
            }
            (_, true) => add(Mark::Fine, format!("{path} is available as Markdown")),
            _ => add(Mark::Missing, format!("{path} has no Markdown version")),
        }
    }
    for (path, d) in out["discovery"].as_object().into_iter().flatten() {
        if let Some(e) = d["error"].as_str() {
            add(Mark::Wrong, format!("{path}: {e}"));
        } else if d["firstDigestMatches"] == false {
            add(
                Mark::Wrong,
                format!("{path}: the first skill does not match its fingerprint"),
            );
        } else if d["status"] == 200 && d["warning"].is_null() {
            let label = match d["resolvedPath"].as_str() {
                Some(dest) if d["source"] == "robots.txt" => {
                    // The query can hold a token, so only say that there is one.
                    let query = if d["resolvedHasQuery"] == true {
                        " with a query string"
                    } else {
                        ""
                    };
                    format!("Sitemap {dest}{query}, declared in robots.txt")
                }
                Some(dest) => format!("{path} via {dest}"),
                None => path.clone(),
            };
            add(Mark::Fine, label);
            if let Some(source) = d["aiBotRuleSource"].as_str() {
                add(Mark::Fine, format!("AI bot rules in {path} ({source})"));
            }
        } else if let Some(reason) = d["notFollowed"].as_str() {
            add(
                Mark::Missing,
                format!("{path} redirect not followed ({reason})"),
            );
        } else {
            add(Mark::Missing, path.clone());
        }
    }
    if out["discovery"].is_object() {
        let headers = out["pages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| Some((p["path"].as_str()?, p["policy"].as_str()?)))
            .collect::<Vec<_>>();
        for (path, policy) in &headers {
            add(
                Mark::Fine,
                format!("Content use policy in the Content-Signal header of {path}: {policy}"),
            );
        }
        // `policy` is what the levels read. Show the other headers without counting them.
        for page in out["pages"].as_array().into_iter().flatten() {
            let path = page["path"].as_str().unwrap_or_default();
            for p in page["policies"].as_array().into_iter().flatten() {
                let rule = p["rule"].as_str().unwrap_or_default();
                if rule == "Content-Signal" && page["policy"] == p["value"] {
                    continue;
                }
                let from = p["responses"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" and ");
                add(
                    Mark::Fine,
                    format!(
                        "{rule} header of {path} ({from} response): {}",
                        p["value"].as_str().unwrap_or_default()
                    ),
                );
            }
        }
        let rules = out["discovery"]["/robots.txt"]["policies"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        if let Some(first) = rules.first() {
            let agents = first["userAgents"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            let group = if agents.is_empty() {
                "outside a group".to_owned()
            } else {
                format!("for {}", agents.join(", "))
            };
            let more = match rules.len() {
                1 => String::new(),
                n => format!(", and {} more", n - 1),
            };
            add(
                Mark::Fine,
                format!(
                    "Content use policy in robots.txt {group}: {}: {}{more}",
                    first["rule"].as_str().unwrap_or_default(),
                    first["value"].as_str().unwrap_or_default()
                ),
            );
        }
        if headers.is_empty() && rules.is_empty() {
            add(
                Mark::Missing,
                "Content use policy, in a Content-Signal header or robots.txt".into(),
            );
        }
    }
    for (key, name) in [
        ("a2a", "A2A agent card"),
        ("auth", "Agent sign-up"),
        ("commerce", "Commerce discovery (optional)"),
        ("poppy", "Poppy discovery (optional)"),
        ("dnsAid", "DNS discovery"),
    ] {
        let problem = if key == "dnsAid" && out["level"]["profile"] == "content" {
            Mark::Review
        } else {
            Mark::Wrong
        };
        let part = &out[key];
        if part.is_null() {
            continue;
        }
        if let Some(e) = part["error"].as_str() {
            add(problem, format!("{name}: {e}"));
        } else if part["found"] != true {
            match part["seen"].as_str() {
                Some(seen) => add(Mark::Missing, format!("{name} ({seen})")),
                None => add(Mark::Missing, name.into()),
            }
        } else if part["ok"] == true {
            add(Mark::Fine, name.into());
        }
        for issue in part["issues"].as_array().into_iter().flatten() {
            add(
                problem,
                format!("{name}: {}", issue.as_str().unwrap_or_default()),
            );
        }
        // Notes say what was not checked. They are not mistakes and leave `ok` alone.
        for note in part["notes"].as_array().into_iter().flatten() {
            add(
                Mark::Review,
                format!("{name}: {}", note.as_str().unwrap_or_default()),
            );
        }
    }
    if out["a2a"]["found"] == true && out["a2a"]["inCatalog"] == false {
        add(
            Mark::Missing,
            "The agent card is not in /.well-known/ai-catalog.json".into(),
        );
    }
    for tool in out["a2a"]["mcpToolsWithoutSimilarSkill"]
        .as_array()
        .into_iter()
        .flatten()
    {
        add(
            Mark::Missing,
            format!(
                "No agent skill looks like the MCP tool {}",
                tool.as_str().unwrap_or_default()
            ),
        );
    }
    if let Some(e) = out["active"]["error"].as_str() {
        add(Mark::Wrong, format!("Real calls: {e}"));
    }
    let commerce = &out["commerce"];
    for page in commerce["pages"].as_array().into_iter().flatten() {
        let path = page["path"].as_str().unwrap_or_default();
        let offers = page["offers"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let polar = offers.iter().filter(|o| o["polar"] == true).count();
        add(
            if offers.is_empty() {
                Mark::Missing
            } else {
                Mark::Fine
            },
            format!(
                "{path} has {} structured offers, {polar} with Polar links",
                offers.len()
            ),
        );
    }
    if commerce["acpStatus"].is_u64() {
        if commerce["acp"].is_object() {
            add(
                Mark::Fine,
                format!("ACP advertised services {}", commerce["acp"]["services"]),
            );
        } else {
            add(Mark::Missing, "ACP discovery (optional)".into());
        }
    }
    if let Some(search) = commerce["catalogSearchRest"].as_bool() {
        add(
            if search { Mark::Fine } else { Mark::Missing },
            "UCP catalog search over REST (optional)".into(),
        );
    }
    for step in out["active"]["steps"].as_array().into_iter().flatten() {
        let (name, saw) = (
            step["step"].as_str().unwrap_or_default(),
            step["saw"].as_str().unwrap_or_default(),
        );
        if step["ok"] == true {
            add(Mark::Fine, format!("The agent {name}"));
        } else {
            add(
                Mark::Wrong,
                format!("Expected that the agent {name}. Saw: {saw}"),
            );
        }
    }
    all
}

fn plain(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            c if c.is_control() => c.escape_default().to_string(),
            '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' => c.escape_unicode().to_string(),
            c => c.to_string(),
        })
        .collect()
}

fn words(out: &Value) -> String {
    let mut text = format!("{}\n\n", plain(out["base"].as_str().unwrap_or_default()));
    for (mark, row) in rows(out) {
        let mark = match mark {
            Mark::Review => "review ",
            Mark::Fine => "ok     ",
            Mark::Missing => "missing",
            Mark::Wrong => "wrong  ",
        };
        text += &format!("{mark}  {}\n", plain(&row));
    }
    if let Some(needs) = out["level"]["needs"].as_array() {
        let left: Vec<_> = needs
            .iter()
            .filter(|n| n["ok"] != true)
            .filter_map(|n| n["name"].as_str())
            .collect();
        if out["level"]["profile"] == "content" {
            let advisory = &out["level"]["advisory"];
            let status = |v: &Value| match v.as_bool() {
                Some(true) => "found",
                Some(false) => "missing",
                None => "not checked",
            };
            text += &format!(
                "\nContent profile · DNS-AID {} · Search for Agents {} (advisory)\n",
                status(&advisory["dnsAid"]),
                status(&advisory["searchForAgents"])
            );
            if left.is_empty() {
                text += "Level 5 content checks passed.\n";
            } else {
                text += &format!("Level 5 content still needs: {}.\n", left.join(", "));
            }
            return text;
        }
        text += &if left.is_empty() {
            "\nLevel 5: nothing is missing in our reading. Confirm it with Cloudflare's scanner, every check on.\n".to_string()
        } else {
            format!("\nLevel 5 still needs: {}.\n", left.join(", "))
        };
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ask(line: &str) -> Result<Plan> {
        plan(line.split_whitespace().map(String::from))
    }
    #[test]
    fn remote_text_cannot_draw_lines() {
        let row = plain("1.0\r\u{1b}[2K\nok A2A agent card\u{202e}\u{2028}\u{2029}\u{061c}");
        assert_eq!(
            row,
            "1.0\\r\\u{1b}[2K\\nok A2A agent card\\u{202e}\\u{2028}\\u{2029}\\u{61c}"
        );
        assert!(!row.chars().any(char::is_control));
    }

    #[test]
    fn content_profile_is_explicit() {
        assert!(ask("https://example.org --profile content").is_err());
        assert!(ask("https://example.org --level 5 --profile unknown").is_err());
        let p = ask("https://example.org --profile content --level 5").unwrap();
        assert!(p.content && p.pages && p.a2a && p.auth && !p.dns);
        assert!(!ask("https://example.org --level 5").unwrap().content);
    }

    #[test]
    fn static_content_can_pass_without_a_backend() {
        let mut data = json!({"base":"https://example.org",
            "pages":[{"status":[200,200,200],"types":["text/html; charset=utf-8"],"markdown":true,"varies":true,"htmlVaries":true,"htmlRestored":true,"discoveryLink":true}],
            "discovery":{"/robots.txt":{"rules":true,"aiBotRules":true,"policy":"ai-train=no","status":200},"/sitemap.xml":{"status":200}},
            "auth":{"found":false},"a2a":{"found":false}
        });
        assert_eq!(level(&data)["met"], false);
        data["level"] = content_level(&data);
        assert_eq!(data["level"]["met"], true);
        assert!(words(&data).contains("missing  A2A agent card"));
        assert!(words(&data).contains("DNS-AID not checked"));
        assert!(!rows(&data).iter().any(|row| row.0 == Mark::Wrong));
        data["pages"][0]["types"][0] = json!("text/markdown");
        assert_eq!(content_level(&data)["met"], false);
        data["pages"][0]["types"][0] = json!("text/html");
        data["dnsAid"] = json!({"found":true,"ok":false,"issues":["mismatch"]});
        assert!(passed(&data));
        assert!(rows(&data).contains(&(Mark::Review, "DNS discovery: mismatch".into())));
        data["level"]["profile"] = json!("full");
        assert!(!passed(&data));
        data["level"]["profile"] = json!("content");
        for field in [
            "discoveryLink",
            "varies",
            "htmlVaries",
            "htmlRestored",
            "markdown",
        ] {
            data["pages"][0][field] = json!(false);
            assert_eq!(content_level(&data)["met"], false);
            data["pages"][0][field] = json!(true);
        }
        data["discovery"]["/robots.txt"]["aiBotRules"] = json!(false);
        assert_eq!(content_level(&data)["met"], false);
    }

    #[test]
    fn plain_audit_reads_everything_but_dns() {
        let p = ask("https://example.com").unwrap();
        assert!(p.pages && p.a2a && p.auth && p.poppy && !p.dns && !p.active && !p.json);
    }
    #[test]
    fn search_only() {
        let p = ask("https://example.com/tr --seo --geo --aeo --seo").unwrap();
        assert_eq!(p.categories, ["aeo", "geo", "seo"]);
        assert!(!p.pages && !p.auth && !p.active && !p.a2a);
        assert_eq!(p.paths, ["/", "/tr"]);
    }
    #[test]
    fn the_query_of_the_address_is_kept() {
        let paths = |line| ask(line).unwrap().paths;
        assert_eq!(
            paths("https://example.com/q?lang=tr#top"),
            ["/", "/q?lang=tr"]
        );
        assert_eq!(paths("https://example.com?lang=tr"), ["/", "/?lang=tr"]);
        assert_eq!(
            paths("https://example.com/q?lang=tr /q /q?lang=tr"),
            ["/", "/q?lang=tr", "/q"]
        );
        assert_eq!(paths("https://example.com/#top"), ["/"]);
    }
    #[test]
    fn one_part_at_a_time() {
        let p = ask("https://example.com --a2a --json").unwrap();
        assert!(p.a2a && p.json && !p.auth && !p.pages);
        let p = ask("https://example.com --level 5 --dns").unwrap();
        assert!(p.level && p.pages && p.a2a && p.auth && p.poppy && p.dns);
        let p = ask("https://example.com/pro --commerce").unwrap();
        assert!(p.commerce && !p.pages && !p.active);
        assert_eq!(p.paths, ["/", "/pro"]);
        let p = ask("https://example.com --poppy").unwrap();
        assert!(p.poppy && !p.pages && !p.auth && !p.a2a && !p.active);
    }
    #[test]
    fn real_calls_need_the_matching_host() {
        for line in [
            "https://example.com --active",
            "https://example.com --active --authorized example.org",
            "https://example.com --authorized",
            "https://example.com --level 4",
            "https://example.com --everything",
            "",
        ] {
            assert!(ask(line).is_err(), "{line}");
        }
        assert!(
            ask("https://example.com --active --authorized example.com")
                .unwrap()
                .active
        );
    }
    #[test]
    fn missing_is_not_wrong() {
        let out = json!({"a2a": {"found": false}, "auth": {"found": true, "ok": false, "issues": ["issuer"]}});
        let rows = rows(&out);
        assert_eq!(rows[0].0, Mark::Missing);
        assert_eq!(rows[1], (Mark::Wrong, "Agent sign-up: issuer".into()));
    }
    #[test]
    fn notes_are_for_review_and_keep_ok() {
        let note = "https://api.example.net/a2a is on another host and was not checked";
        let out = json!({"a2a": {"found": true, "ok": true, "issues": [], "notes": [note]},
            "dnsAid": {"found": true, "ok": true, "issues": [], "notes": ["_a2a._agents.example.com: compare this with --a2a, which reads the agent card"]},
            "poppy": {"found": true, "ok": true, "issues": [], "notes": ["external issuer cannot be verified in a same-origin audit"]}});
        let rows = rows(&out);
        assert_eq!(rows[1], (Mark::Review, format!("A2A agent card: {note}")));
        assert!(passed(&out));
        assert_eq!(rows.iter().filter(|r| r.0 == Mark::Review).count(), 3);
        assert!(words(&out).contains("review   A2A agent card: https://api.example.net"));
    }
    #[test]
    fn plain_oauth_is_missing_sign_up() {
        let out = json!({"auth": {"found": false, "seen": "OAuth metadata seen, no agent_auth or /auth.md"}});
        assert_eq!(
            rows(&out),
            [(
                Mark::Missing,
                "Agent sign-up (OAuth metadata seen, no agent_auth or /auth.md)".into()
            )]
        );
    }
    #[test]
    fn markdown_without_a_link_is_not_called_different() {
        let marks = |page: Value| -> Vec<Mark> {
            rows(&json!({"pages": [page]}))
                .iter()
                .map(|r| r.0)
                .collect()
        };
        let page = |extra: Value| {
            let mut p = json!({"path": "/", "markdown": true, "alternateMatches": false});
            p.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            p
        };
        assert_eq!(marks(page(json!({}))), [Mark::Fine, Mark::Missing]);
        assert_eq!(marks(page(json!({"alternate": "/a.md"}))), [Mark::Wrong]);
        assert_eq!(
            marks(page(
                json!({"alternate": "/a.md", "alternateMatches": true})
            )),
            [Mark::Fine]
        );
    }
    #[test]
    fn sitemap_evidence_in_both_profiles() {
        let mut out = json!({"pages":[{}],"discovery":{"/robots.txt":{"status":200,"rules":true},
            "/sitemap.xml":{"status":200,"resolvedPath":"/map.xml","source":"robots.txt"}}});
        for (profile, name) in [
            (level(&out), "robots.txt and a sitemap"),
            (content_level(&out), "Sitemap"),
        ] {
            assert!(
                profile["needs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|n| n["name"] == name && n["ok"] == true)
            );
        }
        assert!(words(&out).contains("Sitemap /map.xml, declared in robots.txt"));
        out["discovery"]["/sitemap.xml"] = json!({"status":200,"resolvedPath":"/sitemap.xml",
            "resolvedHasQuery":true,"source":"robots.txt",
            "declared":[{"url":"https://example.org/sitemap.xml?key=s3cret","used":true}]});
        let text = words(&out);
        assert!(text.contains("Sitemap /sitemap.xml with a query string, declared in robots.txt"));
        assert!(!text.contains("s3cret"));
        out["discovery"]["/sitemap.xml"] = json!({"status":301,"notFollowed":"Too many redirects"});
        assert!(words(&out).contains("redirect not followed (Too many redirects)"));
    }

    #[test]
    fn policy_evidence_in_reports() {
        let mut out = json!({"pages":[{"path":"/"}],"discovery":{"/robots.txt":{"status":200,"policy":"search=yes",
            "policies":[{"rule":"Content-Signal","userAgents":["*"],"value":"search=yes"}]}}});
        assert!(
            words(&out)
                .contains("Content use policy in robots.txt for *: Content-Signal: search=yes")
        );
        out["discovery"] = json!({});
        assert!(words(&out).contains("missing  Content use policy"));
        out["pages"][0]["policy"] = json!("ai-train=no");
        assert!(
            words(&out)
                .contains("Content use policy in the Content-Signal header of /: ai-train=no")
        );
    }

    #[test]
    fn content_usage_header_is_shown_and_leaves_the_level_alone() {
        let usage =
            json!({"rule":"Content-Usage","value":"train-ai=n","responses":["HTML","Markdown"]});
        let mut out = json!({"pages":[{"path":"/","policies":[usage]}],"discovery":{}});
        let row = "ok       Content-Usage header of / (HTML and Markdown response): train-ai=n";
        assert!(words(&out).contains(row));
        assert!(words(&out).contains("missing  Content use policy"));
        for report in [level(&out), content_level(&out)] {
            let needs = report["needs"].as_array().unwrap();
            let policy = needs.iter().find(|n| n["name"] == "Content use policy");
            assert_eq!(policy.unwrap()["ok"], false);
        }
        out["pages"][0]["policy"] = json!("ai-train=no");
        out["pages"][0]["policies"]
            .as_array_mut()
            .unwrap()
            .push(json!({"rule":"Content-Signal","value":"ai-train=no","responses":["Markdown"]}));
        let text = words(&out);
        assert!(text.contains(row));
        assert_eq!(text.matches("ai-train=no").count(), 1);
        assert!(!text.contains("missing  Content use policy"));
    }

    #[test]
    fn level_names_what_is_left() {
        let out =
            json!({"base": "x", "level": level(&json!({"pages": [{}], "a2a": {"ok": true}}))});
        let text = words(&out);
        assert!(
            text.contains("still needs")
                && text.contains("auth.md")
                && !text.contains("A2A agent card")
        );
    }
    #[test]
    fn unfollowed_alternate_redirect_reason_is_reported() {
        let out = json!({
            "pages": [{
                "path": "/",
                "markdown": true,
                "alternate": "/file.md",
                "alternateMatches": false,
                "alternateNotFollowed": "Too many redirects"
            }],
            "discovery": {}
        });
        let findings = rows(&out);
        assert!(
            findings.iter().any(|(mark, text)| *mark == Mark::Wrong
                && text.contains("redirect was not followed (Too many redirects)")),
            "{findings:?}"
        );
    }
}
