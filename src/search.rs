//! Passive checks on server HTML. No JavaScript, off-site fetches or inferred rankings.
use crate::Audit;
use reqwest::Url;
use scraper::{ElementRef, Html, Selector};
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn select<'a>(doc: &'a Html, css: &str) -> Vec<ElementRef<'a>> {
    doc.select(&Selector::parse(css).expect("fixed CSS selector"))
        .collect()
}
fn text(e: ElementRef<'_>) -> String {
    e.descendants()
        .filter_map(|node| match node.value() {
            scraper::Node::Text(t) => Some(t.text.as_ref()),
            scraper::Node::Element(el) if el.name() == "br" => Some(" "),
            _ => None,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}
fn compact(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(280).collect()
}
fn schema(v: &Value, types: &mut BTreeSet<String>, fields: &mut BTreeSet<String>) {
    match v {
        Value::Object(obj) => {
            if let Some(t) = obj.get("@type") {
                for name in std::iter::once(t)
                    .chain(t.as_array().into_iter().flatten())
                    .filter_map(Value::as_str)
                {
                    types.insert(compact(name));
                }
            }
            for (k, v) in obj {
                if matches!(
                    k.as_str(),
                    "author"
                        | "publisher"
                        | "datePublished"
                        | "dateModified"
                        | "citation"
                        | "sameAs"
                ) && !matches!(v, Value::Null)
                    && v.as_str() != Some("")
                {
                    fields.insert(k.clone());
                }
                schema(v, types, fields)
            }
        }
        Value::Array(a) => {
            for v in a {
                schema(v, types, fields)
            }
        }
        _ => {}
    }
}
fn access(rules: Option<&str>, url: &Url, agent: &str) -> Option<bool> {
    rules.map(|body| {
        robotstxt::DefaultMatcher::default().one_agent_allowed_by_robots(body, agent, url.as_str())
    })
}
fn sitemap(xml: &str) -> Option<BTreeSet<String>> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let root = doc.root_element();
    if root.tag_name().name() != "urlset" {
        return None;
    }
    Some(
        root.children()
            .filter(|n| n.tag_name().name() == "url")
            .flat_map(|n| n.children())
            .filter(|n| n.tag_name().name() == "loc")
            .filter_map(|n| n.text())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
    )
}
fn sitemap_directive(rules: &str) -> Option<&str> {
    rules
        .trim_start_matches('\u{feff}')
        .lines()
        .filter_map(|l| l.split('#').next()?.split_once(':'))
        .find_map(|(k, v)| {
            let v = v.trim();
            (k.trim().eq_ignore_ascii_case("sitemap") && !v.is_empty()).then_some(v)
        })
}
fn analyze(
    url: &Url,
    html: &str,
    headers: &[String],
    rules: Option<&str>,
    map: Option<&BTreeSet<String>>,
) -> Value {
    let doc = Html::parse_document(html);
    let titles = select(&doc, "head title");
    let title = titles.first().copied().map(text).unwrap_or_default();
    let metas = select(&doc, "head meta[name]");
    let meta = |key: &str| {
        metas
            .iter()
            .filter(|e| e.attr("name").unwrap_or_default().eq_ignore_ascii_case(key))
            .filter_map(|e| e.attr("content"))
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let description = meta("description");
    let h1 = select(&doc, "h1")
        .into_iter()
        .map(text)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    let base = select(&doc, "head base[href]")
        .first()
        .and_then(|e| url.join(e.attr("href")?).ok())
        .unwrap_or_else(|| url.clone());
    let canonical = select(&doc, "head link[rel]")
        .into_iter()
        .filter(|e| {
            e.attr("rel")
                .unwrap_or_default()
                .split_whitespace()
                .any(|r| r.eq_ignore_ascii_case("canonical"))
        })
        .collect::<Vec<_>>();
    let target = canonical
        .first()
        .and_then(|e| {
            e.attr("href")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .and_then(|v| base.join(v).ok())
        })
        .filter(|u| {
            matches!(u.scheme(), "https" | "http")
                && u.username().is_empty()
                && u.password().is_none()
        });
    let mut directives = vec![meta("robots"), meta("googlebot")];
    for header in headers {
        let mut applies = true;
        for part in header.split(',') {
            let mut value = part.trim();
            if let Some((scope, rest)) = value.split_once(':')
                && !scope.contains(' ')
                && !matches!(
                    scope.trim().to_ascii_lowercase().as_str(),
                    "max-snippet" | "max-image-preview" | "max-video-preview" | "unavailable_after"
                )
            {
                applies = scope.trim().eq_ignore_ascii_case("googlebot");
                value = rest;
            }
            if applies {
                directives.push(value.to_owned())
            }
        }
    }
    let directives = directives.join(",").to_ascii_lowercase();
    let has = |d: &str| {
        directives
            .split(|c: char| c.is_whitespace() || c == ',')
            .any(|s| s == d)
    };
    let noindex = has("noindex") || has("none");
    let nosnippet = has("nosnippet")
        || directives
            .replace(' ', "")
            .split(',')
            .any(|s| s == "max-snippet:0");
    let mut seo = vec![];
    if title.is_empty() {
        seo.push("Missing title")
    } else if titles.len() > 1 {
        seo.push("Multiple head titles")
    }
    if description.is_empty() {
        seo.push("Missing meta description")
    }
    if h1.is_empty() {
        seo.push("No nonempty H1")
    }
    if canonical.len() > 1 {
        seo.push("Multiple canonical links")
    } else if target.is_none() {
        seo.push("Missing or invalid canonical")
    } else if target.as_ref() != Some(url) {
        seo.push("Canonical points elsewhere")
    }
    if noindex {
        seo.push("Googlebot noindex directive")
    }
    let google = access(rules, url, "Googlebot");
    if google == Some(false) {
        seo.push("Googlebot disallowed in robots.txt")
    }
    if google.is_none() {
        seo.push("Could not evaluate robots.txt")
    }
    let listed = map.map(|m| m.contains(url.as_str()));
    if listed == Some(false) {
        seo.push("URL absent from sampled sitemap")
    }
    let images = select(&doc, "img")
        .iter()
        .filter(|e| e.attr("alt").is_none())
        .count();
    if images > 0 {
        seo.push("Images without alt attributes")
    }
    let mut fields = BTreeSet::new();
    let mut types = BTreeSet::new();
    let mut invalid = 0;
    for script in select(&doc, "script[type]") {
        if script
            .attr("type")
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("application/ld+json")
        {
            match serde_json::from_str::<Value>(&script.inner_html()) {
                Ok(v) if v.is_object() || v.is_array() => schema(&v, &mut types, &mut fields),
                _ => invalid += 1,
            }
        }
    }
    let scope = if select(&doc, "main").is_empty() {
        "body"
    } else {
        "main"
    };
    let passages = select(&doc, &format!("{scope} p"))
        .into_iter()
        .map(text)
        .filter(|s| s.split_whitespace().count() >= 5)
        .collect::<Vec<_>>();
    let links = select(&doc, &format!("{scope} a[href]"))
        .into_iter()
        .filter_map(|e| base.join(e.attr("href")?).ok())
        .filter(|u| matches!(u.scheme(), "https" | "http") && u.origin() != url.origin())
        .filter_map(|u| u.host_str().map(str::to_owned))
        .collect::<BTreeSet<_>>();
    let mut bots = json!({});
    let mut aeo = vec![];
    if types.is_empty() && invalid == 0 {
        aeo.push("No typed JSON-LD found".into())
    }
    for agent in ["OAI-SearchBot", "PerplexityBot", "Claude-SearchBot"] {
        let allowed = access(rules, url, agent);
        bots[agent] = json!(allowed);
        if allowed == Some(false) {
            aeo.push(format!("{agent} disallowed in robots.txt"))
        }
    }
    if rules.is_none() {
        aeo.push("Search crawler rules unknown".into())
    }
    if passages.is_empty() {
        aeo.push("No paragraph of five words in sampled HTML".into())
    }
    if nosnippet {
        aeo.push("Google snippet restriction".into())
    }
    if noindex {
        aeo.push("Googlebot noindex directive".into())
    }
    if invalid > 0 {
        aeo.push("Malformed JSON-LD".into())
    }
    let mut geo = vec![];
    if types.iter().any(|t| {
        matches!(
            t.as_str(),
            "Article" | "TechArticle" | "BlogPosting" | "NewsArticle"
        )
    }) && !fields.contains("datePublished")
        && !fields.contains("dateModified")
    {
        geo.push("Article has no publication or modification date in JSON-LD");
    }
    if fields.is_empty() {
        geo.push("No attribution or freshness fields in JSON-LD")
    }
    if links.is_empty() {
        geo.push("No external links in sampled content")
    }
    json!({
        "seo":{"title":compact(&title),"description":compact(&description),"h1":h1.iter().take(4).map(|s|compact(s)).collect::<Vec<_>>(),"canonical":target.map(String::from),"googlebotAllowed":google,"noindex":noindex,"sitemapListed":listed,"imagesMissingAlt":images,"review":seo},
        "aeo":{"robotsAllowed":bots,"googleSnippetRestricted":nosnippet,"paragraphs":passages.len(),"lead":passages.first().map(|s|compact(s)),"schemaTypes":types,"invalidJsonLd":invalid,"review":aeo},
        "geo":{"structuredFields":fields,"externalDomains":links,"timeElements":select(&doc,"time[datetime]").len(),"review":geo}
    })
}

impl Audit {
    pub(super) fn search(&self, paths: &[String], categories: &[&str], out: &mut Value) {
        let robots = self.follow_get("/robots.txt", "text/plain").ok();
        let rules = robots.as_ref().and_then(|(_, r, _)| match r.status {
            404 | 410 => Some(String::new()),
            200 if !r.html() => Some(r.text().into_owned()),
            _ => None,
        });
        let mut map = None;
        if categories.contains(&"seo") {
            let path = rules
                .as_deref()
                .and_then(sitemap_directive)
                .unwrap_or("/sitemap.xml");
            if let Ok((_, r, _)) = self.follow_get(path, "application/xml")
                && r.status == 200
            {
                map = sitemap(&r.text())
            }
        }
        for key in categories {
            out[*key] = json!([])
        }
        for path in paths {
            let result = self.follow_get(path, "text/html");
            let mut data = match result {
                Ok((url, r, hops)) if r.status == 200 && r.is_media_type("text/html") => {
                    let tags = r
                        .headers
                        .get_all("x-robots-tag")
                        .iter()
                        .filter_map(|x| x.to_str().ok().map(str::to_owned))
                        .collect::<Vec<_>>();
                    let mut data = analyze(&url, &r.text(), &tags, rules.as_deref(), map.as_ref());
                    for key in categories {
                        data[*key]["url"] = json!(url.as_str());
                        data[*key]["redirects"] = json!(hops);
                    }
                    data
                }
                Ok((_, r, _)) => {
                    json!({"error":format!("Expected HTML, got HTTP {} {}",r.status,r.mime())})
                }
                Err(e) => json!({"error":e.to_string()}),
            };
            for key in categories {
                let mut entry = if data.get("error").is_some() {
                    data.clone()
                } else {
                    data[*key].take()
                };
                entry["path"] = json!(path);
                out[*key].as_array_mut().unwrap().push(entry)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn url() -> Url {
        Url::parse("https://example.org/tr").unwrap()
    }
    #[test]
    fn distinguish_bot_rules_and_directives() {
        let data = analyze(
            &url(),
            r#"<meta NAME='robots' content='nosnippet'><title>Page</title><link rel='canonical' href='/tr'><h1>one<br>two</h1>"#,
            &["otherbot: noindex".into()],
            Some("User-agent: *\nDisallow: /tr\nUser-agent: OAI-SearchBot\nAllow: /tr\n"),
            None,
        );
        assert_eq!(data["seo"]["googlebotAllowed"], false);
        assert_eq!(data["seo"]["noindex"], false);
        assert_eq!(data["seo"]["h1"][0], "one two");
        assert_eq!(data["aeo"]["robotsAllowed"]["OAI-SearchBot"], true);
        assert_eq!(data["aeo"]["googleSnippetRestricted"], true);
        assert_eq!(data["seo"]["canonical"], url().as_str());
    }
    #[test]
    fn typed_graph_and_bad_schema() {
        let data = analyze(
            &url(),
            r#"<script type="application/ld+json">{"@graph":[{"@type":["TechArticle"],"author":{"@type":"Person"}}]}</script><script type="application/ld+json">{</script><main><p>We provide a short answer here.</p><a href='https://source.example/'>Evidence</a></main>"#,
            &["Googlebot: none".into()],
            None,
            None,
        );
        assert_eq!(data["seo"]["noindex"], true);
        assert_eq!(data["aeo"]["invalidJsonLd"], 1);
        assert_eq!(data["aeo"]["paragraphs"], 1);
        assert_eq!(data["geo"]["structuredFields"], json!(["author"]));
        assert_eq!(data["geo"]["externalDomains"], json!(["source.example"]));
        assert!(data["geo"]["review"][0].as_str().unwrap().contains("date"));
    }
    #[test]
    fn no_false_pass_for_unknown_sources() {
        let data = analyze(&url(), "<link rel=canonical href=''>", &[], None, None);
        assert!(data["seo"]["canonical"].is_null());
        assert!(data["seo"]["sitemapListed"].is_null());
        assert!(data["aeo"]["robotsAllowed"]["OAI-SearchBot"].is_null());
        assert!(sitemap("<sitemapindex/>").is_none());
        let map = sitemap("<urlset><url><loc>https://example.org/tr</loc></url></urlset>").unwrap();
        assert!(map.contains(url().as_str()));
    }
    #[test]
    fn sitemap_parses_standard_namespaced_xml() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc> https://example.org/tr </loc></url>
  <url><loc>   </loc></url>
</urlset>"#;
        let map = sitemap(xml).unwrap();
        assert_eq!(map.len(), 1);
        assert!(map.contains(url().as_str()));
    }
    #[test]
    fn robots_sitemap_directive_handles_bom_and_comments() {
        assert_eq!(
            sitemap_directive("\u{feff}Sitemap: https://example.org/custom.xml # main\n"),
            Some("https://example.org/custom.xml")
        );
        assert_eq!(
            sitemap_directive(
                "# Sitemap: https://example.org/ignored.xml\nSitemap:   \nSitemap: /real.xml\n"
            ),
            Some("/real.xml")
        );
    }
}
