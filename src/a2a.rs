use crate::{Audit, spec};
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const CARD: &str = "/.well-known/agent-card.json";

impl Audit {
    /// The public Agent Card, held against A2A 1.0 and the site's other catalogs. Only reads.
    pub fn a2a(&self) -> Result<Value> {
        let reply = self.read(CARD, "application/json", None)?;
        let Some(card) = reply.document()? else {
            return Ok(json!({"found": false, "status": reply.status}));
        };
        let mut issues = card_issues(&card);
        if !reply.json_type() {
            issues.push(format!("the card is served as {}", reply.mime()));
        }
        if reply.header("cache-control").is_empty() && reply.header("etag").is_empty() {
            issues.push("the card has no cache-control and no etag".into());
        }
        let mut out = json!({
            "found": true,
            "ok": issues.is_empty(),
            "name": card["name"],
            "interfaces": card["supportedInterfaces"],
            "capabilities": card["capabilities"],
            "skills": names(&card["skills"], "id"),
            "signInRequired": card["securityRequirements"].as_array().is_some_and(|r| !r.is_empty()),
        });
        let json_at = |path: &str| -> Value {
            self.read(path, "*/*", None)
                .ok()
                .filter(|r| r.status == 200)
                .and_then(|r| serde_json::from_slice(&r.body).ok())
                .unwrap_or_default()
        };
        let catalog = json_at("/.well-known/ai-catalog.json");
        let url = format!("{}{CARD}", self.base.as_str().trim_end_matches('/'));
        out["inCatalog"] = json!(
            catalog["entries"]
                .as_array()
                .is_some_and(|all| all.iter().any(|e| self.same_path(&e["url"], &url)))
        );
        let tools = json_at("/.well-known/mcp/server-card.json");
        if tools["tools"].is_array() {
            out["mcpToolsWithoutSimilarSkill"] = json!(unmatched(&tools["tools"], &card["skills"]));
        }
        out["issues"] = json!(issues);
        out["notes"] = json!(card_notes(&card, &self.base));
        Ok(out)
    }
    fn same_path(&self, url: &Value, wanted: &str) -> bool {
        url.as_str().is_some_and(|u| {
            u == wanted
                || (self.local()
                    && u.strip_prefix("https://")
                        .is_some_and(|u| u.ends_with(CARD)))
        })
    }
}

fn names<'a>(list: &'a Value, key: &str) -> Vec<&'a str> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x[key].as_str())
        .collect()
}

pub fn card_issues(card: &Value) -> Vec<String> {
    let mut out = spec::differences(card, "AgentCard");
    for i in card["supportedInterfaces"].as_array().into_iter().flatten() {
        let (url, version) = (
            i["url"].as_str().unwrap_or_default(),
            i["protocolVersion"].as_str().unwrap_or_default(),
        );
        match reqwest::Url::parse(url) {
            Ok(u) if u.scheme() != "https" => out.push(format!("{url} does not use HTTPS")),
            Ok(_) => {}
            Err(_) => out.push(format!("{url} is not a full address")),
        }
        if version != "1.0" {
            out.push(format!("protocolVersion is {version}, this tool knows 1.0"));
        }
        if !matches!(
            i["protocolBinding"].as_str(),
            Some("JSONRPC" | "GRPC" | "HTTP+JSON")
        ) {
            out.push("protocolBinding is not JSONRPC, GRPC or HTTP+JSON".into());
        }
    }
    let ids = names(&card["skills"], "id");
    if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        out.push("two skills share an id".into());
    }
    for need in card["securityRequirements"]
        .as_array()
        .into_iter()
        .flatten()
    {
        for name in need["schemes"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.keys())
        {
            if card["securitySchemes"].get(name).is_none() {
                out.push(format!(
                    "securityRequirements names {name}, which securitySchemes lacks"
                ));
            }
        }
    }
    if secret(&card.to_string()) {
        out.push("the card seems to hold a key or token".into());
    }
    out
}

/// Interfaces on another host. A2A allows them, but this audit only reads the site itself.
pub fn card_notes(card: &Value, base: &reqwest::Url) -> Vec<String> {
    card["supportedInterfaces"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i["url"].as_str())
        .filter(|url| {
            reqwest::Url::parse(url).is_ok_and(|u| {
                u.scheme() == "https" && u.origin() != base.origin() && !crate::is_local(base)
            })
        })
        .map(|url| format!("{url} is on another host and was not checked"))
        .collect()
}

/// Text that looks like a live credential. Only says that it is there, never repeats it.
pub fn secret(text: &str) -> bool {
    regex::Regex::new(
        r"(?:sk|rk)_live_\w{8}|gh[pousr]_\w{20}|AKIA[0-9A-Z]{16}|xox[abpr]-\w{8}|-----BEGIN [A-Z ]*PRIVATE KEY|eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}",
    )
    .expect("a valid pattern")
    .is_match(text)
}

/// MCP tools whose words appear in no skill. A hint for a person, not a mistake by itself.
fn unmatched(tools: &Value, skills: &Value) -> Vec<String> {
    let text = skills.to_string().to_lowercase();
    let words: std::collections::HashSet<&str> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .flat_map(|w| [w, w.trim_end_matches('s')])
        .collect();
    names(tools, "name")
        .into_iter()
        .filter(|tool| {
            !tool
                .split(['_', '-'])
                .filter(|w| {
                    w.len() > 2 && !["get", "list", "search", "find", "read", "info"].contains(w)
                })
                .any(|w| words.contains(w.trim_end_matches('s')))
        })
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::tests::card;
    fn issues(change: impl Fn(&mut Value)) -> String {
        let mut c = card();
        change(&mut c);
        card_issues(&c).join("\n")
    }
    #[test]
    fn cards() {
        assert_eq!(issues(|_| {}), "");
        assert!(
            issues(|c| c["supportedInterfaces"][0]["url"] = json!("http://example.com/a2a"))
                .contains("HTTPS")
        );
        let mut elsewhere = card();
        elsewhere["supportedInterfaces"][0]["url"] = json!("https://api.example.net/a2a/v1");
        let base = "https://example.com".parse().unwrap();
        assert!(card_issues(&elsewhere).is_empty());
        assert!(card_notes(&elsewhere, &base)[0].contains("another host"));
        assert!(card_notes(&card(), &base).is_empty());
        assert!(
            issues(|c| c["supportedInterfaces"][0]["protocolVersion"] = json!("0.3"))
                .contains("0.3")
        );
        assert!(
            issues(|c| {
                let s = c["skills"][0].clone();
                c["skills"].as_array_mut().unwrap().push(s)
            })
            .contains("share an id")
        );
        assert!(
            issues(|c| c["securityRequirements"] = json!([{"schemes": {"other": {}}}]))
                .contains("lacks")
        );
        let key = issues(|c| c["description"] = json!(format!("ghp_{}", "a".repeat(36))));
        assert!(key.contains("key or token") && !key.contains("ghp_"));
    }
    #[test]
    fn tools_without_a_skill_are_named() {
        let tools = json!([{"name": "search_docs"}, {"name": "get_billing_report"}]);
        assert_eq!(unmatched(&tools, &card()["skills"]), ["get_billing_report"]);
    }
    #[test]
    fn card_json_media_type_is_checked_strictly() {
        use crate::tests::reply;
        assert!(reply(200, "Application/JSON; charset=utf-8", "{}").json_type());
        assert!(reply(200, "application/problem+json", "{}").json_type());
        assert!(!reply(200, "text/plain; note=json", "{}").json_type());
    }
}
