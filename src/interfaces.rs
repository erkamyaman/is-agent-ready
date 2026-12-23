//! Optional evidence from the initial HTML and conventional discovery endpoints.
use crate::{Audit, report};
use anyhow::{Result, ensure};
use scraper::{ElementRef, Html, Selector};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

fn select(css: &str) -> Selector {
    Selector::parse(css).unwrap()
}
fn text(e: ElementRef<'_>) -> String {
    e.text()
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}
fn structure(body: &str) -> Value {
    let doc = Html::parse_document(body);
    let ids: HashMap<_, _> = doc
        .select(&select("[id]"))
        .map(|e| (e.attr("id").unwrap(), e))
        .collect();
    let labels: HashSet<_> = doc
        .select(&select("label[for]"))
        .filter(|&e| !text(e).is_empty())
        .filter_map(|e| e.attr("for"))
        .collect();
    let name = |e: ElementRef<'_>| {
        let refs = e
            .attr("aria-labelledby")
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|id| ids.get(id))
            .map(|&e| text(e))
            .collect::<Vec<_>>()
            .join(" ");
        if refs.trim().is_empty() {
            e.attr("aria-label").unwrap_or_default().trim().to_owned()
        } else {
            refs
        }
    };
    let unlabelled=doc.select(&select("input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]):not([type=image]),select,textarea")).filter(|&e|{
        name(e).is_empty()&&!e.attr("id").is_some_and(|id|labels.contains(id))&&!e.ancestors().filter_map(ElementRef::wrap).any(|a|a.value().name()=="label"&&!text(a).is_empty())
    }).count();
    let mut repeated = vec![];
    for (role, css) in [
        ("complementary", "aside,[role=complementary]"),
        ("navigation", "nav,[role=navigation]"),
        ("contentinfo", "footer,[role=contentinfo]"),
    ] {
        let names = doc
            .select(&select(css))
            .filter(|e| {
                role != "contentinfo"
                    || !e.ancestors().filter_map(ElementRef::wrap).any(|a| {
                        matches!(
                            a.value().name(),
                            "article" | "aside" | "main" | "nav" | "section"
                        )
                    })
            })
            .map(name)
            .collect::<Vec<_>>();
        if names.len() > 1
            && (names.iter().any(String::is_empty)
                || names.iter().collect::<HashSet<_>>().len() != names.len())
        {
            repeated.push(role)
        }
    }
    let live = doc
        .select(&select(
            "[aria-live=polite],[aria-live=assertive],[role=status],[role=alert],[role=log]",
        ))
        .count();
    json!({"unlabelledFields":unlabelled,"reviewRepeatedLandmarks":repeated,"liveRegions":live})
}

fn metadata(origin: &str, r: &Value, s: &Value) -> Value {
    let has =
        |v: &Value, k: &str, x: &str| v[k].as_array().is_some_and(|a| a.iter().any(|i| i == x));
    let linked = r["resource"]
        .as_str()
        .is_some_and(|v| v.trim_end_matches('/') == origin)
        && has(r, "authorization_servers", origin)
        && s["issuer"] == origin;
    let scopes = r["scopes_supported"].as_array().is_some_and(|a| {
        a.iter().any(|x| {
            x.as_str()
                .is_some_and(|v| !v.is_empty() && has(s, "scopes_supported", v))
        })
    });
    let code = has(s, "response_types_supported", "code")
        && has(s, "grant_types_supported", "authorization_code")
        && ["authorization_endpoint", "token_endpoint"]
            .iter()
            .all(|k| {
                s[k].as_str().is_some_and(|x| {
                    reqwest::Url::parse(x).is_ok_and(|url| url.scheme() == "https")
                })
            });
    json!({"sameOriginIssuerLinked":linked,"commonScope":scopes,"codeGrant":code,"s256":has(s,"code_challenge_methods_supported","S256")})
}

fn api_details(spec: &Value) -> Value {
    let mut operations = 0;
    let mut success = 0;
    let mut errors = 0;
    for path in spec["paths"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
    {
        let Some(responses) = path["get"]["responses"].as_object() else {
            continue;
        };
        operations += 1;
        let typed = |prefixes: &[char]| {
            responses.iter().any(|(status, response)| {
                let model = response["$ref"]
                    .as_str()
                    .and_then(|r| r.strip_prefix("#/"))
                    .and_then(|p| spec.pointer(&format!("/{p}")))
                    .unwrap_or(response);
                status.starts_with(prefixes)
                    && model["content"]
                        .as_object()
                        .is_some_and(|m| m.values().any(|v| v["schema"].is_object()))
            })
        };
        success += usize::from(typed(&['2']));
        errors += usize::from(typed(&['4', '5']));
    }
    json!({"version":spec["openapi"],"documentedGetPaths":operations,"getWithSuccessSchema":success,"getWithErrorSchema":errors})
}

impl Audit {
    fn trust(&self, path: &str) -> Result<Value> {
        let mut path = path.to_owned();
        let mut res = self.read(&path, "text/html", None)?;
        if (300..400).contains(&res.status) {
            let url = self.base.join(res.header("location"))?;
            ensure!(
                url.origin() == self.base.origin() && url.path() == format!("{path}/"),
                "Review redirect"
            );
            path.push('/');
            res = self.read(&path, "text/html", None)?;
        }
        let doc = Html::parse_document(&res.text());
        let chars = doc
            .select(&select("main,[role=main]"))
            .next()
            .map(|e| text(e).chars().count());
        Ok(json!({"path":path,"status":res.status,"mainCharacters":chars}))
    }
    fn handshake(&self) -> Result<Value> {
        let res = self.post(
            "/mcp",
            &[
                ("content-type", "application/json"),
                ("accept", "application/json, text/event-stream"),
                ("mcp-method", "server/discover"),
                ("mcp-protocol-version", "2026-07-28"),
            ],
            json!({"jsonrpc":"2.0","method":"server/discover","id":1,"params":{}}).to_string(),
        )?;
        let body: Value = serde_json::from_slice(&res.body)?;
        ensure!(
            body["jsonrpc"] == "2.0" && body["id"] == 1,
            "Unexpected discovery envelope"
        );
        if matches!(res.status, 200 | 404) && body["error"]["code"] == -32601 {
            return Ok(json!({"mode":"initialize fallback","handshake":self.mcp()?}));
        }
        ensure!(
            res.status == 200 && body["result"].is_object(),
            "MCP discovery failed with HTTP {}",
            res.status
        );
        Ok(json!({"mode":"server/discover","capabilities":body["result"]["capabilities"]}))
    }
    pub(crate) fn interfaces(&self) -> Value {
        let get = |path: &str| -> Result<Value> {
            let reply = self.read(path, "application/json", None)?;
            if matches!(reply.status, 404 | 410) {
                return Ok(Value::Null);
            }
            ensure!(reply.status == 200, "{path} returned HTTP {}", reply.status);
            let doc = reply.document()?;
            ensure!(
                doc.as_ref().is_some_and(Value::is_object),
                "{path} did not return a JSON object"
            );
            Ok(doc.unwrap_or_default())
        };
        let home = self.read("/", "text/html", None).and_then(|r| {
            ensure!(
                r.status == 200 && r.html(),
                "Expected homepage HTML, got {}",
                r.status
            );
            Ok(structure(&r.text()))
        });
        let api = get("/openapi.json").map(|v| api_details(&v));
        let oauth = get("/.well-known/oauth-protected-resource").and_then(|r| {
            Ok(metadata(
                &self.base.origin().ascii_serialization(),
                &r,
                &get("/.well-known/oauth-authorization-server")?,
            ))
        });
        json!({"html":report(home),"about":report(self.trust("/about")),"contact":report(self.trust("/contact")),"privacy":report(self.trust("/privacy")),"openapi":report(api),"oauth":report(oauth),"mcp":report(self.handshake())})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn markup() {
        let v = structure(
            "<aside></aside><aside></aside><label for=q>Query</label><input id=q><input placeholder=Name><input type=hidden><div role=status></div>",
        );
        assert_eq!(v["unlabelledFields"], 1);
        assert_eq!(v["liveRegions"], 1);
        assert_eq!(v["reviewRepeatedLandmarks"], json!(["complementary"]));
        assert_eq!(
            structure("<aside aria-label=A></aside><aside aria-label=B></aside>")["reviewRepeatedLandmarks"],
            json!([])
        );
    }
    #[test]
    fn counts_typed_responses_once_per_operation() {
        let spec = json!({"openapi":"3.1.0","paths":{"/a":{"get":{"responses":{"200":{"content":{"text/plain":{"schema":{"type":"string"}}}},"400":{"description":"Bad request"}}}},"/b":{"get":{"responses":{"503":{"$ref":"#/components/responses/busy"}}}}},"components":{"responses":{"busy":{"content":{"text/plain":{"schema":{"type":"string"}}}}}}});
        let result = api_details(&spec);
        assert_eq!(result["documentedGetPaths"], 2);
        assert_eq!(result["getWithSuccessSchema"], 1);
        assert_eq!(result["getWithErrorSchema"], 1);
    }

    #[test]
    fn no_inferred_pkce() {
        let v = metadata(
            "https://example.org",
            &json!({"resource":"https://example.org","authorization_servers":["https://example.org"]}),
            &json!({"issuer":"https://other.example","code_challenge_methods_supported":["plain"]}),
        );
        assert_eq!(v["sameOriginIssuerLinked"], false);
        assert_eq!(v["s256"], false);
    }
}
