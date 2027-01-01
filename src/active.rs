use crate::{Audit, Reply, auth::JWT_BEARER, spec};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

struct Steps(Vec<Value>);

impl Steps {
    fn add(&mut self, name: &str, ok: bool, detail: impl Into<String>) -> bool {
        self.0
            .push(json!({"step": name, "ok": ok, "saw": detail.into()}));
        ok
    }
}

fn has_no_store(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get_all("cache-control")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|part| {
            part.split('=')
                .next()
                .is_some_and(|name| name.trim().eq_ignore_ascii_case("no-store"))
        })
}

struct Identity {
    assertion: String,
    token: String,
}

impl Audit {
    fn rpc(
        &self,
        path: &str,
        method: &str,
        params: Value,
        token: Option<&str>,
        version: &str,
    ) -> Result<(Reply, Value)> {
        let body =
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let bearer = token.map(|t| format!("Bearer {t}"));
        let mut headers = vec![
            ("content-type", "application/json"),
            ("a2a-version", version),
        ];
        headers.extend(bearer.as_deref().map(|b| ("authorization", b)));
        let reply = self.post(path, &headers, body)?;
        let value = serde_json::from_slice(&reply.body).unwrap_or_default();
        Ok((reply, value))
    }
    fn form(&self, url: &Value, fields: &[(&str, &str)]) -> Result<(Reply, Value)> {
        let body = reqwest::Url::parse_with_params("http://form/", fields)?;
        let reply = self.post(
            &self.here(url)?,
            &[("content-type", "application/x-www-form-urlencoded")],
            body.query().unwrap_or_default().into(),
        )?;
        let value = serde_json::from_slice(&reply.body).unwrap_or_default();
        Ok((reply, value))
    }
    fn trade(
        &self,
        server: &Value,
        assertion: &str,
        more: &[(&str, &str)],
    ) -> Result<(Reply, Value)> {
        let fields = [
            &[("grant_type", JWT_BEARER), ("assertion", assertion)],
            more,
        ]
        .concat();
        self.form(&server["token_endpoint"], &fields)
    }
    fn sign_up(&self, server: &Value) -> Result<Identity> {
        let path = self.here(&server["agent_auth"]["identity_endpoint"])?;
        let reply = self.post(
            &path,
            &[("content-type", "application/json")],
            r#"{"type":"anonymous"}"#.into(),
        )?;
        let made: Value = serde_json::from_slice(&reply.body).unwrap_or_default();
        let assertion = made["identity_assertion"].as_str().with_context(|| {
            format!(
                "sign-up answered {} without an identity_assertion",
                reply.status
            )
        })?;
        let (reply, traded) = self.trade(server, assertion, &[])?;
        let token = traded["access_token"]
            .as_str()
            .with_context(|| format!("the token endpoint answered {}", reply.status))?;
        Ok(Identity {
            assertion: assertion.into(),
            token: token.into(),
        })
    }

    /// Real calls to a site's agent. It signs up twice, saves one task and deletes both sign-ups.
    pub fn active(&self) -> Result<Value> {
        let card: Value =
            serde_json::from_slice(&self.read(crate::a2a::CARD, "application/json", None)?.body)?;
        let interface = card["supportedInterfaces"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|i| i["protocolBinding"] == "JSONRPC" && i["protocolVersion"] == "1.0")
            .context("The card has no JSONRPC 1.0 interface to test")?;
        let path = self.here(&interface["url"])?;
        let mut steps = Steps(Vec::new());
        let ask = |parts: Value| json!({"message": {"messageId": "is-agent-ready", "role": "ROLE_USER", "parts": parts}});
        let hello = ask(json!([{"text": "What can you help with?"}]));
        let code = |v: &Value| v["error"]["code"].as_i64();
        let saw = |r: &Reply, v: &Value| match code(v) {
            Some(c) => format!("HTTP {}, error {c}", r.status),
            None => format!("HTTP {}", r.status),
        };

        let (r, v) = self.rpc(&path, "SendMessage", hello.clone(), None, "1.0")?;
        let open = r.status == 200 && v["result"].is_object();
        if open {
            let wrong = spec::differences(&v["result"], "SendMessageResponse");
            steps.add(
                "answers a plain question",
                wrong.is_empty(),
                if wrong.is_empty() {
                    saw(&r, &v)
                } else {
                    wrong.join("; ")
                },
            );
        } else {
            steps.add(
                "answers a plain question or asks for sign-in",
                r.status == 401,
                saw(&r, &v),
            );
        }
        let token = if open { None } else { Some("not-a-token") };
        if open {
            let (r, v) = self.rpc(&path, "NoSuchMethod", json!({}), None, "1.0")?;
            steps.add(
                "refuses an unknown method",
                code(&v) == Some(-32601),
                saw(&r, &v),
            );
            let (r, v) = self.rpc(&path, "SendMessage", hello.clone(), None, "0.1")?;
            steps.add(
                "refuses an unknown protocol version",
                code(&v) == Some(-32009),
                saw(&r, &v),
            );
            let r = self.post(
                &path,
                &[("content-type", "application/json"), ("a2a-version", "1.0")],
                "{".into(),
            )?;
            let v = serde_json::from_slice(&r.body).unwrap_or_default();
            steps.add("refuses broken JSON", code(&v) == Some(-32700), saw(&r, &v));
            let (r, v) = self.rpc(
                &path,
                "SendMessage",
                ask(json!([{"url": "http://127.0.0.1/"}])),
                None,
                "1.0",
            )?;
            steps.add(
                "refuses a link to a private address",
                v["error"].is_object(),
                saw(&r, &v),
            );
            if card["capabilities"]["streaming"] != true {
                let (r, v) = self.rpc(&path, "SendStreamingMessage", hello.clone(), None, "1.0")?;
                steps.add(
                    "refuses streaming, as its card says",
                    v["error"].is_object(),
                    saw(&r, &v),
                );
            }
        }
        let (r, v) = self.rpc(&path, "ListTasks", json!({}), token, "1.0")?;
        let closed = r.status == 401 && !r.header("www-authenticate").is_empty();
        steps.add(
            "keeps saved tasks closed without a token",
            closed || v["error"].is_object(),
            saw(&r, &v),
        );

        let server: Value = self
            .read("/.well-known/oauth-authorization-server", "*/*", None)
            .map(|r| (r.status == 200).then_some(r))?
            .and_then(|r| serde_json::from_slice(&r.body).ok())
            .unwrap_or_default();
        let anonymous = server["agent_auth"]["identity_types_supported"]
            .as_array()
            .is_some_and(|t| t.iter().any(|x| x == "anonymous"));
        if !anonymous {
            return Ok(
                json!({"ok": steps.0.iter().all(|s| s["ok"] == true), "steps": steps.0, "signUp": "not tested: no anonymous sign-up"}),
            );
        }
        let (mine, other) = (self.sign_up(&server)?, self.sign_up(&server));
        let tested = self.saved(
            &path,
            &server,
            &mine,
            other.as_ref().ok(),
            &hello,
            &mut steps,
        );
        for who in std::iter::once(&mine).chain(other.as_ref().ok()) {
            let (r, _) = self.form(&server["revocation_endpoint"], &[("token", &who.assertion)])?;
            steps.add(
                "deletes a test sign-up",
                r.status == 200,
                format!("HTTP {}", r.status),
            );
        }
        tested?;
        let (r, v) = self.trade(&server, &mine.assertion, &[])?;
        steps.add(
            "refuses a deleted sign-up",
            v["error"] == "invalid_grant",
            format!("HTTP {}", r.status),
        );
        Ok(json!({"ok": steps.0.iter().all(|s| s["ok"] == true), "steps": steps.0}))
    }

    fn saved(
        &self,
        path: &str,
        server: &Value,
        mine: &Identity,
        other: Option<&Identity>,
        hello: &Value,
        steps: &mut Steps,
    ) -> Result<()> {
        steps.add("signs up without personal data", true, "got a token");
        let (r, v) = self.trade(
            server,
            &mine.assertion,
            &[("scope", "is-agent-ready-no-such-scope")],
        )?;
        steps.add(
            "refuses an unknown scope",
            v["error"] == "invalid_scope",
            format!("HTTP {}", r.status),
        );
        let broken = format!("{}x", mine.assertion);
        let (r, v) = self.trade(server, &broken, &[])?;
        steps.add(
            "refuses a changed sign-up",
            v["error"] == "invalid_grant",
            format!("HTTP {}", r.status),
        );
        let (r, v) = self.trade(server, &mine.assertion, &[])?;
        let spare = v["access_token"]
            .as_str()
            .context("No second token")?
            .to_owned();
        steps.add(
            "keeps tokens out of caches",
            has_no_store(&r.headers),
            r.header("cache-control"),
        );

        let (r, v) = self.rpc(path, "SendMessage", hello.clone(), Some(&mine.token), "1.0")?;
        let wrong = spec::differences(&v["result"], "SendMessageResponse");
        steps.add(
            "answers with a token",
            r.status == 200 && wrong.is_empty(),
            wrong.join("; "),
        );
        let task = &v["result"]["task"];
        if let Some(id) = task["id"].as_str() {
            let (_, v) = self.rpc(path, "GetTask", json!({"id": id}), Some(&mine.token), "1.0")?;
            steps.add("returns the saved task", v["result"]["id"] == id, "GetTask");
            let (r, v) = self.rpc(path, "ListTasks", json!({}), Some(&mine.token), "1.0")?;
            let wrong = spec::differences(&v["result"], "ListTasksResponse");
            steps.add(
                "lists saved tasks",
                r.status == 200 && wrong.is_empty(),
                wrong.join("; "),
            );
            if let Some(other) = other {
                for method in ["GetTask", "CancelTask"] {
                    let (r, v) =
                        self.rpc(path, method, json!({"id": id}), Some(&other.token), "1.0")?;
                    let ok = v["error"]["code"] == -32001 && v["result"].is_null();
                    steps.add(
                        &format!("hides it from another agent ({method})"),
                        ok,
                        format!("HTTP {}, error {}", r.status, v["error"]["code"]),
                    );
                }
            } else {
                steps.add(
                    "hides it from another agent",
                    false,
                    "a second sign-up failed, so this was not tested",
                );
            }
        }
        let (r, _) = self.form(&server["revocation_endpoint"], &[("token", &spare)])?;
        ensure!(r.status == 200, "Revocation answered {}", r.status);
        let (r, _) = self.rpc(path, "ListTasks", json!({}), Some(&spare), "1.0")?;
        steps.add(
            "refuses a revoked token",
            r.status == 401,
            format!("HTTP {}", r.status),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderMap;

    #[test]
    fn no_store_cache_control_is_matched_as_case_insensitive_directive() {
        let with = |values: &[&str]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append("cache-control", v.parse().unwrap());
            }
            h
        };
        assert!(has_no_store(&with(&["No-Store"])));
        assert!(has_no_store(&with(&["private", "max-age=0, NO-STORE"])));
        assert!(!has_no_store(&with(&["x-no-store-extra"])));
        assert!(!has_no_store(&with(&["private, no-cache"])));
    }
}
