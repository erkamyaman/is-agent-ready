//! Track actual answer citations independently of the technical audit.
mod live;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use regex::Regex;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
struct Engine {
    engine: String,
    model: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Branded,
    Unbranded,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
struct Prompt {
    kind: Kind,
    prompt: String,
}

#[derive(Deserialize, Serialize)]
struct Target {
    domain: String,
    aliases: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Plan {
    #[serde(flatten)]
    target: Target,
    engines: Vec<Engine>,
    prompts: Vec<Prompt>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    #[serde(flatten)]
    target: Target,
    captured: DateTime<Utc>,
    results: Vec<Row>,
}

#[derive(Serialize, Deserialize)]
struct Row {
    #[serde(flatten)]
    engine: Engine,
    #[serde(flatten)]
    question: Prompt,
    #[serde(flatten)]
    result: Outcome,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum Outcome {
    Ok {
        answer: String,
        citations: Vec<String>,
    },
    Unavailable {
        reason: String,
    },
}

fn public_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    ensure!(
        matches!(url.scheme(), "https" | "http")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none(),
        "Expected HTTP(S) citation without credentials"
    );
    Ok(url)
}

impl Target {
    fn matcher(&self) -> Result<Regex> {
        let u = public_url(&format!("https://{}", self.domain))?;
        ensure!(
            u.host_str() == Some(&self.domain) && u.domain().is_some(),
            "Use a lowercase domain without a scheme, path or port"
        );
        ensure!(
            !self.aliases.is_empty() && self.aliases.iter().all(|a| !a.trim().is_empty()),
            "Supply at least one brand name"
        );
        let names = self
            .aliases
            .iter()
            .map(|a| regex::escape(a.trim()))
            .collect::<Vec<_>>()
            .join("|");
        Ok(Regex::new(&format!(
            r"(?i)(?:^|[^\w])(?:{names})(?:$|[^\w])"
        ))?)
    }
}

fn validate(engines: &[Engine], prompts: &[Prompt], matcher: &Regex) -> Result<()> {
    ensure!(
        !engines.is_empty() && !prompts.is_empty(),
        "No engines or prompts"
    );
    for e in engines {
        ensure!(
            !e.engine.trim().is_empty() && !e.model.trim().is_empty(),
            "Missing engine or model"
        );
    }
    for p in prompts {
        ensure!(!p.prompt.trim().is_empty(), "Empty prompt");
        ensure!(
            p.kind != Kind::Unbranded || !matcher.is_match(&p.prompt),
            "Unbranded prompt contains a configured brand alias"
        );
    }
    Ok(())
}

struct Observation {
    mentioned: bool,
    direct: BTreeSet<String>,
    others: BTreeSet<String>,
}
impl Observation {
    fn observe(domain: &str, matcher: &Regex, answer: &str, citations: &[String]) -> Result<Self> {
        ensure!(
            !answer.trim().is_empty(),
            "Empty answer must be unavailable"
        );
        let mut direct = BTreeSet::new();
        let mut others = BTreeSet::new();
        for raw in citations {
            let mut u = public_url(raw)?;
            let host = u.host_str().unwrap().trim_end_matches('.').to_string();
            if host == domain || host.ends_with(&format!(".{domain}")) {
                u.set_query(None);
                u.set_fragment(None);
                direct.insert(u.to_string());
            } else {
                others.insert(host);
            }
        }
        Ok(Self {
            mentioned: matcher.is_match(answer),
            direct,
            others,
        })
    }
    fn cited(&self) -> bool {
        !self.direct.is_empty()
    }
}

type Key = (Engine, Prompt);
type Index = BTreeMap<Key, Result<Observation, String>>;
fn index(s: &Snapshot) -> Result<Index> {
    let matcher = s.target.matcher()?;
    let mut entries = Index::new();
    let mut labels = BTreeMap::new();
    ensure!(!s.results.is_empty(), "Empty snapshot");
    for row in &s.results {
        validate(
            std::slice::from_ref(&row.engine),
            std::slice::from_ref(&row.question),
            &matcher,
        )?;
        ensure!(
            labels
                .insert(&row.question.prompt, row.question.kind)
                .is_none_or(|k| k == row.question.kind),
            "Inconsistent prompt labels"
        );
        let item = match &row.result {
            Outcome::Ok { answer, citations } => Ok(Observation::observe(
                &s.target.domain,
                &matcher,
                answer,
                citations,
            )?),
            Outcome::Unavailable { reason } => Err(reason.clone()),
        };
        ensure!(
            entries
                .insert((row.engine.clone(), row.question.clone()), item)
                .is_none(),
            "Duplicate engine, model and prompt"
        );
    }
    Ok(entries)
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Counts {
    available: usize,
    unavailable: usize,
    mentioned: usize,
    cited: usize,
    mentioned_without_link: usize,
}
impl Counts {
    fn add(&mut self, obs: Option<&Observation>) {
        if let Some(o) = obs {
            self.available += 1;
            self.mentioned += usize::from(o.mentioned);
            self.cited += usize::from(o.cited());
            self.mentioned_without_link += usize::from(o.mentioned && !o.cited());
        } else {
            self.unavailable += 1
        }
    }
    fn summary(&self) -> Value {
        let mut v = json!(self);
        v["citationRate"] = if self.available == 0 {
            Value::Null
        } else {
            json!(self.cited as f64 / self.available as f64)
        };
        v
    }
}

fn describe(entry: Option<&Result<Observation, String>>) -> Value {
    match entry {
        None => json!({"status":"missing"}),
        Some(Err(reason)) => json!({"status":"unavailable","reason":reason}),
        Some(Ok(o)) => {
            json!({
                "status":"ok", "mentioned":o.mentioned, "cited":o.cited(),
                "directUrls":o.direct, "otherDomains":o.others
            })
        }
    }
}

fn report(after: &Snapshot, before: Option<&Snapshot>) -> Result<Value> {
    if let Some(b) = before {
        ensure!(
            b.target.domain == after.target.domain && b.target.aliases == after.target.aliases,
            "Domain and brand aliases must match"
        );
        ensure!(
            b.captured < after.captured,
            "Baseline must be earlier than the current run"
        );
    }
    let new = index(after)?;
    let old = before.map(index).transpose()?.unwrap_or_default();
    let keys = old.keys().chain(new.keys()).collect::<BTreeSet<_>>();
    let mut groups = BTreeMap::<(Kind, Option<&Engine>), (Counts, Counts, Counts)>::new();
    let mut details = Vec::new();
    for key in keys {
        let (engine, p) = key;
        let a = new.get(key);
        let b = old.get(key);
        let current = a.and_then(|x| x.as_ref().ok());
        let previous = b.and_then(|x| x.as_ref().ok());
        let pair = previous.zip(current);
        for group in [None, Some(engine)] {
            let (all, base, matched) = groups.entry((p.kind, group)).or_default();
            if a.is_some() {
                all.add(current);
            }
            if let Some((x, y)) = pair {
                base.add(Some(x));
                matched.add(Some(y));
            }
        }
        let mut row = json!({
            "engine":engine.engine, "model":engine.model,
            "kind":p.kind, "prompt":p.prompt, "current":describe(a)
        });
        if before.is_some() {
            row["before"] = describe(b);
            row["change"] = json!(match pair {
                None => "unpaired",
                Some((x, y)) => match (x.cited(), y.cited()) {
                    (false, true) => "gained",
                    (true, false) => "lost",
                    (true, true) => "retained",
                    _ => "uncited",
                },
            });
        }
        details.push(row);
    }
    let mut summary = Vec::new();
    for ((kind, engine), (all, base, matched)) in groups {
        let mut v = json!({"kind":kind,"scope":engine,"current":all.summary()});
        if before.is_some() {
            let delta = if base.available == 0 {
                None
            } else {
                Some(100.0 * (matched.cited as f64 - base.cited as f64) / base.available as f64)
            };
            v["paired"] = json!({
                "before":base.summary(), "after":matched.summary(),
                "citationChangePercentagePoints":delta
            });
        }
        summary.push(v);
    }
    Ok(json!({
        "domain":after.target.domain, "captured":after.captured,
        "baseline":before.map(|b|b.captured), "summary":summary, "results":details
    }))
}

fn load<T: serde::de::DeserializeOwned>(file: &str) -> Result<T> {
    serde_json::from_slice(&fs::read(file).with_context(|| format!("Cannot read {file}"))?)
        .with_context(|| format!("Invalid JSON in {file}"))
}
pub fn run(args: Vec<String>) -> Result<()> {
    let result = match args.as_slice() {
        [cmd, plan, flag, out] if cmd == "collect" && flag == "--out" => {
            live::collect(load(plan)?, out)?
        }
        [cmd, run] if cmd == "report" => report(&load(run)?, None)?,
        [cmd, run, flag, base] if cmd == "report" && flag == "--before" => {
            report(&load(run)?, Some(&load(base)?))?
        }
        _ => bail!(
            "Use citations collect PLAN.json --out RUN.json or citations report RUN.json [--before BASELINE.json]"
        ),
    };
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

#[cfg(test)]
mod tests;
