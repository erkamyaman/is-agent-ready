use anyhow::{Context, Result, bail, ensure};
use reqwest::blocking::Client;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Read};

pub const RESOLVERS: [(&str, &str); 2] = [
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/dns-query"),
];
pub const CNAME: u16 = 5;
pub const TXT: u16 = 16;
pub const SVCB: u16 = 64;
const MESSAGE: &str = "application/dns-message";
const HTTP_VERSIONS: [&str; 3] = ["http/1.1", "h2", "h3"];
const MAX_ALIASES: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Svcb {
    pub priority: u16,
    pub target: String,
    pub params: BTreeMap<u16, Vec<u8>>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Answer {
    pub code: u8,
    pub signed: bool,
    pub svcb: Vec<Svcb>,
    pub txt: Vec<String>,
}

struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).context("Length overflow")?;
        let part = self.data.get(self.at..end).context("Truncated DNS data")?;
        self.at = end;
        Ok(part)
    }
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn name(&mut self) -> Result<String> {
        let mut labels = Vec::new();
        let (mut at, mut jumps, mut after) = (self.at, 0, None);
        loop {
            let len = usize::from(*self.data.get(at).context("Truncated name")?);
            match len {
                0 => {
                    at += 1;
                    break;
                }
                1..=63 => {
                    let label = self
                        .data
                        .get(at + 1..at + 1 + len)
                        .context("Truncated label")?;
                    ensure!(
                        label.iter().all(|b| b.is_ascii_graphic() && *b != b'.'),
                        "Unexpected byte in a name"
                    );
                    labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                    at += 1 + len;
                }
                192.. => {
                    let low = usize::from(*self.data.get(at + 1).context("Truncated pointer")?);
                    after.get_or_insert(at + 2);
                    jumps += 1;
                    ensure!(jumps < 32, "Name pointers loop");
                    at = (len & 63) << 8 | low;
                }
                _ => bail!("Unknown label type"),
            }
        }
        self.at = after.unwrap_or(at);
        Ok(format!("{}.", labels.join(".")))
    }
}

pub fn question(name: &str, kind: u16) -> Result<Vec<u8>> {
    let mut out = vec![0, 0, 1, 32, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in name.trim_end_matches('.').split('.') {
        ensure!(
            (1..=63).contains(&label.len()) && label.is_ascii(),
            "Invalid DNS label"
        );
        out.push(label.len() as u8);
        out.extend(label.bytes());
    }
    out.push(0);
    out.extend(kind.to_be_bytes());
    out.extend([0, 1]);
    out.extend([0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    Ok(out)
}

fn svcb(data: &[u8]) -> Result<Svcb> {
    let mut c = Cursor { data, at: 0 };
    let priority = c.u16()?;
    let target = c.name()?;
    let mut params = BTreeMap::new();
    while c.at < data.len() {
        let key = c.u16()?;
        let len = usize::from(c.u16()?);
        ensure!(
            params.last_key_value().is_none_or(|(last, _)| *last < key),
            "SVCB parameters are not in increasing order"
        );
        params.insert(key, c.take(len)?.to_vec());
    }
    Ok(Svcb {
        priority,
        target,
        params,
    })
}

pub fn parse(message: &[u8], name: &str, kind: u16) -> Result<Answer> {
    let mut c = Cursor {
        data: message,
        at: 0,
    };
    c.u16()?;
    let flags = c.u16()?;
    ensure!(flags & 0x8000 != 0, "Not a DNS response");
    ensure!(flags & 0x0200 == 0, "Truncated DNS response");
    let (questions, answers) = (c.u16()?, c.u16()?);
    c.take(4)?;
    for _ in 0..questions {
        c.name()?;
        c.take(4)?;
    }
    let mut out = Answer {
        code: (flags & 15) as u8,
        signed: flags & 0x20 != 0,
        ..Answer::default()
    };
    let mut wanted = format!("{}.", name.trim_end_matches('.').to_ascii_lowercase());
    let mut cnames: BTreeMap<String, String> = BTreeMap::new();
    let mut records: Vec<(String, u16, &[u8])> = Vec::new();
    for _ in 0..answers {
        let owner = c.name()?;
        let found = c.u16()?;
        c.take(6)?;
        let len = usize::from(c.u16()?);
        let rdata_start = c.at;
        let data = c.take(len)?;
        if found == CNAME {
            let mut target_cursor = Cursor {
                data: message,
                at: rdata_start,
            };
            let target = target_cursor.name()?;
            ensure!(
                target_cursor.at == rdata_start + len,
                "Malformed CNAME record"
            );
            cnames.entry(owner).or_insert(target);
        } else if found == kind {
            records.push((owner, found, data));
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    while seen.insert(wanted.clone()) {
        let Some(next) = cnames.get(&wanted) else {
            break;
        };
        wanted = next.clone();
    }
    for (owner, _, data) in records {
        if owner != wanted {
            continue;
        }
        if kind == SVCB {
            out.svcb.push(svcb(data)?);
        } else {
            let mut t = Cursor { data, at: 0 };
            while t.at < data.len() {
                let n = usize::from(t.take(1)?[0]);
                out.txt
                    .push(String::from_utf8_lossy(t.take(n)?).into_owned());
            }
        }
    }
    out.svcb.sort();
    out.txt.sort();
    Ok(out)
}

impl Svcb {
    pub fn alpn(&self) -> Result<Vec<String>> {
        let Some(data) = self.params.get(&1) else {
            return Ok(Vec::new());
        };
        let mut c = Cursor { data, at: 0 };
        let mut out = Vec::new();
        while c.at < data.len() {
            let n = usize::from(c.take(1)?[0]);
            ensure!(n > 0, "Empty alpn value");
            out.push(String::from_utf8_lossy(c.take(n)?).into_owned());
        }
        Ok(out)
    }
    pub fn port(&self) -> Option<u16> {
        let p = self.params.get(&3)?;
        Some(u16::from_be_bytes(p.as_slice().try_into().ok()?))
    }
    fn json(&self) -> Value {
        json!({
            "mode": if self.priority == 0 { "alias" } else { "service" },
            "priority": self.priority,
            "target": self.target,
            "alpn": self.alpn().unwrap_or_default(),
            "port": self.port(),
            "keys": self.params.keys().collect::<Vec<_>>(),
        })
    }
    /// What is wrong with the record itself, by RFC 9460 and the DNS-AID draft.
    pub fn issues(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.priority == 0 {
            if self.target == "." {
                out.push("an alias needs a target name".into());
            }
            if !self.params.is_empty() {
                out.push("an alias carries no parameters".into());
            }
            return out;
        }
        match self.alpn() {
            Err(e) => out.push(format!("alpn cannot be read: {e}")),
            Ok(a) if a.is_empty() => out.push("no alpn".into()),
            Ok(a) => out.extend(
                a.iter()
                    .filter(|v| !HTTP_VERSIONS.contains(&v.as_str()))
                    .map(|v| {
                        format!(
                            "alpn `{v}` is not an HTTP version; an agent protocol belongs in proto"
                        )
                    }),
            ),
        }
        if self.params.contains_key(&3) && self.port().is_none() {
            out.push("port cannot be read".into());
        }
        if let Some(m) = self.params.get(&0) {
            let keys: Vec<u16> = m
                .chunks(2)
                .filter_map(|k| Some(u16::from_be_bytes(k.try_into().ok()?)))
                .collect();
            if m.is_empty() || m.len() % 2 != 0 {
                out.push("mandatory cannot be read".into());
            }
            out.extend(
                keys.iter()
                    .filter(|k| **k == 0 || !self.params.contains_key(k))
                    .map(|k| format!("mandatory names key {k}, which is not there")),
            );
        }
        out
    }
}

pub trait Lookup {
    fn ask(&self, name: &str, kind: u16) -> Result<Answer>;
}

pub struct Doh<'a> {
    pub client: &'a Client,
    pub url: &'a str,
}

impl Lookup for Doh<'_> {
    fn ask(&self, name: &str, kind: u16) -> Result<Answer> {
        let r = self
            .client
            .post(self.url)
            .header("content-type", MESSAGE)
            .header("accept", MESSAGE)
            .body(question(name, kind)?)
            .send()?;
        ensure!(
            r.status().is_success(),
            "The resolver answered {}",
            r.status()
        );
        let mut body = Vec::new();
        r.take(65_536).read_to_end(&mut body)?;
        let answer = parse(&body, name, kind)?;
        ensure!(
            matches!(answer.code, 0 | 3),
            "The resolver answered with DNS code {}",
            answer.code
        );
        Ok(answer)
    }
}

pub struct Entry {
    pub name: String,
    pub owner: String,
    pub service: Vec<Svcb>,
    pub hints: BTreeMap<String, String>,
    pub issues: Vec<String>,
    pub signed: bool,
    chain: Vec<Value>,
}

impl Entry {
    pub fn json(&self) -> Value {
        json!({"records": self.chain, "owner": self.owner, "hints": self.hints, "issues": self.issues})
    }
}

/// Reads one entry point and follows its aliases to the record that names a service.
pub fn entry(dns: &impl Lookup, name: &str) -> Result<Option<Entry>> {
    let mut out = Entry {
        name: name.to_owned(),
        owner: name.to_owned(),
        service: Vec::new(),
        hints: BTreeMap::new(),
        issues: Vec::new(),
        signed: true,
        chain: Vec::new(),
    };
    for step in 0..=MAX_ALIASES {
        let answer = dns.ask(&out.owner, SVCB)?;
        out.signed &= answer.signed;
        if answer.svcb.is_empty() {
            if step == 0 {
                return Ok(None);
            }
            out.issues.push(format!(
                "the alias points at {}, which has no SVCB record",
                out.owner
            ));
            return Ok(Some(out));
        }
        for r in &answer.svcb {
            let mut v = r.json();
            v["name"] = json!(out.owner);
            out.chain.push(v);
            out.issues.extend(
                r.issues()
                    .into_iter()
                    .map(|i| format!("{}: {i}", out.owner)),
            );
        }
        let (alias, service): (Vec<_>, Vec<_>) =
            answer.svcb.into_iter().partition(|r| r.priority == 0);
        if !service.is_empty() {
            if !alias.is_empty() {
                out.issues
                    .push(format!("{} mixes alias and service records", out.owner));
            }
            for text in dns.ask(&out.owner, TXT)?.txt {
                if let Some((k, v)) = text.split_once('=') {
                    out.hints.insert(k.to_ascii_lowercase(), v.to_owned());
                }
            }
            out.service = service;
            return Ok(Some(out));
        }
        if alias.len() > 1 {
            out.issues
                .push(format!("{} has more than one alias", out.owner));
        }
        out.owner = alias[0].target.trim_end_matches('.').to_owned();
        if out.owner.is_empty() {
            return Ok(Some(out));
        }
    }
    out.issues.push("too many aliases".into());
    Ok(Some(out))
}

/// The extra rule for an index: a client checks the target's certificate, so it must be a host name.
pub fn index_issues(e: &Entry) -> Vec<String> {
    e.service
        .iter()
        .filter(|r| r.target == "." || r.target.contains('_'))
        .map(|r| format!("the index target `{}` is not a host name", r.target))
        .collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const INDEX: &[u8] = b"\x00\x01\x07example\x03com\x00\x00\x00\x00\x04\x00\x01\x00\x03\x00\x01\x00\x06\x02h3\x02h2\x00\x03\x00\x02\x01\xbb";
    const MCP: &[u8] = b"\x00\x01\x07example\x03com\x00\x00\x00\x00\x04\x00\x01\x00\x03\x00\x01\x00\x0a\x03mcp\x02h3\x02h2\x00\x03\x00\x02\x01\xbb";

    pub fn service(target: &str, alpn: &[&str]) -> Svcb {
        let value = alpn
            .iter()
            .flat_map(|a| std::iter::once(a.len() as u8).chain(a.bytes()))
            .collect();
        Svcb {
            priority: 1,
            target: target.into(),
            params: BTreeMap::from([(1, value), (3, vec![1, 187])]),
        }
    }
    pub fn alias(target: &str) -> Svcb {
        Svcb {
            priority: 0,
            target: target.into(),
            params: BTreeMap::new(),
        }
    }

    #[derive(Default)]
    pub struct Zone(pub BTreeMap<(String, u16), Answer>);
    impl Zone {
        pub fn svcb(mut self, name: &str, r: Svcb) -> Self {
            let a = self.0.entry((name.into(), SVCB)).or_default();
            a.svcb.push(r);
            self
        }
        pub fn txt(mut self, name: &str, t: &str) -> Self {
            let a = self.0.entry((name.into(), TXT)).or_default();
            a.txt.push(t.into());
            self
        }
    }
    impl Lookup for Zone {
        fn ask(&self, name: &str, kind: u16) -> Result<Answer> {
            Ok(self
                .0
                .get(&(name.to_owned(), kind))
                .cloned()
                .unwrap_or_default())
        }
    }

    #[test]
    fn a_record_is_read_as_its_zone_has_it() {
        let r = svcb(INDEX).unwrap();
        assert_eq!((r.priority, r.target.as_str()), (1, "example.com."));
        assert_eq!(r.alpn().unwrap(), ["h3", "h2"]);
        assert_eq!(r.port(), Some(443));
        assert!(r.issues().is_empty(), "{:?}", r.issues());
    }

    #[test]
    fn an_agent_protocol_in_alpn_is_named() {
        let issues = svcb(MCP).unwrap().issues();
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("`mcp`"), "{issues:?}");
    }

    #[test]
    fn a_response_is_read_through_compressed_names() {
        let name = "_index._agents.example.com";
        let mut m = vec![0, 0, 0x81, 0xa0, 0, 1, 0, 1, 0, 0, 0, 0];
        m.extend(&question(name, SVCB).unwrap()[12..12 + name.len() + 2 + 4]);
        m.extend([0xc0, 12, 0, 64, 0, 1, 0, 0, 1, 44, 0, INDEX.len() as u8]);
        m.extend(INDEX);
        let a = parse(&m, name, SVCB).unwrap();
        assert_eq!(a.svcb.len(), 1);
        assert!(a.signed);
        assert!(
            parse(&m, "other.example.com", SVCB)
                .unwrap()
                .svcb
                .is_empty()
        );
        for cut in 0..m.len() {
            assert!(parse(&m[..cut], name, SVCB).is_err(), "{cut}");
        }
    }

    #[test]
    fn a_name_that_points_at_itself_is_refused() {
        assert!(
            Cursor {
                data: &[0xc0, 0],
                at: 0
            }
            .name()
            .is_err()
        );
    }

    #[test]
    fn an_alias_is_followed_to_the_agent_and_its_hints() {
        let zone = Zone::default()
            .svcb("_mcp._agents.example.com", alias("public-mcp.example.com."))
            .svcb(
                "public-mcp.example.com",
                service("example.com.", &["h3", "h2"]),
            )
            .txt("public-mcp.example.com", "proto=mcp")
            .txt("public-mcp.example.com", "path=/mcp");
        let e = entry(&zone, "_mcp._agents.example.com").unwrap().unwrap();
        assert_eq!(e.owner, "public-mcp.example.com");
        assert_eq!(e.hints["proto"], "mcp");
        assert_eq!(e.hints["path"], "/mcp");
        assert!(e.issues.is_empty(), "{:?}", e.issues);
    }

    #[test]
    fn aliases_that_lead_nowhere_are_reported() {
        let lost = Zone::default().svcb("_mcp._agents.example.com", alias("gone.example.com."));
        let e = entry(&lost, "_mcp._agents.example.com").unwrap().unwrap();
        assert!(e.issues[0].contains("no SVCB record"), "{:?}", e.issues);
        let ring = Zone::default()
            .svcb("a.example.com", alias("b.example.com."))
            .svcb("b.example.com", alias("a.example.com."));
        let e = entry(&ring, "a.example.com").unwrap().unwrap();
        assert!(e.issues.iter().any(|i| i == "too many aliases"));
        assert!(entry(&Zone::default(), "a.example.com").unwrap().is_none());
    }

    #[test]
    fn an_index_needs_a_host_name() {
        for (target, bad) in [("example.com.", 0), (".", 1), ("_x.example.com.", 1)] {
            let zone = Zone::default().svcb("i.example.com", service(target, &["h2"]));
            let e = entry(&zone, "i.example.com").unwrap().unwrap();
            assert_eq!(index_issues(&e).len(), bad, "{target}");
        }
    }

    #[test]
    fn a_mandatory_key_that_is_missing_is_reported() {
        let mut r = service("example.com.", &["h2"]);
        r.params.insert(0, vec![0, 1, 0, 4]);
        assert_eq!(r.issues(), ["mandatory names key 4, which is not there"]);
    }

    #[test]
    fn a_response_follows_cname_chain_to_svcb() {
        let name = "_index._agents.example.com";
        let q = question(name, SVCB).unwrap();
        let q_end = 12 + name.len() + 2 + 4;
        // Two answers: CNAME -> target.example.com. (compressed), then SVCB at target.example.com.
        let mut m = vec![0, 0, 0x81, 0xa0, 0, 1, 0, 2, 0, 0, 0, 0];
        m.extend(&q[12..q_end]);
        // Offset of "example.com." inside question: 12 + 7 ("_index") + 8 ("_agents") = 27
        let cname_rdata = [6, b't', b'a', b'r', b'g', b'e', b't', 0xc0, 27];
        let target_offset = (m.len() + 12) as u16;
        m.extend([
            0xc0,
            12,
            0,
            5,
            0,
            1,
            0,
            0,
            1,
            44,
            0,
            cname_rdata.len() as u8,
        ]);
        m.extend(cname_rdata);
        let ptr = (0xc000 | target_offset).to_be_bytes();
        m.extend([
            ptr[0],
            ptr[1],
            0,
            64,
            0,
            1,
            0,
            0,
            1,
            44,
            0,
            INDEX.len() as u8,
        ]);
        m.extend(INDEX);
        let a = parse(&m, name, SVCB).unwrap();
        assert_eq!(a.svcb.len(), 1);
        assert_eq!(a.svcb[0].target, "example.com.");
    }
}
