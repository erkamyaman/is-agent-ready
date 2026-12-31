# Changelog

## Unreleased

- Parse standard namespaced XML sitemaps and BOM/commented `Sitemap:` lines in `--seo`, follow DNS CNAME chains in DNS-AID responses, preserve query strings and validate schemes/credentials in advertised active endpoints, match `Cache-Control: no-store` and Agent Card JSON media types strictly, and escape Unicode line/bidi separators in plain report output.

- Static previews accept repeatable `--path` arguments to check selected pages beyond the homepage before and after the changes.

- Add a launch guide to the skill: what stops a launch, checks across many pages, PageSpeed, Ahrefs, Bing Webmaster Tools, IndexNow, Yandex, cookie banners, mail records and legal pages.

- Track branded and unbranded AI citations across engines. Compare matched snapshots offline or collect answers through OpenAI and Perplexity with your own API keys.

- Test whether an interactive agent or an Ollama model can find a fact and quote its source with the opt-in `task` command.

- Static previews respect HTML and Markdown quality weights, verify public skill links locally and fail on blocking audit errors. Discovery retains sitemap queries and validates sign-up declarations and Poppy issuer selection.

- An optional document that answers with another status than 200, an HTML page or a body that is not JSON is now reported as missing, not wrong. This covers Poppy, the agent card, UCP and ACP discovery and the `.json` discovery files, so single-page apps, S3 and redirecting hosts no longer fail the audit. Only a 200 that claims to be JSON and does not parse is wrong.

- Notes about what was not checked, such as a host other than the site or an `_a2a` record to compare with `--a2a`, are in a separate `notes` list. `audit` prints them as `review`, and they do not change the exit code.

- Agent sign-up counts as found only with `/auth.md` or `agent_auth`. Plain OAuth metadata without either is reported as seen and missing, not wrong.

- A broken JSON-LD block or a page that is not HTML no longer hides the rest of `audit --commerce`.

- Count wildcard robots rules for AI crawlers and distinguish wildcard, explicit and mixed groups in content audits.

- Address #5 with an optional Level 5 content profile, server evidence, Apache previews and tested static hosting examples.

- A static preview that rejects its input no longer leaves an output directory behind, so the same command can run again.

- Follow up to five same-origin redirects for `robots.txt`, the sitemap, `llms.txt` and the `.well-known` files, and list them in the JSON. A redirect to another host is still not followed.

- Accept a sitemap that robots.txt declares with `Sitemap:` when `/sitemap.xml` is not there.

- Say when the sitemap that robots.txt declares was read with a query string, without printing the query. In JSON, `declared` marks the entry that was `used`.

- Read `Content-Signal` and `Content-Usage` rules in robots.txt. Level 5 accepts them as a content use policy, and `audit` says whether the policy came from a header or robots.txt.

- Report `Content-Usage` response headers next to `Content-Signal`, and say whether the HTML or the Markdown response sent them. The Level 5 criteria do not change.

- Validate sitemap XML, including indexes, and report the results of same-origin fallback attempts.
- Show Cloudflare and Nginx response hints. Add a source-only static preview companion that generates stack-specific changes and repeats the agent audit locally.

- Keep the query of the address you pass, so `audit 'https://example.com/q?lang=tr'` reads that page and not `/q`.

- Add independent Rust audit categories for SEO, AEO and GEO with per-page JSON evidence and advisory findings.

- Inspect JSON-LD offers, hosted Polar links and UCP/ACP discovery with `audit --commerce`.

- Check Poppy manifests and same-origin OAuth issuer binding with `audit --poppy`.

- Remember verified site facts between skill runs and report changes or incomplete refreshes.

## 1.0.0

- Install the Rust CLI from crates.io or run it through the @erkamyaman/is-agent-ready npm package.

## 0.1.0

- The README includes the author’s Van Gogh avatar and installation instructions for a public checkout.
- First version: checks Markdown pages, guides, search, catalogs and published skills, with `--mcp` for the tool list and `--dns` for DNS discovery records.
- `--help` and `--version`. An unknown option stops with an error, so a typing mistake is not read as a page.
- A skill with guides for building and releasing a site that agents can read.
- `audit` prints a short list of what is fine, missing or wrong, with `--level 5`, `--a2a`, `--auth`, `--dns` and `--json`. It only reads.
- `audit --active --authorized HOST` makes real calls to an A2A agent: it signs up twice, saves a task, checks that callers are kept apart, and deletes both sign-ups.
- Waits when a site answers 429 and asks for a pause of up to a minute, instead of reporting a missing page.
- A guide for building an agent with sign-up.
- A guide for building the agent on Cloudflare, with the mistakes to avoid, and steps in the skill from a first audit to Level 5.
