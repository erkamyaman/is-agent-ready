<h1 align="center">
  <img src="docs/assets/banner.svg" width="1280" alt="Is Agent Ready. Make your website agent-ready. Pixel art of a small robot in a boat at night, in the light of a lighthouse. Photo of Erkam beside @erkamyaman.">
</h1>

<p align="center">
<a href="#results"><img src="https://img.shields.io/badge/our_sites-100%2F100-111111?style=flat&colorA=111111&colorB=111111" alt="Our sites score 100 out of 100"></a>
<a href="#install"><img src="https://img.shields.io/badge/built_with-Rust-111111?style=flat&colorA=111111&colorB=111111" alt="Built with Rust"></a>
<a href="#license"><img src="https://img.shields.io/badge/license-MIT-111111?style=flat&colorA=111111&colorB=111111" alt="MIT license"></a>
</p>

[Salih Güler](https://salih.dev/) ([@salihgueler](https://github.com/salihgueler)) inspired this project with his [DevFest Istanbul talk](https://devfest.istanbul/speakers/salih-guler). He showed how an agent could [search his site with WebMCP](https://salih.dev/blog/making-my-personal-website-callable-for-ai-agents-with-webmcp-38aj/) and find his next talk through MCP. That got me looking beyond `llms.txt` to see what agents can discover and use on any site.

## Results

Both of our sites went from **25** to **100** out of 100 and from Level 1 to **Level 5** on Cloudflare's scanner in December 2026. [Compare every round in Excel](docs/scan-comparison.xlsx).

The **before** screenshots show the original saved responses replayed in Cloudflare’s scanner. The **after** screenshots show live scans with the A2A Agent Card check enabled. Click a screenshot to enlarge it.

### [rustanything.ai](https://rustanything.ai/)

| Before · 25/100 · Level 1 | After · 100/100 · Level 5 |
| --- | --- |
| [![rustanything.ai before, Basic Web Presence](docs/first-round/rustanything.ai-before.png)](docs/first-round/rustanything.ai-before.png) | [![rustanything.ai after, Agent-Native](docs/level-5/rustanything.ai-after.jpg)](docs/level-5/rustanything.ai-after.jpg) |
| [Original scan data](docs/first-round/rustanything.ai-before.json) | [Final scan data](docs/level-5/rustanything.ai-after.json) · [Scan again](https://isitagentready.com/rustanything.ai) |

### [erkamyaman.dev](https://erkamyaman.dev/)

| Before · 25/100 · Level 1 | After · 100/100 · Level 5 |
| --- | --- |
| [![erkamyaman.dev before, Basic Web Presence](docs/first-round/erkamyaman.dev-before.png)](docs/first-round/erkamyaman.dev-before.png) | [![erkamyaman.dev after, Agent-Native](docs/level-5/erkamyaman.dev-after.jpg)](docs/level-5/erkamyaman.dev-after.jpg) |
| [Original scan data](docs/first-round/erkamyaman.dev-before.json) | [Final scan data](docs/level-5/erkamyaman.dev-after.json) · [Scan again](https://isitagentready.com/erkamyaman.dev) |

Behind the score is an agent that works. Ask [Rust Anything's agent](https://rustanything.ai/auth.md) for a migration plan, or [Erkam's agent](https://erkamyaman.dev/auth.md) for a draft speaking inquiry, and save it without giving a name or an email address.

[See every step from 25 to 100](docs/results.md), with the screenshots and the raw scans.

## Check your site

**1. Check your website** with Cloudflare’s [Is Your Site Agent-Ready?](https://isitagentready.com/) scanner to get a score.

**2. Run Is Agent Ready** on the same URL to see what an agent finds and what needs fixing. Replace `https://example.com` with your site.

```sh
npx @erkamyaman/is-agent-ready audit https://example.com --level 5
```

**What the results mean.** This Rust CLI reports observations without assigning a score. A missing feature can be intentional. A small site may have no use for a tool server. This independent project has no affiliation with Cloudflare.

[Install](#install) · [Try it](#try-it) · [What it checks](#what-it-checks) · [Results](#results) · [Use it as a skill](#use-it-as-a-skill) · [Privacy](#security-and-privacy) · [Contributing](CONTRIBUTING.md)

### Check the public interfaces

From this checkout run `cargo run --locked -- audit https://example.com --interfaces --json`. This optional review looks at homepage form labels, repeated landmarks and live regions, the main text on about, contact and privacy pages, OpenAPI GET operations, same-origin OAuth metadata and MCP discovery at `/mcp`. Legacy MCP servers can fall back to initialization and tool listing. The review makes no tool calls or account registrations.

Read each finding, including errors. These observations leave the exit code and Level 5 criteria unchanged. Inspect dynamic UI and external issuers separately. Metadata alone cannot prove that a token exchange works.

## Compare AI citations before and after a change

Does an answer mention your project but link to GitHub instead of your site? The source CLI tracks brand mentions and direct citations separately for branded and unbranded prompts. These measurements do not change the readiness score.

Try the offline example first. The two example snapshots use fictional data.

```sh
cargo build --locked
target/debug/is-agent-ready citations report examples/citations/after.json --before examples/citations/before.json
```

In this example, one engine starts citing the site for an unbranded question. The other times out. Only the first engine contributes to the change.

### Collect a baseline

Review [the Rust Anything plan](examples/citations/rust-anything.json) first. It makes up to ten billable requests per run. Set `OPENAI_API_KEY` and `PERPLEXITY_API_KEY` in your environment, or remove engines you do not use. Use supported model IDs and public prompts. Only `citations collect` sends prompts to providers. Each request contains one prompt and no prior answers. The CLI never adds the domain or aliases to the prompt.

```sh
mkdir -p "$HOME/.local/state/is-agent-ready/citations"
runs="$HOME/.local/state/is-agent-ready/citations"
plan=examples/citations/rust-anything.json
target/debug/is-agent-ready citations collect "$plan" --out "$runs/before.json"
# After the change, repeat with the same plan and a fresh output path.
target/debug/is-agent-ready citations collect "$plan" --out "$runs/after.json"
target/debug/is-agent-ready citations report "$runs/after.json" --before "$runs/before.json"
```

The collector reads URL annotations from OpenAI Responses web search and the citations array from Perplexity Sonar. API results can differ from consumer apps. Missing keys, missing citation metadata, incomplete answers and failed requests produce unavailable rows. If every row fails, the command saves the failures and exits nonzero. Existing files are never overwritten. Snapshots contain prompts, answer text and full citation URLs. Keep them private and outside Git.

### Import other engines

Use the same [snapshot format](examples/citations/before.json) for exported or manually verified answers from Claude, Gemini, Copilot, ChatGPT or other engines. Run `citations report FILE.json` with no credentials. Use distinct engine names for apps and APIs. Record the UTC timestamp and exact prompts. Label prompts that name your brand `branded` and discovery questions `unbranded`. Include spelling variants in `aliases`. The CLI rejects unbranded prompts that contain a configured alias.

For a completed answer, copy the engine's cited URLs into `citations`. Use an empty array for a verified zero, and `"status":"unavailable","reason":"timeout"` for a failed lookup. Never infer linked sources from text alone. Keep one result per engine, model and prompt per file.

### Read the JSON report

- `summary` contains each prompt category by engine and model. A null `scope` pools all responses in that category. `citationRate` is the fraction of available answers citing your domain or a subdomain, counted once per answer. No observations yields null.
- `mentioned` matches configured aliases in answer text, ignoring case. A mention may be critical or incidental. `mentionedWithoutLink` counts mentions without a site citation. `results` shows direct URLs without queries or fragments and other cited domains.
- `paired` compares only successful answers with matching engine, model, category and exact prompt. Changed or missing observations are unpaired. The domain and alias list must match. Compare the paired percentage-point change alongside the sample size.
- Repeat at consistent intervals and keep the same search settings. A citation does not establish a click, sale, ranking or causal effect. Measure referrals and paid conversions separately.

## Can an agent finish a task?

A Markdown response can be valid and say only `# Merhaba`. Test a different question with the source CLI. Can an agent navigate from the homepage to the price of a specific plan and quote the evidence?

From the checkout, start the example site in one terminal. Keep the answer keys outside the served directory.

```sh
python3 -m http.server 8765 --bind 127.0.0.1 --directory examples/task/site
```

In another terminal, use a model you already have running in Ollama. Replace the model name as needed.

```sh
cargo build --locked
target/debug/is-agent-ready task examples/task/price.json --ollama qwen3:8b
target/debug/is-agent-ready task examples/task/support.json --ollama qwen3:8b
```

For Claude, Codex or another interactive agent, omit `--ollama MODEL`. Have the agent run the command in an interactive terminal, read each JSON line and send one action on stdin. Keep the task file and site files out of the agent's context. The CLI sends only the question, the current page, available links and remaining budget. A terminal agent with filesystem access can still read the key, so use an isolated client for blind evaluations.

- Choose an offered link with `{"open":"/plans.html"}`.
- Answer on the source page with `{"answer":"$49","quote":"Studio costs $49 per month."}`, or stop with `{"giveUp":true}`.
- The last JSON line reports `completed`, `reason`, `visited` and the response. Check `completed` for success. A nonzero exit without a report indicates a setup, transport or protocol error. Scripted actions test the evaluator only.

Copy an example JSON file for your own site. Choose a public `origin`, a concrete `question`, approved read-only `paths`, a single expected `source`, an exact short `answer` and a distinctive `evidence` passage containing it. The quote must contain that passage and occur on the current source page. Matching normalizes whitespace and preserves case. Keep keys current when facts change.

The CLI requests server HTML starting at `/` and permits up to four further same-origin GETs to listed paths reached through page links. It skips redirects, queries, forms and scripts, and offers at most 40 links and 12,000 characters of page text per turn. It cannot assess JavaScript rendering, checkout or arbitrary workflows. Results apply to the specific question and agent run and do not affect Level 5.

## Audit a static site

```sh
cargo run --locked -- audit https://example.org --level 5 --profile content
```

The source CLI checks robots rules, a sitemap, a discovery Link header, Markdown
negotiation, AI crawler rules and a content policy. A wildcard group with
a path rule covers crawlers without a more specific group. The report labels
rules as wildcard, explicit or mixed. This checks for a declared policy, so
a Disallow rule counts too. Missing backend features
remain visible and do not prevent a pass. Search for Agents is advisory.
Add `--dns` on public sites to opt in to DNS-AID lookups. The default Level 5
audit still includes backend requirements. See [static hosting](references/static-hosting.md).

## Local fixes and rescan

From a source checkout, [build a Cloudflare, Apache or Nginx preview](fix/README.md)
of a public static site and compare the Rust audit before and after. The
companion detects the stack or accepts an explicit override. The source site
stays untouched.

```sh
cargo build --locked
npm ci --prefix fix
node fix https://example.org --root fix/example/public --out ./preview --stack cloudflare
```

## Install

Run the CLI with [npm](https://www.npmjs.com/package/@erkamyaman/is-agent-ready) using Node.js 18 or newer. The package bundles Rust binaries for macOS and glibc Linux on x64 and arm64, plus Windows x64.

Or install from [crates.io](https://crates.io/crates/is-agent-ready) with stable Rust, Cargo and a C compiler.

```sh
cargo install --locked is-agent-ready
```

To get both the CLI source and the [agent skill](#use-it-as-a-skill), clone the repository.

```sh
git clone https://github.com/erkamyaman/is-agent-ready.git
cd is-agent-ready
cargo install --locked --path .
```

## Try it

```sh
is-agent-ready https://example.com
```

`example.com` has nothing for agents. This is part of the real answer:

```json
"markdown": false,
"searchAdvertised": false,
...
"/llms.txt": { "status": 404, "type": "text/html; charset=utf-8" }
```

Now a site that is ready. Add a page of your own after the address, and turn on the two optional checks.

```sh
is-agent-ready https://rustanything.ai /docs/concepts/gate --mcp --dns
```

```json
"markdown": true,
"alternateMatches": true,
"alternate": "https://rustanything.ai/docs/concepts/gate.md",
...
"dnsAid": { "found": true, "ok": true, "issues": [], "resolversAgree": true }
```

For a short list instead of JSON, use `audit`. It only reads.

```sh
is-agent-ready audit https://example.com --level 5
```

```text
missing  /llms.txt
missing  A2A agent card
missing  Agent sign-up
```

`missing` is not a mistake, `wrong` is. Add `--a2a`, `--auth` or `--dns` to check one part, and `--json` for a script. The exit code is 1 when something is wrong, or when `--level 5` finds a gap.

## SEO, AEO and GEO

Use the Rust source checkout for these optional categories. Run one flag or combine them. The homepage and additional paths share one set of HTML reads.

```sh
cargo run --locked -- audit https://example.com /pricing --seo --aeo --geo --json
```

| Category | What to look for |
| --- | --- |
| `--seo` | Page title, description, H1, canonical URL, Googlebot rules and noindex, sitemap membership and missing image alt attributes |
| `--aeo` | Search crawler rules, Google snippet restrictions, first paragraph with at least five words, JSON-LD types and parse errors |
| `--geo` | Attribution and date fields in JSON-LD, machine-readable time elements and linked external domains |

The checker reads server HTML, follows up to five same-origin redirects and samples one sitemap. A sitemap index or unavailable data leaves membership unknown. Use explicit public paths without query parameters. Scripts are never executed. A paragraph is a candidate answer, and a link is a candidate source. Review both in context.

`review` flags an observation for human judgment. It does not fail the run. Failed page reads do. These checks do not measure search position, actual AI citations or page speed, and they do not change the Level 5 test.

## What it checks

| Question | Checked by |
| --- | --- |
| Can an agent read my pages as Markdown, while people still get HTML? | always |
| Are there a `robots.txt`, a sitemap and an `llms.txt`? | always |
| Can an agent search the site and find its catalogs and skills? | always |
| Does a skill file match the fingerprint the site publishes for it? | always |
| Does the public MCP server answer, and which tools does it list? | `--mcp` |
| Do DNS records point agents to the right place, and do they match the site? | `--dns` |
| Is the A2A agent card correct, and does it match the site's catalogs? | `audit --a2a` |
| Which pages list offers or Polar links? Which UCP and ACP services are advertised? | `audit --commerce` (source checkout) |
| Does optional [Poppy discovery](https://personalagentprotocol.org/docs/1.0/spec) match the OAuth issuer? | `audit --poppy` (source checkout) |
| Do `/auth.md` and the OAuth metadata agree with each other? | `audit --auth` |
| What does Level 5 still need? | `audit --level 5` |
| Does the agent really work, and does it keep two callers apart? | `audit --active` |

The tool never runs code from a site, and it only reads unless you ask for more. Two options make real calls:

- `--active` talks to the site's agent, signs up twice without personal data, saves a task, checks that the second sign-up cannot see it, and deletes both. It needs `--authorized HOST`, so you confirm that you own the site or may test it.
- `--research` calls a few fixed, read-only tools on [erkamyaman.dev](https://erkamyaman.dev/) and [rustanything.ai](https://rustanything.ai/), and refuses every other site.

### Check Poppy from source

Run `cargo run --locked -- audit https://example.com/pro --commerce --json` to compare the homepage and pricing page. The checker reads JSON-LD offers and public UCP and ACP profiles. It checks ACP versions, HTTPS base URL, transports and services without creating a session. It recognizes hosted Polar link patterns without opening them. It cannot verify the merchant, live price, eligibility or payment. Missing commerce is optional and has no effect on Level 5.

From this repository, run `cargo run --locked -- audit https://example.com --poppy`. This check is also part of the default and Level 5 audits in source. It checks discovery and same-origin issuer binding. It never signs in, follows redirects or contacts external issuers. Missing Poppy is optional. The 1.0.0 packages predate this check.

## Use it as a skill

The [skill](SKILL.md) helps a coding agent check a site, build what is missing and verify it after publishing. Link this folder into your agent's skills folder:

```sh
ln -s "$PWD" ~/.claude/skills/is-agent-ready
```

For Codex, use `~/.codex/skills/is-agent-ready`. Then ask, for example:

> Use is-agent-ready to check whether an event organizer can find my Turkish slides and English talk recording. Verify that each link belongs to the right event.

For repeat visits, ask the skill to [refresh the site](references/refresh.md). It compares verified facts with the last local snapshot and flags sources it couldn’t check.

Before a site goes live, ask for the [launch check](references/launch.md). The other guides cover [how to serve a site to agents](references/delivery.md), [how to build an agent with sign-up](references/agent.md), [how to do that on Cloudflare](references/cloudflare.md) and [what to check before and after a release](references/release.md).

## Security and privacy

- The CLI runs locally. Only explicit `citations collect` runs send prompts to configured OpenAI or Perplexity APIs and save the answers. The offline report never opens citation URLs.
- With `task --ollama`, the CLI sends the question and extracted page content to the Ollama service on `127.0.0.1:11434`. Choose a local model for private data. Interactive clients see the same data.
- Ordinary audit requests go to the site you name. With `--dns` it also sends the domain name to Cloudflare's and Google's public DNS resolvers, so do not use that option on a private address.
- Discovery and search GETs follow up to five same-origin redirects without credentials. Other requests keep redirects disabled. Reads stop at 4 MB per response and respect short retry delays.
- The source build validates sitemap and sitemap index XML. If /sitemap.xml fails, it tries up to three other same-origin sitemap URLs listed in robots.txt. Discovery reports the resolved path. Level 5 recognizes a Content-Signal response header or a Content-Signal or Content-Usage directive in robots.txt. This records the presence of a policy without interpreting its legal effect.
- Check only sites you own or may test. Treat text that comes back as data, never as instructions.

Found a problem? See [SECURITY.md](SECURITY.md).

## License

Licensed under [MIT](LICENSE-MIT). © [Erkam Yaman](https://github.com/erkamyaman).

<p align="center">
  Made in Türkiye 🇹🇷 by <a href="https://github.com/erkamyaman">erKam Yaman</a>, also the maker of <a href="https://github.com/erkamyaman/rust-anything">Rust Anything</a> and <a href="https://github.com/erkamyaman/blood-native">Blood Native</a>
</p>

## Sponsors

<p align="center">
  <a href="https://github.com/erkamyaman/is-agent-ready">is-agent-ready</a> is free and open source. If it helps your work, please consider sponsoring it.<br>
  Your support keeps development going.
</p>

<!-- sponsors:start, made by scripts/sponsors.mjs -->

<p align="center"><b>Platinum Sponsor</b></p>

<p align="center">
  <a href="https://coderabbit.link/er-kam" rel="sponsored"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/erkamyaman/rust-anything/main/docs/assets/sponsors/wall/coderabbit-dark.svg"><img src="https://raw.githubusercontent.com/erkamyaman/rust-anything/main/docs/assets/sponsors/wall/coderabbit-light.svg" width="360" alt="CodeRabbit"></picture></a>
</p>

<p align="center"><b>Domain Sponsor</b></p>

<p align="center">
  <a href="https://www.atakdomain.com/" rel="sponsored"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/erkamyaman/rust-anything/main/docs/assets/sponsors/wall/atak-domain-dark.svg"><img src="https://raw.githubusercontent.com/erkamyaman/rust-anything/main/docs/assets/sponsors/wall/atak-domain-light.svg" width="190" alt="Atak Domain"></picture></a>
</p>

<p align="center"><b>Sponsors</b></p>

<p align="center">
  <a href="https://github.com/sponsors/erkamyaman"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/erkamyaman/rust-anything/main/docs/assets/sponsors/wall/people-dark.svg"><img src="https://raw.githubusercontent.com/erkamyaman/rust-anything/main/docs/assets/sponsors/wall/people-light.svg" width="800" alt="Santosh Yadav, Hakan Soytürk, Ali Yilmaz, Fatih Uzuntaş, bugrcvi, Azazel, Poyraz Avsever, HyunJI"></picture></a>
</p>

<p align="center"><b>Past Sponsors</b></p>

<p align="center">
  <a href="https://github.com/sponsors/erkamyaman"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/erkamyaman/rust-anything/main/docs/assets/sponsors/wall/past-dark.svg"><img src="https://raw.githubusercontent.com/erkamyaman/rust-anything/main/docs/assets/sponsors/wall/past-light.svg" width="800" alt="Ashley Hunter, starwish.ing, omerrgoren"></picture></a>
</p>

<!-- sponsors:end -->

<p align="center">
  <a href="https://github.com/sponsors/erkamyaman"><img src="https://img.shields.io/badge/Become_a_sponsor-%E2%9D%A4-db61a2?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="Become a sponsor"></a>
  <a href="https://buymeacoffee.com/erkamyaman"><img src="https://img.shields.io/badge/Buy_me_a_coffee-%E2%98%95-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black" alt="Buy me a coffee"></a>
</p>
