# Fix and rescan a static site

Use this companion from the source checkout. It runs the Rust agent audit on
two local previews of the same static build. No deployment, account credentials,
Git writes, search ranking checks or active agent calls are involved.

## Quick start

Install stable Rust, Node.js 22.15 or newer and, for native previews, Nginx or Apache 2.4.
Run from the repository root on Linux or macOS.

```sh
cargo build --locked
npm ci --prefix fix
node fix https://example.org --root fix/example/public --out ./preview-cf --stack cloudflare --policy no-training
node fix https://example.org --root fix/example/public --out ./preview-apache --stack apache --policy no-training
node fix https://example.org --root fix/example/public --out ./preview-ng --stack nginx --policy no-training
```

Use the public origin and a directory containing **only public files** including
a prerendered index.html. Do not point at an application source tree. The whole
directory will be copied. Pick a fresh output directory outside it.

```sh
node fix https://example.org --root ../site/dist --out ../site-preview
```

- Detection checks for Wrangler configuration, nginx.conf, apache2.conf or httpd.conf in the asset directory,
  its parent and the working directory. Keep config files outside public assets.
  Without config hints, the tool sends one HEAD to the supplied origin, with
  redirects disabled. It reads Server and CF-Ray. A proxy can hide the origin.
  Use `--stack nginx` or `--stack cloudflare` when both apply or for offline use.
- The public site's code and server config are never executed. Previews use
  Miniflare/workerd or a separate loopback Nginx or Apache process with a generated
  configuration checked with -t. Apache defaults to apache2 with loadable
  modules in /usr/lib/apache2/modules. Override APACHE_MODULES if needed.
  Set APACHE_BIN, NGINX_BIN or IS_AGENT_READY to
  absolute executable paths if needed.
- Each preview runs the read-only Rust audit with the Level 5 content profile and commerce checks.
  Review report.json for full evidence, including outstanding service checks.
  Add `--path /about/ --path /docs/` to also check selected pages. Each one is listed
  before and after the changes under `selectedPages` in report.json, with its HTML
  status, Markdown response, `Vary` headers and alternate link. Without `--path`,
  only the homepage is checked.
  Use `--json` to also print it. A failed local run, a regression in the summary,
  or a blocking audit error or broken Markdown or HTML delivery produces a nonzero exit.
  An optional missing feature alone does not fail the command.
- Existing assets take priority. Missing files get a public guide, an indexed
  reading skill with a SHA-256 digest, a Markdown homepage, robots.txt and a
  sitemap. A static sitemap-index.xml takes priority over the minimal homepage
  sitemap. A new robots.txt allows crawling. The optional no-training preset
  also blocks GPTBot and ClaudeBot and declares search and AI input allowed,
  training disallowed. It never edits existing rules.
- A local OpenAPI description or agent card can supply an API catalog entry.
  Same-origin MCP and A2A cards can also supply agent resource entries.
  Check the referenced services separately. The tool never creates accounts,
  payment services, DNS records, live agents or fabricated service cards.

## Review the output

Only public/ contains deployable assets. Keep report.json private.
Check generated Markdown for hidden or outdated content. Regenerate from a
fresh site build when content changes. Negotiation currently covers / only.

For Cloudflare, review worker.mjs and wrangler.json as a standalone Workers
Static Assets example. Integrate the handler with any existing Worker and
retain the existing bindings and routes. For Nginx, inspect agent-ready.conf
and merge the locations into the static server using the generated public
root. Avoid duplicate locations and retain access restrictions, caching and
security headers. Nginx add_header directives can change header inheritance.
For Apache, see the [static preview guide](../references/static-preview.md).
These are reviewable bundles. They do not modify an existing proxy, SSR
application or running service.

Run `npm test --prefix fix` after building the Rust CLI. The tests use local
servers and require all three adapters. To verify a future deployment, run
`cargo run --locked -- audit https://example.org --level 5 --profile content --commerce`.
