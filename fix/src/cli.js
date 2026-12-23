#!/usr/bin/env node
import { parseArgs } from "node:util";
import { resolve, dirname, join, relative, isAbsolute } from "node:path";
import { existsSync, mkdirSync, writeFileSync, realpathSync, rmSync } from "node:fs";
import { stage, improve, configure } from "./build.js";
import { audit, preview } from "./runtime.js";

const usage = `node fix https://example.com --root public --out ./ready
  --stack cloudflare|nginx|apache    Override detection from project config or response headers
  --policy no-training        New robots.txt only. Deny GPTBot and ClaudeBot, allow search and AI input.
  --json                      Print detailed before and after results
  --path PATH                 Also check this page, repeatable, for example --path /about/ --path /guide.html`;

async function detect(url, root) {
  const dirs = [root, dirname(root), process.cwd()];
  const has = (names) => dirs.some((dir) => names.some((f) => existsSync(join(dir, f))));
  const found = [];
  if (has(["wrangler.json", "wrangler.jsonc", "wrangler.toml"])) found.push("cloudflare");
  if (has(["nginx.conf", "nginx/nginx.conf"])) found.push("nginx");
  if (has(["httpd.conf", "apache2.conf", "apache2/apache2.conf"])) found.push("apache");
  if (!found.length) {
    const { headers } = await fetch(url, {
      method: "HEAD",
      redirect: "manual",
      signal: AbortSignal.timeout(8000),
    });
    const server = headers.get("server") || "";
    if (headers.has("cf-ray") || /cloudflare/i.test(server)) found.push("cloudflare");
    if (/\bapache\b/i.test(server)) found.push("apache");
    if (/\bnginx\b/i.test(server)) found.push("nginx");
  }
  if (found.length !== 1)
    throw Error("Stack uncertain. Specify --stack nginx, --stack apache or --stack cloudflare.");
  return found[0];
}

function facts(report) {
  const page = report.pages[0],
    files = report.discovery;
  const valid = (p) => files[p].status === 200 && !files[p].warning && !files[p].error;
  return {
    "HTML fallback": page.htmlRestored,
    "Markdown negotiation": page.markdown && page.varies && page.htmlVaries && page.alternateMatches,
    "Discovery Link header": page.discoveryLink,
    "AI bot rules": files["/robots.txt"].aiBotRules === true,
    "Robots rules": valid("/robots.txt") && files["/robots.txt"].rules === true,
    Sitemap: valid("/sitemap.xml"),
    "Content policy": !!(page.policy || files["/robots.txt"].policy),
    "Agent guide": valid("/llms.txt"),
    "Published skill": files["/.well-known/agent-skills/index.json"].firstDigestMatches === true,
  };
}

function pageFacts(report, path) {
  const page = (report.pages || []).find((p) => p.path === path);
  if (!page) return null;
  return {
    htmlStatus: page.status?.[0] ?? null,
    markdown: page.markdown === true,
    varies: page.varies === true,
    htmlVaries: page.htmlVaries === true,
    alternateMatches: page.alternateMatches === true,
  };
}

async function main() {
  const { values: v, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      root: { type: "string" },
      out: { type: "string" },
      stack: { type: "string" },
      policy: { type: "string" },
      json: { type: "boolean" },
      path: { type: "string", multiple: true },
      help: { type: "boolean", short: "h" },
    },
  });
  if (v.help) return console.log(usage);
  if (positionals.length !== 1 || !v.root || !v.out) throw Error(usage);
  const url = new URL(positionals[0]);
  if (
    !/^[a-z0-9.\-\[\]:]+$/i.test(url.hostname) ||
    !["http:", "https:"].includes(url.protocol) ||
    url.href !== url.origin + "/"
  )
    throw Error("Use a bare HTTP(S) origin");
  if (v.policy && v.policy !== "no-training") throw Error("Unknown policy");
  const paths = [];
  for (const path of v.path || []) {
    if (!path.startsWith("/") || path.startsWith("//") || /\s/.test(path) || path.includes("#"))
      throw Error("Use a path on the same site starting with one /, such as --path /about/");
    if (path !== "/" && !paths.includes(path)) paths.push(path);
  }
  const root = realpathSync(v.root);
  const out = resolve(v.out);
  if (existsSync(out)) throw Error("Output already exists. Choose a fresh directory.");
  const rel = relative(root, realpathSync(dirname(out)));
  if (!isAbsolute(rel) && rel !== ".." && !rel.startsWith("../"))
    throw Error("Output must be outside public assets");
  const stack = v.stack || (await detect(url, root));
  if (!["nginx", "cloudflare", "apache"].includes(stack)) throw Error("Unknown stack");
  mkdirSync(out);
  try {
    stage(root, out);
  } catch (e) {
    // mkdirSync above created this directory, so it holds only the partial copy.
    rmSync(out, { recursive: true, force: true });
    throw e;
  }
  const inspect = paths.length ? (local, origin) => audit(local, origin, paths) : undefined;
  const before = await preview(out, stack, false, url.origin, inspect);
  const added = improve(out, url.origin, v.policy);
  configure(out, stack, url.origin);
  const after = await preview(out, stack, true, url.origin, inspect);
  const initial = facts(before),
    final = facts(after);
  const changes = Object.keys(initial).map((name) => ({
    name,
    before: initial[name],
    after: final[name],
  }));
  const result = {
    stack,
    origin: url.origin,
    scope: "local static preview",
    added,
    changes,
    before,
    after,
  };
  if (paths.length) {
    result.selectedPages = paths.map((path) => ({
      path,
      before: pageFacts(before, path),
      after: pageFacts(after, path),
    }));
  }
  const output = JSON.stringify(result, null, 2);
  writeFileSync(join(out, "report.json"), output + "\n");
  if (v.json) console.log(output);
  else {
    console.log(stack + " · local static preview of " + url.origin);
    for (const c of changes)
      console.log(
        (c.before ? "pass" : "gap ") + " → " + (c.after ? "pass" : "gap ") + "  " + c.name,
      );
    console.log(
      after.hasErrors ? "Audit errors remain. Review report.json." : after.level.met
        ? "Level 5 content checks passed."
        : "Remaining Level 5 content checks: " +
            after.level.needs
              .filter((n) => !n.ok)
              .map((n) => n.name)
              .join(", "),
    );
    for (const page of result.selectedPages || []) {
      const show = (f) =>
        f === null
          ? "not reported"
          : "HTML " + f.htmlStatus + ", Markdown " + (f.markdown ? "yes" : "no") +
            ", Vary " + (f.varies && f.htmlVaries ? "yes" : "no") +
            ", alternate " + (f.alternateMatches ? "matches" : "missing");
      console.log("Page " + page.path + ": " + show(page.before) + " → " + show(page.after));
    }
    console.log("Review " + join(out, "report.json") + ". No deployment performed.");
  }
  if (
    after.hasErrors ||
    changes.some((c) => c.before && !c.after) ||
    !final["Markdown negotiation"] ||
    !final["HTML fallback"]
  )
    process.exitCode = 1;
}
main().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
