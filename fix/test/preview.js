import { createHash } from "node:crypto";
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  mkdtempSync,
  writeFileSync,
  readFileSync,
  rmSync,
  cpSync,
  symlinkSync,
  existsSync,
  mkdirSync,
} from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { audit, preview } from "../src/runtime.js";
import { configure, improve, stage } from "../src/build.js";

const exec = promisify(execFile);
function temp(t) {
  const dir = mkdtempSync(join(tmpdir(), "ready-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function site(t, handler) {
  const server = createServer(handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  return "http://127.0.0.1:" + server.address().port;
}

for (const stack of ["nginx", "cloudflare", "apache"]) {
  test(stack + " autodetection, build and real rescan", async (t) => {
    const dir = temp(t);
    cpSync("example/public", join(dir, "public"), { recursive: true });
    writeFileSync(
      join(dir, "public", "openapi.json"),
      JSON.stringify({ openapi: "3.1.0", info: { title: "API" }, paths: { "/info": { get: {} } } }),
    );
    writeFileSync(
      join(
        dir,
        stack === "apache" ? "httpd.conf" : stack === "nginx" ? "nginx.conf" : "wrangler.toml",
      ),
      "",
    );
    const args = [
      "src/cli.js",
      "https://example.org",
      "--root",
      join(dir, "public"),
      "--out",
      join(dir, "bundle"),
      "--policy",
      "no-training",
      "--json",
    ];
    const { stdout } = await exec(process.execPath, args);
    const result = JSON.parse(stdout);
    assert.equal(result.stack, stack);
    assert.equal(
      result.after.discovery["/.well-known/api-catalog"].type,
      "application/linkset+json",
    );
    assert.ok(result.changes.every((c) => c.after));
    assert.equal(result.before.pages[0].markdown, false);
    assert.equal(result.after.pages[0].alternateMatches, true);
    assert.equal(result.after.pages[0].htmlRestored, true);
    assert.equal(result.after.level.profile, "content");
    assert.equal(result.before.level.met, false);
    assert.equal(result.after.level.met, true);
    assert.equal(result.after.ok, true);
    if (stack !== "cloudflare") assert.ok(result.after.pages[0].infrastructure.includes(stack));
    assert.equal(existsSync(join(dir, "public", "llms.txt")), false);
    await assert.rejects(exec(process.execPath, args), /already exists/);
  });
}

test("preserve existing policies, refuse symlinks", (t) => {
  const dir = temp(t);
  stage("example/public", dir);
  const path = join(dir, "public", "robots.txt");
  const text = "User-agent: *\nDisallow: /private/\n";
  writeFileSync(path, text);
  improve(dir, "https://example.org", "no-training");
  assert.equal(readFileSync(path, "utf8"), text);
  assert.deepEqual(improve(dir, "https://example.org"), []);
  symlinkSync(path, join(dir, "public", "secret"));
  assert.throws(() => stage(join(dir, "public"), temp(t)), /symlink/);
});

test("a rejected build leaves no output and keeps existing directories", async (t) => {
  const dir = temp(t);
  const root = join(dir, "public"),
    out = join(dir, "preview");
  cpSync("example/public", root, { recursive: true });
  writeFileSync(join(root, ".env"), "");
  const args = ["src/cli.js", "https://example.org", "--root", root, "--out", out, "--stack", "nginx"];
  for (let run = 0; run < 2; run++) {
    await assert.rejects(exec(process.execPath, args), /Expected public assets only/);
    assert.equal(existsSync(out), false);
  }
  assert.equal(existsSync(join(root, ".env")), true);
  mkdirSync(out);
  writeFileSync(join(out, "mine.txt"), "keep");
  await assert.rejects(exec(process.execPath, args), /already exists/);
  assert.equal(readFileSync(join(out, "mine.txt"), "utf8"), "keep");
});

for (const mode of ["redirect", "fallback", "loop", "offsite"]) {
  test("issue #4 " + mode, async (t) => {
    let foreign = 0,
      redirects = 0;
    const other = await site(t, (_, res) => {
      foreign++;
      res.end();
    });
    const marker = mode === "redirect" ? "Content-Usage" : "Content-Signal";
    const base = await site(t, (req, res) => {
      switch (req.url) {
        case "/":
          res.setHeader("Server", "nginx");
          res.setHeader("Content-Type", "text/html");
          return res.end("<html>Home</html>");
        case "/robots.txt":
          return res.end(
            "User-agent: *\n" +
              marker +
              ": search=yes, ai-train=no\n" +
              (mode === "fallback" ? "Sitemap: " + base + "/maps/index.xml" : ""),
          );
        case "/sitemap.xml":
          redirects++;
          if (mode === "fallback") return res.end("<html>SPA</html>");
          res.writeHead(301, {
            Location: mode === "offsite" ? other : mode === "loop" ? "/sitemap.xml" : "maps/start",
          });
          return res.end();
        case "/maps/start":
          res.writeHead(308, { Location: "index.xml" });
          return res.end();
        case "/maps/index.xml":
          return res.end(
            "<sitemapindex><sitemap><loc>https://example.org/map.xml</loc></sitemap></sitemapindex>",
          );
        default:
          res.writeHead(404);
          res.end();
      }
    });
    const data = await audit(base);
    assert.deepEqual(data.pages[0].infrastructure, ["nginx"]);
    assert.equal(data.discovery["/robots.txt"].policySource, marker.toLowerCase());
    const need = (name) => data.level.needs.find((n) => n.name === name).ok;
    assert.equal(need("Content use policy"), true);
    const valid = ["redirect", "fallback"].includes(mode);
    assert.equal(need("Sitemap"), valid);
    if (valid) assert.equal(data.discovery["/sitemap.xml"].resolvedPath, "/maps/index.xml");
    const map = data.discovery["/sitemap.xml"];
    if (mode === "redirect") assert.deepEqual(map.redirectChain, ["/maps/start", "/maps/index.xml"]);
    if (mode === "fallback") {
      assert.equal(map.original.warning, "HTML fallback");
      assert.equal(map.declared[0].result.status, 200);
    }
    if (!valid) assert.ok(map.notFollowed);
    if (mode === "loop") assert.equal(redirects, 6);
    assert.equal(foreign, 0);
  });
}

test("reuse an Astro index and describe only existing same-origin services", (t) => {
  const dir = temp(t);
  stage("example/public", dir);
  const file = (p) => join(dir, "public", p);
  const xml =
    "<sitemapindex><sitemap><loc>https://example.org/0.xml</loc></sitemap></sitemapindex>";
  writeFileSync(file("sitemap-index.xml"), xml);
  writeFileSync(
    file("openapi.json"),
    JSON.stringify({ openapi: "3.1.0", info: { title: "API" }, paths: { "/status": { get: {} } } }),
  );
  improve(dir, "https://example.org");
  assert.equal(readFileSync(file("sitemap.xml"), "utf8"), xml);
  const catalog = JSON.parse(readFileSync(file(".well-known/api-catalog")));
  assert.equal(catalog.linkset[0]["service-desc"][0].href, "https://example.org/openapi.json");
  assert.equal(existsSync(file(".well-known/ai-catalog.json")), false);
  assert.doesNotMatch(readFileSync(file("robots.txt"), "utf8"), /Content-Signal/);
});

test("ambiguous HTTP hints stop before writing anything", async (t) => {
  const directory = temp(t);
  const origin = await site(t, (req, res) => {
    res.setHeader("cf-ray", "example");
    res.setHeader("server", "nginx");
    res.end();
  });
  const out = join(directory, "result");
  await assert.rejects(
    exec(process.execPath, ["src/cli.js", origin, "--root", "example/public", "--out", out]),
    /Stack uncertain/,
  );
  assert.equal(existsSync(out), false);
});

for (const stack of ["nginx", "apache", "cloudflare"]) {
  test(stack + " respects weights, ties and exclusions", async (t) => {
    const dir = temp(t);
    const origin = "https://example.org";
    stage("example/public", dir);
    improve(dir, origin);
    configure(dir, stack, origin);
    await preview(dir, stack, true, origin, async (url) => {
      for (const [accept, type] of [
        ["text/html,text/markdown", "html"],
        ["text/*;q=0.9,text/markdown;q=0.8", "html"],
        ["*/*;q=0.3,text/markdown;q=0.8", "markdown"],
        ["*/*,text/*;q=0.2,text/markdown;q=0.3", "markdown"],
        ["text/*,text/markdown;q=0", "html"],
        ["text/*", "html"],
        ['text/html;q=0.5,application/example;foo="x,text/markdown;y=z",text/markdown;q=0', "html"],
        ['text/markdown;foo="a;q=0,b";q=0.9,text/html;q=0.8', "markdown"],
        ['text/markdown;foo="a\\",b";q=0,text/html', "html"],
        ["text/*;q=0.8,text/*;q=0.5,text/markdown;q=0.6", "html"],
        ["text/html,text/html;q=0.2,text/markdown;q=0.6", "html"],
        ["text/markdown; charset=utf-8; q=0", "html"],
        ["text/markdown;q=0.5,text/html;q=0.9", "html"],
        ["text/markdown;q=0.5,text/html;q=0.50", "html"],
        ["text/html,text/markdown;q=0.1", "html"],
        ["text/html;q=0.12,text/markdown;q=0.121", "markdown"],
        ["text/markdown;q=0.8,text/html;q=0.7", "markdown"],
      ]) {
        const r = await fetch(url, { headers: { accept } });
        await r.text();
        assert.equal(r.headers.get("content-type").split(";")[0], "text/" + type, accept);
      }
    });
  });
}

test("public skill URLs stay local and audit errors fail the preview", async (t) => {
  const dir = temp(t);
  const origin = "https://example.org";
  stage("example/public", dir);
  improve(dir, origin, "no-training");
  const index = join(dir, "public/.well-known/agent-skills/index.json");
  const data = JSON.parse(readFileSync(index));
  data.skills[0].url = origin + data.skills[0].url;
  writeFileSync(index, JSON.stringify(data));
  const page = join(dir, "public/index.html");
  writeFileSync(page, readFileSync(page, "utf8") + '<script type="application/ld+json">{</script>');
  const out = join(dir, "bundle");
  await assert.rejects(exec(process.execPath, [
    "src/cli.js", origin, "--root", join(dir, "public"), "--out", out, "--stack", "nginx",
  ]), (e) => e.code === 1 && e.stdout.includes("Audit errors remain"));
  const { before, after } = JSON.parse(readFileSync(join(out, "report.json")));
  for (const report of [before, after])
    assert.equal(report.discovery["/.well-known/agent-skills/index.json"].firstDigestMatches, true);
  assert.equal(after.level.met, true);
  assert.equal(after.hasErrors, true);
});

test("verify redirected skills and retain malformed OAuth errors", async (t) => {
  let metadata = "{";
  const content = "Read the public site.";
  const digest = "sha256:" + createHash("sha256").update(content).digest("hex");
  const url = "/.well-known/agent-skills/sample/SKILL.md";
  const base = await site(t, (req, res) => {
    switch (req.url) {
      case "/":
        res.setHeader("Content-Type", "text/html");
        return res.end("<html>Home</html>");
      case "/.well-known/agent-skills/index.json":
        return res.end(JSON.stringify({ skills: [{ url, digest }] }));
      case url:
        res.writeHead(302, { Location: "read.md" });
        return res.end();
      case "/.well-known/agent-skills/sample/read.md":
        return res.end(content);
      case "/.well-known/oauth-authorization-server":
        res.setHeader("Content-Type", "application/json");
        return res.end(metadata);
      default:
        res.writeHead(404);
        res.end();
    }
  });
  const report = await audit(base);
  assert.equal(report.discovery["/.well-known/agent-skills/index.json"].firstDigestMatches, true);
  assert.match(report.auth.error, /invalid JSON/);
  metadata = "[]";
  assert.match((await audit(base)).auth.error, /expected a JSON object/);
  assert.equal(report.hasErrors, true);
});

test("--path checks selected pages before and after, and no --path keeps the homepage only", async (t) => {
  const dir = temp(t);
  cpSync("example/public", join(dir, "public"), { recursive: true });
  const base = ["src/cli.js", "https://example.org", "--root", join(dir, "public"), "--stack", "nginx", "--json"];
  const plain = JSON.parse((await exec(process.execPath, [...base, "--out", join(dir, "plain")])).stdout);
  assert.equal("selectedPages" in plain, false);
  assert.deepEqual(
    plain.after.pages.map((p) => p.path),
    ["/"],
  );

  const { stdout } = await exec(process.execPath, [
    ...base,
    "--out",
    join(dir, "paths"),
    "--path",
    "/guide.html",
    "--path",
    "/missing/",
    "--path",
    "/guide.html",
    "--path",
    "/",
  ]);
  const result = JSON.parse(stdout);
  assert.deepEqual(
    result.after.pages.map((p) => p.path),
    ["/", "/guide.html", "/missing/"],
  );
  assert.deepEqual(
    result.selectedPages.map((p) => p.path),
    ["/guide.html", "/missing/"],
  );
  const guide = result.selectedPages[0];
  assert.equal(guide.before.htmlStatus, 200);
  assert.equal(guide.after.htmlStatus, 200);
  for (const side of [guide.before, guide.after])
    for (const key of ["markdown", "varies", "htmlVaries", "alternateMatches"])
      assert.equal(typeof side[key], "boolean", key);
  assert.equal(result.selectedPages[1].after.htmlStatus, 404);
  assert.deepEqual(JSON.parse(readFileSync(join(dir, "paths", "report.json"), "utf8")).selectedPages, result.selectedPages);
  assert.equal(result.after.pages[0].alternateMatches, true);
});

test("--path rejects values that are not paths on the same site", async (t) => {
  const dir = temp(t);
  for (const bad of ["about/", "//example.net/", "/a b", "/x#y"]) {
    const out = join(dir, "bad");
    await assert.rejects(
      exec(process.execPath, [
        "src/cli.js",
        "https://example.org",
        "--root",
        "example/public",
        "--out",
        out,
        "--stack",
        "nginx",
        "--path",
        bad,
      ]),
      /starting with one \//,
      bad,
    );
    assert.equal(existsSync(out), false);
  }
});
