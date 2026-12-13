import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { onRequest } from "../functions/lantern/[[path]].ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");

function readWebFile(relPath) {
  return fs.readFileSync(path.join(WEB_ROOT, relPath), "utf8");
}

function walkFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name.startsWith(".")) {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

function resolveRouteToFile(urlPath) {
  const clean = urlPath.replace(/\/+$/, "") || "/";
  if (clean === "/") {
    return path.join(WEB_ROOT, "index.html");
  }
  const direct = path.join(WEB_ROOT, clean.slice(1));
  if (fs.existsSync(direct) && fs.statSync(direct).isFile()) {
    return direct;
  }
  return path.join(WEB_ROOT, clean.slice(1), "index.html");
}

test("lantern proxy routes ingestion requests to us.i.posthog.com and strips sensitive request/response headers", async () => {
  let capturedUrl = null;
  let capturedInit = null;

  const mockFetch = async (url, init) => {
    capturedUrl = url;
    capturedInit = init;
    return new Response(JSON.stringify({ status: 1 }), {
      status: 200,
      headers: {
        "content-type": "application/json",
        "set-cookie": "ph_session=leaked; Path=/; HttpOnly",
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
      },
    });
  };

  const req = new Request("https://agent-access.dev/lantern/e/?ip=1&_=1700000000", {
    method: "POST",
    headers: {
      origin: "https://agent-access.dev",
      "content-type": "application/json",
      cookie: "session=secret-cookie",
      authorization: "Bearer secret-token",
      "proxy-authorization": "Basic secret",
      "cf-connecting-ip": "203.0.113.10",
      "x-forwarded-for": "203.0.113.10",
      "x-real-ip": "203.0.113.10",
      "x-custom": "keep-me",
    },
    body: JSON.stringify({ event: "pageview" }),
  });

  const resp = await onRequest({ request: req, params: { path: ["e", ""] }, fetchImpl: mockFetch });

  assert.equal(resp.status, 200);
  assert.equal(capturedUrl, "https://us.i.posthog.com/e/?ip=1&_=1700000000");
  assert.equal(capturedInit.method, "POST");
  assert.equal(capturedInit.redirect, "manual");
  assert.equal(capturedInit.headers.get("host"), "us.i.posthog.com");
  assert.equal(capturedInit.headers.get("cookie"), null);
  assert.equal(capturedInit.headers.get("authorization"), null);
  assert.equal(capturedInit.headers.get("proxy-authorization"), null);
  assert.equal(capturedInit.headers.get("cf-connecting-ip"), null);
  assert.equal(capturedInit.headers.get("x-forwarded-for"), null);
  assert.equal(capturedInit.headers.get("x-real-ip"), null);
  assert.equal(capturedInit.headers.get("x-custom"), "keep-me");
  assert.equal(resp.headers.get("set-cookie"), null);
  assert.equal(resp.headers.get("access-control-allow-origin"), null);
  assert.equal(resp.headers.get("access-control-allow-credentials"), null);
  assert.equal(resp.headers.get("content-type"), "application/json");

  const forwardedBody = await new Response(capturedInit.body).text();
  assert.equal(forwardedBody, JSON.stringify({ event: "pageview" }));
});

test("lantern proxy routes /lantern/static/* and /lantern/array/* to us-assets.i.posthog.com", async () => {
  for (const [pathname, paramsPath, expectedPath] of [
    ["/lantern/static/array.js?v=1", ["static", "array.js"], "/static/array.js?v=1"],
    ["/lantern/static", ["static"], "/static"],
    ["/lantern/array/phc_demo/config.js", ["array", "phc_demo", "config.js"], "/array/phc_demo/config.js"],
    ["/lantern/array", ["array"], "/array"],
  ]) {
    let capturedUrl = null;
    let capturedInit = null;

    const mockFetch = async (url, init) => {
      capturedUrl = url;
      capturedInit = init;
      return new Response("console.log('ok');", {
        status: 200,
        headers: {
          "content-type": "application/javascript",
          "set-cookie": "asset_cookie=1",
          "access-control-allow-origin": "*",
        },
      });
    };

    const req = new Request(`https://agent-access.dev${pathname}`, {
      method: "GET",
      headers: {
        cookie: "leaked=1",
        authorization: "Basic abc",
        "cf-connecting-ip": "198.51.100.2",
        "x-forwarded-for": "198.51.100.2",
        "x-real-ip": "198.51.100.2",
      },
    });

    const resp = await onRequest({
      request: req,
      params: { path: paramsPath },
      fetchImpl: mockFetch,
    });

    assert.equal(resp.status, 200);
    assert.equal(capturedUrl, `https://us-assets.i.posthog.com${expectedPath}`);
    assert.equal(capturedInit.method, "GET");
    assert.equal(capturedInit.headers.get("host"), "us-assets.i.posthog.com");
    assert.equal(capturedInit.headers.get("cookie"), null);
    assert.equal(capturedInit.headers.get("authorization"), null);
    assert.equal(capturedInit.headers.get("cf-connecting-ip"), null);
    assert.equal(capturedInit.headers.get("x-forwarded-for"), null);
    assert.equal(capturedInit.headers.get("x-real-ip"), null);
    assert.equal(capturedInit.body, undefined);
    assert.equal(resp.headers.get("set-cookie"), null);
    assert.equal(resp.headers.get("access-control-allow-origin"), null);
  }
});

test("lantern proxy passes upstream redirects through manually without leaking set-cookie", async () => {
  let capturedInit = null;

  const mockFetch = async (_url, init) => {
    capturedInit = init;
    return new Response(null, {
      status: 302,
      headers: {
        location: "https://us.i.posthog.com/redirected",
        "set-cookie": "redir=1",
        "access-control-allow-origin": "*",
      },
    });
  };

  const resp = await onRequest({
    request: new Request("https://agent-access.dev/lantern/decide/?v=3", { method: "POST", body: "{}" }),
    params: { path: ["decide", ""] },
    fetchImpl: mockFetch,
  });

  assert.equal(capturedInit.redirect, "manual");
  assert.equal(resp.status, 302);
  assert.equal(resp.headers.get("location"), "https://us.i.posthog.com/redirected");
  assert.equal(resp.headers.get("set-cookie"), null);
  assert.equal(resp.headers.get("access-control-allow-origin"), null);
});

test("lantern proxy does not enforce custom cross-origin CORS 403 rejections", async () => {
  let called = false;
  const mockFetch = async () => {
    called = true;
    return new Response(null, {
      status: 204,
      headers: {
        "access-control-allow-origin": "*",
        "set-cookie": "opt=1",
      },
    });
  };

  const resp = await onRequest({
    request: new Request("https://agent-access.dev/lantern/e/", {
      method: "OPTIONS",
      headers: { origin: "https://agent-access.dev" },
    }),
    fetchImpl: mockFetch,
  });

  assert.equal(called, true);
  assert.equal(resp.status, 204);
  assert.equal(resp.headers.get("access-control-allow-origin"), null);
  assert.equal(resp.headers.get("set-cookie"), null);
});

test("lantern proxy rejects path traversal, dot segments, and scheme bypasses with 400", async () => {
  let called = false;
  const mockFetch = async () => {
    called = true;
    return new Response("should not happen", { status: 500 });
  };

  const badUrls = [
    "https://agent-access.dev/lantern/../secret",
    "https://agent-access.dev/lantern/%2e%2e/secret",
    "https://agent-access.dev/lantern/a%2F..%2Fb",
    "https://agent-access.dev/lantern/a%2F.%2Fb",
    "https://agent-access.dev/lantern/static/../../etc/passwd",
    "https://agent-access.dev/lantern//evil.com/collect",
    "https://agent-access.dev/lantern/https://evil.com/collect",
    "https://agent-access.dev/lantern/https:/evil.com/collect",
    "https://agent-access.dev/lantern/foo%5cbar",
  ];

  for (const url of badUrls) {
    const resp = await onRequest({
      request: new Request(url, { method: "GET" }),
      fetchImpl: mockFetch,
    });
    assert.equal(resp.status, 400, `Expected 400 for ${url}`);
  }

  for (const rawUrl of [
    "https://agent-access.dev/lantern/./secret",
    "https://agent-access.dev/lantern/%2e/secret",
  ]) {
    const resp = await onRequest({
      request: { url: rawUrl, method: "GET", headers: new Headers() },
      fetchImpl: mockFetch,
    });
    assert.equal(resp.status, 400, `Expected 400 for raw ${rawUrl}`);
  }

  for (const badParams of [[".", "secret"], ["..", "secret"], ["a%2F..%2Fb"], ["a%2F.%2Fb"]]) {
    const resp = await onRequest({
      request: new Request("https://agent-access.dev/lantern/secret", { method: "GET" }),
      params: { path: badParams },
      fetchImpl: mockFetch,
    });
    assert.equal(resp.status, 400, `Expected 400 for params ${JSON.stringify(badParams)}`);
  }
  assert.equal(called, false);
});

test("robots.txt and sitemap.xml are valid and reference expected URLs", () => {
  const robots = readWebFile("robots.txt");
  assert.match(robots, /User-agent:\s*\*/);
  assert.match(robots, /Allow:\s*\//);
  assert.match(robots, /Sitemap:\s*https:\/\/agent-access\.dev\/sitemap\.xml/);

  const sitemap = readWebFile("sitemap.xml");
  for (const route of ["/", "/docs", "/privacy", "/terms"]) {
    assert.equal(
      sitemap.includes(`<loc>https://agent-access.dev${route}</loc>`),
      fs.existsSync(resolveRouteToFile(route)),
      `sitemap.xml should list ${route} only when the page is published`,
    );
  }
});

test("lantern.js has valid syntax, memory-only PostHog config, and no-ops when key is empty", () => {
  const code = readWebFile("lantern.js");
  assert.doesNotThrow(() => new vm.Script(code, { filename: "lantern.js" }));
  assert.match(code, /\bconst POSTHOG_KEY = "(?:|phc_[A-Za-z0-9]{10,})";/);
  assert.ok(!code.includes('meta[name="posthog-key"]'));
  assert.ok(code.includes('"/lantern/static/array.js"'));
  assert.ok(code.includes('api_host: "/lantern"'));
  assert.ok(code.includes('ui_host: "https://us.posthog.com"'));
  assert.ok(code.includes('persistence: "memory"'));
  assert.ok(code.includes("autocapture: false"));
  assert.ok(code.includes("capture_pageview: true"));
  assert.ok(code.includes("disable_session_recording: true"));

  const runWithOverride = (overrideKey) => {
    const appended = [];
    const initCalls = [];
    const windowObj = {};
    if (overrideKey !== undefined) {
      windowObj.__AGENT_ACCESS_POSTHOG_KEY__ = overrideKey;
    }
    const context = {
      window: windowObj,
      document: {
        createElement: (tag) => ({ tagName: tag.toUpperCase() }),
        head: {
          appendChild: (el) => {
            appended.push(el);
            if (typeof el.onload === "function") {
              windowObj.posthog = {
                init: (key, opts) => initCalls.push({ key, opts }),
              };
              el.onload();
            }
          },
        },
      },
    };
    vm.runInNewContext(code, context);
    return { appended, initCalls };
  };

  const emptyResult = runWithOverride("");
  assert.equal(emptyResult.appended.length, 0);
  assert.equal(emptyResult.initCalls.length, 0);

  const keyMatch = code.match(/\bconst POSTHOG_KEY = "([^"]*)";/);
  if (keyMatch && keyMatch[1] === "") {
    const defaultResult = runWithOverride(undefined);
    assert.equal(defaultResult.appended.length, 0);
    assert.equal(defaultResult.initCalls.length, 0);
  }

  const activeResult = runWithOverride("test_key_placeholder");
  assert.equal(activeResult.appended.length, 1);
  assert.equal(activeResult.appended[0].src, "/lantern/static/array.js");
  assert.equal(activeResult.appended[0].async, true);
  assert.equal(activeResult.initCalls.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(activeResult.initCalls[0])), {
    key: "test_key_placeholder",
    opts: {
      api_host: "/lantern",
      ui_host: "https://us.posthog.com",
      persistence: "memory",
      autocapture: false,
      capture_pageview: true,
      disable_session_recording: true,
    },
  });
});

test("static HTML pages have valid structure, zero external CDNs, lantern wiring, and resolvable internal links", () => {
  const css = readWebFile("styles.css");
  assert.ok(css.includes("@media (prefers-color-scheme: dark)"));
  assert.ok(!/https?:\/\//i.test(css), "styles.css must not reference external URLs");
  for (const [, asset] of css.matchAll(/url\(["']?([^)"']+)["']?\)/g)) {
    assert.ok(fs.existsSync(resolveRouteToFile(asset)), `Missing stylesheet asset ${asset}`);
  }

  const requiredHtml = ["index.html", "docs/index.html", "404.html"];
  const optionalLegalHtml = ["privacy/index.html", "terms/index.html"];
  const pagesToCheck = [...requiredHtml];

  for (const rel of optionalLegalHtml) {
    if (fs.existsSync(path.join(WEB_ROOT, rel))) {
      pagesToCheck.push(rel);
      const route = "/" + path.dirname(rel);
      assert.ok(readWebFile("index.html").includes(`href="${route}"`), `Homepage missing ${route}`);
    } else if (process.env.REQUIRE_LEGAL_PAGES === "1") {
      assert.fail(`REQUIRE_LEGAL_PAGES=1 is set, but web/${rel} is missing`);
    } else {
      console.log(`Note: ${rel} is not present on disk yet (authored separately); skipping file check.`);
    }
  }

  for (const rel of pagesToCheck) {
    const html = readWebFile(rel);
    assert.match(html, /<title>[^<]+<\/title>/i, `${rel} missing <title>`);
    assert.match(html, /<main\b/i, `${rel} missing <main>`);
    assert.match(html, /<h1\b/i, `${rel} missing <h1>`);
    assert.ok(html.includes('href="/styles.css"'), `${rel} missing /styles.css link`);
    assert.ok(
      !html.includes('name="posthog-key"'),
      `${rel} must not contain posthog-key meta tag`,
    );
    assert.ok(
      html.includes('<script src="/lantern.js" defer></script>'),
      `${rel} missing /lantern.js script tag`,
    );

    // Zero external CDN scripts, stylesheets, or images
    const externalAssetMatches = html.matchAll(
      /<(?:script|img)\b[^>]*\bsrc=["'](https?:\/\/[^"']+)["']|<link\b[^>]*\bhref=["'](https?:\/\/[^"']+)["']/gi,
    );
    for (const match of externalAssetMatches) {
      const externalUrl = match[1] || match[2];
      assert.fail(`${rel} includes external asset/CDN URL: ${externalUrl}`);
    }

    for (const [, srcset] of html.matchAll(/\bsrcset=["']([^"']+)["']/gi)) {
      for (const candidate of srcset.split(",")) {
        const [asset] = candidate.trim().split(/\s+/);
        assert.ok(fs.existsSync(resolveRouteToFile(asset)), `${rel} missing local image ${asset}`);
      }
    }

    // Verify internal href/src links
    const attrMatches = html.matchAll(/\b(?:href|src)=["']([^"']+)["']/gi);
    for (const match of attrMatches) {
      const target = match[1];
      if (
        target.startsWith("http://") ||
        target.startsWith("https://") ||
        target.startsWith("mailto:")
      ) {
        continue;
      }

      if (target.startsWith("#")) {
        const fragId = target.slice(1);
        assert.ok(
          html.includes(`id="${fragId}"`),
          `${rel} broken same-page anchor #${fragId}`,
        );
        continue;
      }

      const [pathname, frag] = target.split("#");
      const targetFile = resolveRouteToFile(pathname);
      assert.ok(
        fs.existsSync(targetFile),
        `${rel} internal link ${target} does not resolve to ${targetFile}`,
      );

      if (frag && targetFile.endsWith(".html")) {
        const targetHtml = fs.readFileSync(targetFile, "utf8");
        assert.ok(
          targetHtml.includes(`id="${frag}"`),
          `${rel} link ${target} missing anchor id="${frag}" in ${targetFile}`,
        );
      }
    }
  }
});

test("landing page, 404 page, and docs include required product and CLI content", () => {
  const indexHtml = readWebFile("index.html");
  const normalizedIndex = indexHtml.replace(/\s+/g, " ");
  for (const snippet of [
    "Apple silicon Mac",
    "brew install --cask conn-castle/tap/agent-access",
    "agent-access init",
    'href="/docs#install"',
    "$12/year",
    "($1/month)",
    "14-day free trial",
    "PolyForm Perimeter License 1.0.1",
    "iCloud Keychain",
    "HKDF",
    'href="/docs"',
    "end-to-end encrypted",
  ]) {
    assert.ok(normalizedIndex.includes(snippet), `index.html missing required content: ${snippet}`);
  }
  assert.ok(
    !normalizedIndex.includes("macOS Apple Silicon &amp; Linux"),
    "index.html must not claim Homebrew Cask supports Linux",
  );

  const notFoundHtml = readWebFile("404.html");
  assert.ok(notFoundHtml.includes("Page Not Found"), "404.html missing Page Not Found heading");
  assert.ok(notFoundHtml.includes('href="/"'), "404.html missing link to /");
  assert.ok(notFoundHtml.includes('href="/docs"'), "404.html missing link to /docs");

  const docsHtml = readWebFile("docs/index.html");
  const normalizedDocs = docsHtml.replace(/\s+/g, " ");
  for (const snippet of [
    "https://relay.agent-access.dev",
    "darwin/arm64",
    "brew install --cask conn-castle/tap/agent-access",
    "https://github.com/conn-castle/agent-access/releases/latest",
    "checksums.txt",
    "sha256sum -c checksums.txt --ignore-missing",
    "/usr/local/bin",
    "host display name is sent as plaintext metadata",
    "Examples use each CLI's native login command.",
    "agent-access init",
    "agent-access request",
    "agent-access wait",
    "agent-access cancel",
    "gh auth login --web --hostname github.com",
    "aws sso login",
    "codex login",
    "codex mcp login atlassian",
    "codex mcp login figma",
    "claude auth login",
    "grok login",
    "agy login",
    "tvly login",
    "muse login",
    "muse mcp login my-server",
  ]) {
    assert.ok(normalizedDocs.includes(snippet), `docs/index.html missing required content: ${snippet}`);
  }

  assert.ok(
    !docsHtml.includes("codex mcp login figma --no-browser"),
    "docs/index.html must not pass --no-browser to codex mcp login figma",
  );
  assert.ok(
    !docsHtml.includes("muse mcp login my-server --headless") &&
      !docsHtml.includes("muse mcp login &lt;server&gt; --headless"),
    "docs/index.html must not pass --headless to muse mcp login",
  );
  assert.ok(
    !docsHtml.includes("verified directly against its installed"),
    "docs/index.html must not include stale --help verification claim",
  );
});

test("web/ satisfies public-repo hygiene rules", () => {
  const files = walkFiles(WEB_ROOT);
  const allowedEmailDomains = new Set(["agent-access.dev", "example.com"]);
  const forbiddenPatterns = [
    { name: "macOS user path", regex: /\/Users\/[A-Za-z0-9._-]+/ },
    { name: "Linux home path", regex: /\/home\/[A-Za-z0-9._-]+/ },
    { name: "Windows user path", regex: /C:\\Users\\[A-Za-z0-9._-]+/i },
    { name: "PostHog project token", regex: /\bphc_[A-Za-z0-9]{10,}/ },
    { name: "GitHub token", regex: /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{10,}/ },
    { name: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
    { name: "AWS account ARN", regex: /arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:/ },
    { name: "Private key block", regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  ];

  for (const file of files) {
    const content = fs.readFileSync(file, "utf8");
    const rel = path.relative(WEB_ROOT, file);

    for (const rule of forbiddenPatterns) {
      if (rule.name === "PostHog project token" && rel === "lantern.js") {
        continue;
      }
      assert.ok(
        !rule.regex.test(content),
        `Hygiene check failed (${rule.name}) in web/${rel}`,
      );
    }

    const emailMatches = content.matchAll(/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g);
    for (const m of emailMatches) {
      const domain = m[1].toLowerCase();
      assert.ok(
        allowedEmailDomains.has(domain),
        `Hygiene check found disallowed email domain (${m[0]}) in web/${rel}`,
      );
    }
  }
});
