import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { onRequest } from "../functions/lantern/[[path]].ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const EMAIL_PATTERN = /[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;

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

test("_routes.json limits Pages Function invocations to /lantern/*", () => {
  const routes = JSON.parse(readWebFile("_routes.json"));
  assert.deepEqual(routes, {
    version: 1,
    include: ["/lantern/*"],
    exclude: [],
  });
});

test("lantern proxy routes ingestion requests to us.i.posthog.com, forwards CF-Connecting-IP, and strips sensitive headers", async () => {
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
      referer: "https://agent-access.dev/?secret_query=1",
      "content-type": "application/json",
      cookie: "session=secret-cookie",
      authorization: "Bearer secret-token",
      "proxy-authorization": "Basic secret",
      "cf-connecting-ip": "203.0.113.10",
      "x-forwarded-for": "198.51.100.99",
      "x-real-ip": "198.51.100.99",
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
  assert.equal(capturedInit.headers.get("referer"), null);
  assert.equal(capturedInit.headers.get("cf-connecting-ip"), null);
  assert.equal(capturedInit.headers.get("x-real-ip"), null);
  assert.equal(capturedInit.headers.get("x-forwarded-for"), "203.0.113.10");
  assert.equal(capturedInit.headers.get("x-custom"), "keep-me");
  assert.equal(resp.headers.get("set-cookie"), null);
  assert.equal(resp.headers.get("access-control-allow-origin"), null);
  assert.equal(resp.headers.get("access-control-allow-credentials"), null);
  assert.equal(resp.headers.get("content-type"), "application/json");

  const forwardedBody = await new Response(capturedInit.body).text();
  assert.equal(forwardedBody, JSON.stringify({ event: "pageview" }));
});

test("lantern proxy routes /lantern/static/* and /lantern/array/* to us-assets.i.posthog.com without forwarding client IP", async () => {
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
        referer: "https://agent-access.dev/docs",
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
    assert.equal(capturedInit.headers.get("referer"), null);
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

test("robots.txt and sitemap.xml are valid and reference all published URLs", () => {
  const robots = readWebFile("robots.txt");
  assert.match(robots, /User-agent:\s*\*/);
  assert.match(robots, /Allow:\s*\//);
  assert.match(robots, /Sitemap:\s*https:\/\/agent-access\.dev\/sitemap\.xml/);

  const sitemap = readWebFile("sitemap.xml");
  for (const route of ["/", "/docs", "/support", "/privacy", "/terms"]) {
    assert.ok(
      fs.existsSync(resolveRouteToFile(route)),
      `Expected published route ${route} to exist on disk`,
    );
    assert.ok(
      sitemap.includes(`<loc>https://agent-access.dev${route}</loc>`),
      `sitemap.xml missing ${route}`,
    );
  }
});

function runLantern({
  overrideKey, href = "https://agent-access.dev/", pt, links = [], readyState = "complete",
  sessionStorage = { getItem: () => null, setItem: () => {} },
}) {
  const listeners = {};
  const events = [];
  const appended = [];
  const initCalls = [];
  const ownerCalls = [];
  const registered = [];
  const replacedUrls = [];
  const windowObj = {
    location: new URL(href),
    __AGENT_ACCESS_APP_STORE_PT__: pt,
    sessionStorage,
    getSelection: () => "",
    history: {
      replaceState: (_state, _title, nextUrl) => replacedUrls.push(nextUrl),
    },
  };
  if (overrideKey !== undefined) {
    windowObj.__AGENT_ACCESS_POSTHOG_KEY__ = overrideKey;
  }
  const context = {
    URL,
    window: windowObj,
    document: {
      readyState,
      addEventListener: (type, listener) => { listeners[type] = listener; },
      querySelectorAll: (selector) => links.filter((link) => link.closest(selector)),
      createElement: (tag) => ({ tagName: tag.toUpperCase() }),
      head: {
        appendChild: (el) => {
          appended.push(el);
          if (typeof el.onload === "function") {
            windowObj.posthog = {
              capture: (name, props) => events.push([name, { ...props }]),
              init: (key, opts) => {
                initCalls.push({ key, opts });
                if (typeof opts.loaded === "function") {
                  opts.loaded({
                    setInternalOrTestUser: () => ownerCalls.push(true),
                    register: (props) => registered.push(props),
                  });
                }
              },
            };
            el.onload();
          }
        },
      },
    },
  };
  vm.runInNewContext(readWebFile("lantern.js"), context);
  return { windowObj, listeners, events, appended, initCalls, ownerCalls, registered, replacedUrls };
}

test("lantern.js uses standard Conn Castle Sites PostHog config and supports ?owner=1 tagging", () => {
  const code = readWebFile("lantern.js");
  assert.doesNotThrow(() => new vm.Script(code, { filename: "lantern.js" }));
  assert.match(code, /\bconst POSTHOG_KEY = "phc_[A-Za-z0-9]{10,}";/);
  assert.ok(!code.includes('meta[name="posthog-key"]'));
  assert.ok(code.includes('"/lantern/static/array.js"'));
  assert.ok(code.includes('api_host: "/lantern"'));
  assert.ok(code.includes('ui_host: "https://us.posthog.com"'));
  assert.ok(code.includes('defaults: "2026-08-30"'));
  assert.ok(code.includes('person_profiles: "identified_only"'));
  assert.ok(code.includes("autocapture: true"));
  assert.ok(code.includes("capture_pageleave: true"));
  assert.ok(code.includes("capture_heatmaps: true"));
  assert.ok(code.includes("web_vitals: true"));
  assert.ok(code.includes("disable_session_recording: true"));
  assert.ok(code.includes("disable_surveys: true"));
  assert.ok(code.includes("capture_dead_clicks: false"));
  assert.ok(code.includes("capture_exceptions: false"));
  assert.ok(code.includes("advanced_disable_flags: true"));

  const emptyResult = runLantern({ overrideKey: "" });
  assert.equal(emptyResult.appended.length, 0);
  assert.equal(emptyResult.initCalls.length, 0);

  const normalResult = runLantern({ overrideKey: "test_key_placeholder", href: "https://agent-access.dev/docs" });
  assert.equal(normalResult.appended.length, 1);
  assert.equal(normalResult.appended[0].src, "/lantern/static/array.js");
  assert.equal(normalResult.appended[0].async, true);
  assert.equal(normalResult.initCalls.length, 1);
  assert.equal(normalResult.initCalls[0].key, "test_key_placeholder");
  assert.equal(normalResult.initCalls[0].opts.api_host, "/lantern");
  assert.equal(normalResult.initCalls[0].opts.ui_host, "https://us.posthog.com");
  assert.equal(normalResult.initCalls[0].opts.defaults, "2026-08-30");
  assert.equal(normalResult.initCalls[0].opts.person_profiles, "identified_only");
  assert.equal(normalResult.initCalls[0].opts.autocapture, true);
  assert.equal(normalResult.initCalls[0].opts.capture_pageleave, true);
  assert.equal(normalResult.initCalls[0].opts.capture_heatmaps, true);
  assert.deepEqual(
    JSON.parse(JSON.stringify(normalResult.initCalls[0].opts.capture_performance)),
    { web_vitals: true },
  );
  assert.equal(normalResult.initCalls[0].opts.disable_session_recording, true);
  assert.equal(normalResult.initCalls[0].opts.disable_surveys, true);
  assert.equal(normalResult.initCalls[0].opts.capture_dead_clicks, false);
  assert.equal(normalResult.initCalls[0].opts.capture_exceptions, false);
  assert.equal(normalResult.initCalls[0].opts.advanced_disable_flags, true);
  assert.equal(normalResult.ownerCalls.length, 0);
  assert.equal(normalResult.replacedUrls.length, 0);

  const ownerResult = runLantern({
    overrideKey: "test_key_placeholder",
    href: "https://agent-access.dev/?owner=1&ref=test#pricing",
  });
  assert.equal(ownerResult.ownerCalls.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(ownerResult.registered)), [{ is_owner: true }]);
  assert.deepEqual(JSON.parse(JSON.stringify(ownerResult.replacedUrls)), ["/?ref=test#pricing"]);
});

const apple = "https://apps.apple.com/us/app/example/id123?lang=en#details";
const github = "https://github.com/conn-castle/agent-access";

function anchor(href, placement) {
  return {
    href,
    closest(selector) {
      return selector === "a[href]" || selector === placement ? this : null;
    },
  };
}

test("lantern.js captures only relevant clicks and command copies, even from nested targets", () => {
  const { listeners, events, windowObj } = runLantern({ href: "https://agent-access.dev/docs" });
  const click = (link) => listeners.click({ target: { closest: (selector) => link.closest(selector) } });
  const hero = anchor(apple, ".app-download");
  click(hero);
  assert.equal(hero.href, apple);
  click(anchor(github, "header"));
  click(anchor(github, "footer"));
  click(anchor(github + "/releases"));
  click(anchor(github + "-other"));
  click(anchor("https://apps.apple.com.example.org/"));
  const target = { closest: (selector) => selector === "code, pre" ? { textContent: "agent-access init" } : null };
  listeners.copy({ target });
  windowObj.getSelection = () => "$ brew install conn-castle/tap/agent-access";
  listeners.copy({ target: { closest: () => null } });
  windowObj.getSelection = () => "unrelated";
  listeners.copy({ target });
  assert.deepEqual(events, [
    ["app_store_clicked", { placement: "hero", campaign_token: null }],
    ["github_link_clicked", { placement: "header" }],
    ["github_link_clicked", { placement: "footer" }],
    ["github_link_clicked", { placement: "docs" }],
    ["cli_install_copied", { page: "/docs" }],
    ["cli_install_copied", { page: "/docs" }],
  ]);

  delete windowObj.posthog;
  click(hero);
  click(anchor(github));
  windowObj.getSelection = () => "agent-access init";
  listeners.copy({ target });
});

test("lantern.js adds Apple campaign parameters only with a provider token", () => {
  for (const [query, expected] of [
    ["utm_source=News&utm_campaign=Spring+Sale", "news_spring_sale"],
    ["utm_source=feed&utm_campaign=feed_launch", "feed_launch"],
    ["utm_source=Blog", "blog_referral"],
    ["utm_campaign=__A!!++B-C___", "a_b-c"],
    ["utm_campaign=" + "X".repeat(45), "x".repeat(40)],
    ["", "agentaccess_direct"],
  ]) {
    const link = anchor(apple, ".availability");
    const other = anchor(github);
    const href = "https://agent-access.dev/?" + query;
    const { listeners, events } = runLantern({ href, pt: "123", links: [link, other] });
    assert.equal(link.href, `https://apps.apple.com/us/app/example/id123?lang=en&pt=123&ct=${expected}&mt=8#details`);
    assert.equal(other.href, github);
    listeners.click({ target: link });
    assert.deepEqual(events, [["app_store_clicked", { placement: "pricing", campaign_token: expected }]]);
    const unchanged = anchor(apple);
    runLantern({ href, pt: "", links: [unchanged] });
    assert.equal(unchanged.href, apple);
  }
});

test("lantern.js retains the first campaign from docs and handles blocked storage", () => {
  const data = new Map();
  const sessionStorage = { getItem: data.get.bind(data), setItem: data.set.bind(data) };
  const href = "https://agent-access.dev/docs?utm_source=blog";
  runLantern({ sessionStorage, pt: "123" });
  runLantern({ sessionStorage, pt: "123", href });
  for (const query of ["", "?utm_campaign=later"]) {
    const link = anchor(apple);
    const { listeners } = runLantern({
      sessionStorage, pt: "123", links: [link], readyState: "loading", href: "https://agent-access.dev/" + query,
    });
    assert.equal(link.href, apple);
    listeners.DOMContentLoaded();
    assert.equal(new URL(link.href).searchParams.get("ct"), "blog_referral");
  }
  const link = anchor(apple);
  sessionStorage.getItem = () => { throw new Error("blocked"); };
  runLantern({ href, sessionStorage, pt: "123", links: [link] });
  assert.equal(new URL(link.href).searchParams.get("ct"), "blog_referral");
});

test("static HTML pages have valid structure, zero external CDNs, lantern wiring, and resolvable internal links", () => {
  const css = readWebFile("styles.css");
  assert.ok(css.includes("@media (prefers-color-scheme: dark)"));
  assert.ok(!/https?:\/\//i.test(css), "styles.css must not reference external URLs");
  for (const [, asset] of css.matchAll(/url\(["']?([^)"']+)["']?\)/g)) {
    assert.ok(fs.existsSync(resolveRouteToFile(asset)), `Missing stylesheet asset ${asset}`);
  }

  const requiredHtml = [
    "index.html",
    "docs/index.html",
    "support/index.html",
    "privacy/index.html",
    "terms/index.html",
    "404.html",
  ];

  const homepage = readWebFile("index.html");
  for (const route of ["/docs", "/support", "/privacy", "/terms"]) {
    assert.ok(homepage.includes(`href="${route}"`), `Homepage missing footer/nav link to ${route}`);
  }

  for (const rel of requiredHtml) {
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

test("landing page, 404, docs, support, privacy, and terms include required content", () => {
  const indexHtml = readWebFile("index.html");
  const normalizedIndex = indexHtml.replace(/\s+/g, " ");
  for (const snippet of [
    "Apple silicon Mac",
    "brew install conn-castle/tap/agent-access",
    "agent-access init",
    'href="/docs#install"',
    "$12/year",
    "($1/month)",
    "14-day free trial",
    "PolyForm Perimeter License 1.0.1",
    "iCloud Keychain",
    "HKDF",
    'href="/docs"',
    'href="/support"',
    'href="/privacy"',
    'href="/terms"',
    "end-to-end encrypted",
  ]) {
    assert.ok(normalizedIndex.includes(snippet), `index.html missing required content: ${snippet}`);
  }
  assert.ok(!normalizedIndex.includes("brew install --cask"));
  const appStoreLink = normalizedIndex.match(
    /<a\b[^>]*\shref=["']([^"']+)["'][^>]*>[^<]*App Store for iPhone and iPad\s*<\/a>/,
  );
  assert.equal(appStoreLink?.[1], "https://apps.apple.com/us/app/agent-access-human-auth/id6846289072");
  assert.match(normalizedIndex, /Mac testers.*TestFlight/);
  assert.doesNotMatch(normalizedIndex, /coming (soon|to the App Store)/i);

  const notFoundHtml = readWebFile("404.html");
  assert.ok(notFoundHtml.includes("Page Not Found"), "404.html missing Page Not Found heading");
  assert.ok(notFoundHtml.includes('href="/"'), "404.html missing link to /");
  assert.ok(notFoundHtml.includes('href="/docs"'), "404.html missing link to /docs");

  const docsHtml = readWebFile("docs/index.html");
  const normalizedDocs = docsHtml.replace(/\s+/g, " ");
  for (const snippet of [
    "https://relay.agent-access.dev",
    "darwin/arm64",
    "Starting with version 0.2.0",
    "deny_reason",
    "brew install conn-castle/tap/agent-access",
    "https://github.com/conn-castle/agent-access/releases/latest",
    "checksums.txt",
    "sha256sum -c checksums.txt --ignore-missing",
    "~/.local/bin",
    "AGENT_ACCESS_NO_AUTO_UPDATE=1",
    "upgrade-required",
    "host display name is sent as plaintext metadata",
    "Examples use each CLI's native login command.",
    "agent-access init",
    "agent-access request",
    "agent-access wait",
    "agent-access cancel",
    "agent-access version",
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

  const privacyHtml = readWebFile("privacy/index.html").replace(/\s+/g, " ");
  for (const snippet of [
    "Hardware Breakout LLC under the Conn Castle Studios brand",
    "intended for users in the United States",
    "iCloud Keychain",
    "Settings → Delete Account",
    "does not automatically cancel an active Apple subscription",
    "Do Not Track",
    "as long as it is useful for understanding website traffic",
    "We do not sell your personal information for money",
    "mailto:support@agent-access.dev",
  ]) {
    assert.ok(privacyHtml.includes(snippet), `privacy/index.html missing required content: ${snippet}`);
  }
  for (const vendor of ["PostHog", "Cloudflare", "Amazon Web Services", "DynamoDB", "CloudWatch", "Formspree"]) {
    assert.ok(
      !privacyHtml.includes(vendor),
      `privacy/index.html should stay category-based without naming vendor ${vendor}`,
    );
  }

  const termsHtml = readWebFile("terms/index.html").replace(/\s+/g, " ");
  for (const snippet of [
    "Hardware Breakout LLC under the Conn Castle Studios brand",
    "https://www.apple.com/legal/internet-services/itunes/dev/stdeula/",
    "https://polyformproject.org/licenses/perimeter/1.0.1",
    "$12.00/year USD",
    "14-day free trial",
    "Settings → Delete Account",
    "does not automatically cancel an active Apple subscription",
    "State of New York",
    "mailto:support@agent-access.dev",
  ]) {
    assert.ok(termsHtml.includes(snippet), `terms/index.html missing required content: ${snippet}`);
  }

  const supportHtml = readWebFile("support/index.html").replace(/\s+/g, " ");
  for (const snippet of [
    "mailto:support@agent-access.dev",
    "https://github.com/conn-castle/agent-access/issues",
    "https://apps.apple.com/account/subscriptions",
    "Settings → Delete Account",
    "Restore Purchases",
    'href="/privacy"',
    'href="/terms"',
  ]) {
    assert.ok(supportHtml.includes(snippet), `support/index.html missing required content: ${snippet}`);
  }
});

test("pages verified byte for byte contain no email addresses Cloudflare could rewrite", () => {
  for (const rel of ["index.html", "docs/index.html"]) {
    assert.doesNotMatch(readWebFile(rel), EMAIL_PATTERN, `Use an email placeholder in ${rel}`);
  }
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

    const emailMatches = content.matchAll(EMAIL_PATTERN);
    for (const m of emailMatches) {
      const domain = m[1].toLowerCase();
      assert.ok(
        allowedEmailDomains.has(domain),
        `Hygiene check found disallowed email domain (${m[0]}) in web/${rel}`,
      );
    }
  }
});
