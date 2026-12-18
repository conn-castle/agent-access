// First-party web analytics loaded through /lantern.
// Visiting any page with ?owner=1 tags the browser as an internal/test user.
(() => {
  const POSTHOG_KEY = "phc_BHtwwAqkFjpvoWoJ2KwLTeRK9W9k5SWLw8ENhUZW2web";
  const overrideKey =
    typeof window !== "undefined" ? window.__AGENT_ACCESS_POSTHOG_KEY__ : undefined;
  const key = (typeof overrideKey === "string" ? overrideKey : POSTHOG_KEY).trim();
  const APP_STORE_PROVIDER_TOKEN = "";
  const providerToken = (window.__AGENT_ACCESS_APP_STORE_PT__ ?? APP_STORE_PROVIDER_TOKEN).trim();
  const appStore = "https://apps.apple.com/";

  function resolveCampaign() {
    const params = new URL(window.location.href).searchParams;
    const normalize = (name) => (params.get(name) || "").toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "_").replace(/^_+|_+$/g, "");
    const source = normalize("utm_source");
    const campaign = normalize("utm_campaign");
    const raw = source && !campaign.startsWith(source + "_")
      ? source + "_" + (campaign || "referral")
      : campaign;
    const token = raw.slice(0, 40).replace(/_+$/, "");

    const storageKey = "app_store_campaign";
    try {
      const saved = window.sessionStorage.getItem(storageKey);
      if (saved) return saved;
      if (token) window.sessionStorage.setItem(storageKey, token);
    } catch {
      // Storage may be disabled. Use this page's attribution.
    }
    return token || "agentaccess_direct";
  }

  const campaignToken = resolveCampaign();
  function updateAppStoreLinks() {
    for (const link of document.querySelectorAll("a[href]")) {
      if (!link.href.startsWith(appStore)) continue;
      const url = new URL(link.href);
      url.searchParams.set("pt", providerToken);
      url.searchParams.set("ct", campaignToken);
      url.searchParams.set("mt", "8");
      link.href = url.href;
    }
  }

  if (providerToken) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", updateAppStoreLinks);
    } else {
      updateAppStoreLinks();
    }
  }

  if (!key) {
    return;
  }

  document.addEventListener("click", (event) => {
    const link = event.target?.closest?.("a[href]");
    if (!link) return;
    if (link.href.startsWith(appStore)) {
      const placement = link.closest(".app-download") ? "hero"
        : link.closest(".availability") ? "pricing" : "other";
      window.posthog?.capture?.("app_store_clicked", {
        placement,
        campaign_token: new URL(link.href).searchParams.get("ct") || null,
      });
    } else if (/^https:\/\/github\.com\/conn-castle\/agent-access(?:[/?#]|$)/.test(link.href)) {
      const placement = link.closest("header") ? "header"
        : link.closest("footer") ? "footer"
        : /^\/docs\/?$/.test(window.location.pathname) ? "docs" : "other";
      window.posthog?.capture?.("github_link_clicked", { placement });
    }
  });

  document.addEventListener("copy", (event) => {
    const target = event.target?.nodeType === 3 ? event.target.parentElement : event.target;
    const text = window.getSelection()?.toString() || target?.closest?.("code, pre")?.textContent;
    if (text?.includes("brew install conn-castle/tap/agent-access") || text?.includes("agent-access init")) {
      window.posthog?.capture?.("cli_install_copied", { page: window.location.pathname });
    }
  });

  const tagOwnerVisit = (ph) => {
    if (typeof window === "undefined" || !window.location || !window.location.href) {
      return;
    }
    const url = new URL(window.location.href);
    if (url.searchParams.get("owner") !== "1") {
      return;
    }
    if (typeof ph.setInternalOrTestUser === "function") {
      ph.setInternalOrTestUser();
    }
    if (typeof ph.register === "function") {
      ph.register({ is_owner: true });
    }
    url.searchParams.delete("owner");
    if (window.history && typeof window.history.replaceState === "function") {
      window.history.replaceState(null, "", url.pathname + url.search + url.hash);
    }
  };

  const initPostHog = () => {
    if (!window.posthog || typeof window.posthog.init !== "function") {
      return;
    }
    window.posthog.init(key, {
      api_host: "/lantern",
      ui_host: "https://us.posthog.com",
      defaults: "2026-08-30",
      person_profiles: "identified_only",
      autocapture: true,
      capture_pageleave: true,
      capture_heatmaps: true,
      capture_performance: { web_vitals: true },
      disable_session_recording: true,
      disable_surveys: true,
      capture_dead_clicks: false,
      capture_exceptions: false,
      advanced_disable_flags: true,
      loaded: tagOwnerVisit,
    });
  };

  if (window.posthog && typeof window.posthog.init === "function") {
    initPostHog();
    return;
  }

  const script = document.createElement("script");
  script.type = "text/javascript";
  script.crossOrigin = "anonymous";
  script.src = "/lantern/static/array.js";
  script.async = true;
  script.onload = initPostHog;
  document.head.appendChild(script);
})();
