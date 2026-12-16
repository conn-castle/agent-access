// First-party web analytics loaded through /lantern.
// Visiting any page with ?owner=1 tags the browser as an internal/test user.
(() => {
  const POSTHOG_KEY = "phc_BHtwwAqkFjpvoWoJ2KwLTeRK9W9k5SWLw8ENhUZW2web";
  const overrideKey =
    typeof window !== "undefined" ? window.__AGENT_ACCESS_POSTHOG_KEY__ : undefined;
  const key = (typeof overrideKey === "string" ? overrideKey : POSTHOG_KEY).trim();
  if (!key) {
    return;
  }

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
