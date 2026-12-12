(() => {
  const POSTHOG_KEY = "";
  const overrideKey =
    typeof window !== "undefined" ? window.__AGENT_ACCESS_POSTHOG_KEY__ : undefined;
  const key = (typeof overrideKey === "string" ? overrideKey : POSTHOG_KEY).trim();
  if (!key) {
    return;
  }

  const initPostHog = () => {
    if (!window.posthog || typeof window.posthog.init !== "function") {
      return;
    }
    window.posthog.init(key, {
      api_host: "/lantern",
      ui_host: "https://us.posthog.com",
      persistence: "memory",
      autocapture: false,
      capture_pageview: true,
      disable_session_recording: true,
    });
  };

  if (window.posthog && typeof window.posthog.init === "function") {
    initPostHog();
    return;
  }

  const script = document.createElement("script");
  script.src = "/lantern/static/array.js";
  script.async = true;
  script.onload = initPostHog;
  document.head.appendChild(script);
})();
