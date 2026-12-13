const INGEST_ORIGIN = "https://us.i.posthog.com";
const ASSETS_ORIGIN = "https://us-assets.i.posthog.com";

export interface PagesContext {
  request: Request;
  params?: {
    path?: string | string[];
  };
  waitUntil?: (promise: Promise<unknown>) => void;
  fetchImpl?: typeof fetch;
}

function hasUnsafePathTokens(value: string): boolean {
  if (value.includes("\\") || value.includes("\0") || value.includes("//")) {
    return true;
  }
  const segments = value.split("/");
  for (const seg of segments) {
    if (seg === "." || seg === "..") {
      return true;
    }
  }
  return false;
}

function extractRawPathname(requestUrl: string): string | null {
  const match = requestUrl.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]+([^?#]*)/);
  if (match) {
    return match[1] || "/";
  }
  if (requestUrl.startsWith("/")) {
    const qIdx = requestUrl.search(/[?#]/);
    return qIdx === -1 ? requestUrl : requestUrl.slice(0, qIdx);
  }
  return null;
}

function resolveTarget(
  request: Request,
  paramsPath?: string | string[],
): { url: URL; isAssetPath: boolean } | null {
  const rawPathname = extractRawPathname(request.url);
  if (!rawPathname) {
    return null;
  }

  let decodedRaw: string;
  try {
    decodedRaw = decodeURIComponent(rawPathname);
  } catch {
    return null;
  }

  if (hasUnsafePathTokens(rawPathname) || hasUnsafePathTokens(decodedRaw)) {
    return null;
  }

  if (paramsPath !== undefined) {
    const parts = Array.isArray(paramsPath) ? paramsPath : [paramsPath];
    for (const part of parts) {
      let decodedPart: string;
      try {
        decodedPart = decodeURIComponent(part);
      } catch {
        return null;
      }
      if (hasUnsafePathTokens(part) || hasUnsafePathTokens(decodedPart)) {
        return null;
      }
    }
  }

  const parsed = new URL(request.url);
  const pathname = parsed.pathname;
  if (pathname !== "/lantern" && !pathname.startsWith("/lantern/")) {
    return null;
  }

  const suffix = pathname.slice("/lantern".length);
  if (suffix.startsWith("//") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(suffix.replace(/^\/+/, ""))) {
    return null;
  }

  const isAssetPath =
    suffix === "/static" ||
    suffix.startsWith("/static/") ||
    suffix === "/array" ||
    suffix.startsWith("/array/");
  const targetOrigin = isAssetPath ? ASSETS_ORIGIN : INGEST_ORIGIN;
  const targetPath = suffix === "" ? "/" : suffix;
  const targetUrl = new URL(targetPath + parsed.search, targetOrigin);

  if (targetUrl.origin !== targetOrigin) {
    return null;
  }
  return { url: targetUrl, isAssetPath };
}

function sanitizeResponse(upstreamResponse: Response): Response {
  const responseHeaders = new Headers(upstreamResponse.headers);
  responseHeaders.delete("set-cookie");
  for (const key of Array.from(responseHeaders.keys())) {
    if (key.toLowerCase().startsWith("access-control-")) {
      responseHeaders.delete(key);
    }
  }

  return new Response(upstreamResponse.body, {
    status: upstreamResponse.status,
    statusText: upstreamResponse.statusText,
    headers: responseHeaders,
  });
}

export async function onRequest(context: PagesContext): Promise<Response> {
  const { request, params, waitUntil, fetchImpl } = context;

  const target = resolveTarget(request, params?.path);
  if (!target) {
    return new Response("Bad Request", { status: 400 });
  }

  const method = request.method.toUpperCase();
  const fetcher = fetchImpl ?? globalThis.fetch;

  const defaultCache =
    target.isAssetPath &&
    method === "GET" &&
    typeof caches !== "undefined" &&
    "default" in caches
      ? (caches as unknown as { default: Cache }).default
      : undefined;

  if (defaultCache) {
    const cached = await defaultCache.match(request);
    if (cached) {
      return cached;
    }
  }

  const upstreamHeaders = new Headers(request.headers);
  upstreamHeaders.delete("cookie");
  upstreamHeaders.delete("authorization");
  upstreamHeaders.delete("proxy-authorization");
  upstreamHeaders.delete("referer");
  upstreamHeaders.delete("x-real-ip");
  upstreamHeaders.delete("x-forwarded-for");

  const cfConnectingIp = request.headers.get("cf-connecting-ip")?.trim();
  upstreamHeaders.delete("cf-connecting-ip");
  if (!target.isAssetPath && cfConnectingIp) {
    upstreamHeaders.set("x-forwarded-for", cfConnectingIp);
  }
  upstreamHeaders.set("host", target.url.host);

  const hasBody = method !== "GET" && method !== "HEAD" && request.body !== null;
  const init: RequestInit = {
    method,
    headers: upstreamHeaders,
    redirect: "manual",
  };
  if (hasBody) {
    init.body = await request.arrayBuffer();
  }

  const upstreamResponse = await fetcher(target.url.toString(), init);
  const response = sanitizeResponse(upstreamResponse);

  if (defaultCache && response.ok && typeof waitUntil === "function") {
    waitUntil(defaultCache.put(request, response.clone()));
  }

  return response;
}
