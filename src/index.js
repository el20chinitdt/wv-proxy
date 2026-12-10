const SKIP_REQ_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "content-length",
  "transfer-encoding",
  "accept-encoding",
  "x-real-ip",
  "true-client-ip",
]);

const SKIP_RES_HEADERS = new Set([
  "content-encoding",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "access-control-allow-origin",
  "access-control-allow-methods",
  "access-control-allow-headers",
  "access-control-allow-credentials",
  "access-control-allow-private-network",
  "access-control-expose-headers",
  "access-control-max-age",
]);

// Todos los encabezados típicos de activación de licencias Widevine / DRM
const TYPICAL_LICENSE_HEADERS = [
  "Accept",
  "Accept-Language",
  "Authorization",
  "Cache-Control",
  "Content-Type",
  "Cookie",
  "CustomData",
  "dt-custom-data",
  "nv-authorizations",
  "Origin",
  "pallycon-customdata-v2",
  "Pragma",
  "Range",
  "Referer",
  "Token",
  "User-Agent",
  "X-API-Key",
  "X-Auth-Token",
  "X-AxDRM-Message",
  "X-Client-Info",
  "X-Custom-Data",
  "X-Device-Id",
  "X-DRM-Token",
  "X-EzDRM-Message",
  "X-Playback-Session-Id",
  "X-Request-Id",
  "X-Requested-With",
  "X-Session-Id",
  "X-Token",
  "X-Widevine-License",
];

const NULL_BODY_STATUSES = new Set([204, 205, 304]);
const LOCAL_URL_RE = /^https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(:\d+)?(\/|$)/i;

function mergeAllowHeaders(reqHeadersRaw) {
  const seen = new Set();
  const list = [];

  for (const h of TYPICAL_LICENSE_HEADERS) {
    const low = h.toLowerCase();
    if (!seen.has(low)) {
      seen.add(low);
      list.push(h);
    }
  }

  if (reqHeadersRaw) {
    for (const part of reqHeadersRaw.split(",")) {
      const h = part.trim();
      const low = h.toLowerCase();
      if (h && !seen.has(low)) {
        seen.add(low);
        list.push(h);
      }
    }
  }

  return list.join(", ");
}

function getCorsHeaders(request, upstreamHeaders = null) {
  const origin = request.headers.get("Origin");
  const reqHeaders = request.headers.get("Access-Control-Request-Headers");

  const cors = {
    "Access-Control-Allow-Origin": origin || "*",
    "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
    "Access-Control-Allow-Headers": mergeAllowHeaders(reqHeaders),
    "Access-Control-Max-Age": "86400",
  };

  if (origin) {
    cors["Access-Control-Allow-Credentials"] = "true";
    cors["Vary"] = "Origin, Access-Control-Request-Headers";
  }

  if (request.headers.get("Access-Control-Request-Private-Network") === "true") {
    cors["Access-Control-Allow-Private-Network"] = "true";
  }

  if (upstreamHeaders) {
    const exposed = [...upstreamHeaders.keys()].filter(
      (h) => !SKIP_RES_HEADERS.has(h.toLowerCase())
    );
    cors["Access-Control-Expose-Headers"] =
      exposed.length > 0 ? exposed.join(", ") : "*";
  } else {
    cors["Access-Control-Expose-Headers"] = "*";
  }

  return cors;
}

function extractTargetUrl(request, reqUrl) {
  let rawTarget = request.url.slice(reqUrl.origin.length + 1).replace(/^\/+/, "");

  if (rawTarget.startsWith("?url=") || (reqUrl.pathname === "/" && reqUrl.searchParams.has("url"))) {
    rawTarget = reqUrl.searchParams.get("url") || "";
  }

  if (/^https?%3A/i.test(rawTarget)) {
    try {
      rawTarget = decodeURIComponent(rawTarget);
    } catch {
      return null;
    }
  }

  rawTarget = rawTarget.replace(/^(https?:)\/(?!\/)/i, "$1//");

  try {
    const parsed = new URL(rawTarget);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export default {
  async fetch(request) {
    const reqUrl = new URL(request.url);

    // 1. Preflight CORS con todos los encabezados típicos de licencia + los que pida el cliente
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: getCorsHeaders(request),
      });
    }

    // 2. Estado en "/"
    if (
      (request.method === "GET" || request.method === "HEAD") &&
      reqUrl.pathname === "/" &&
      !reqUrl.searchParams.has("url")
    ) {
      return new Response(
        request.method === "HEAD"
          ? null
          : JSON.stringify({ ok: true, service: "wv-proxy", method: "POST" }),
        {
          status: 200,
          headers: {
            ...getCorsHeaders(request),
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          },
        }
      );
    }

    if (request.method !== "POST" && request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: getCorsHeaders(request),
      });
    }

    // 3. Extraer URL destino después de "/"
    const targetUrl = extractTargetUrl(request, reqUrl);
    if (!targetUrl) {
      return new Response("Falta URL válida después de / (ej: /https://...)", {
        status: 400,
        headers: getCorsHeaders(request),
      });
    }

    // 4. Copiar TODOS los encabezados que manda el reproductor hacia el servidor de licencias
    const upstreamHeaders = new Headers();
    for (const [k, v] of request.headers.entries()) {
      const lower = k.toLowerCase();
      if (
        SKIP_REQ_HEADERS.has(lower) ||
        lower.startsWith("cf-") ||
        lower.startsWith("x-forwarded-") ||
        lower.startsWith("sec-")
      ) {
        continue;
      }
      if ((lower === "origin" || lower === "referer") && LOCAL_URL_RE.test(v)) {
        continue;
      }
      upstreamHeaders.append(k, v);
    }

    // Encabezados estándar de respaldo por si el cliente no los envió
    if (!upstreamHeaders.has("Accept")) {
      upstreamHeaders.set("Accept", "*/*");
    }
    if (!upstreamHeaders.has("Accept-Language")) {
      upstreamHeaders.set("Accept-Language", "es-ES,es;q=0.9,en;q=0.8");
    }
    if (!upstreamHeaders.has("User-Agent")) {
      upstreamHeaders.set(
        "User-Agent",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
      );
    }
    if (request.method === "POST" && !upstreamHeaders.has("Content-Type")) {
      upstreamHeaders.set("Content-Type", "application/octet-stream");
    }

    // 5. Leer cuerpo binario si viene en el POST
    let body;
    if (request.method === "POST") {
      const rawBody = await request.arrayBuffer();
      if (rawBody.byteLength > 0) {
        body = rawBody;
      }
    }

    // 6. Enviar al servidor de licencias y devolver cuerpo + TODOS los encabezados de respuesta
    try {
      let currentUrl = targetUrl.toString();
      let upstream;

      for (let hop = 0; hop < 4; hop++) {
        upstream = await fetch(currentUrl, {
          method: request.method,
          headers: upstreamHeaders,
          body,
          redirect: "manual",
          signal: AbortSignal.timeout(15000),
        });

        const location = upstream.headers.get("Location");
        if (upstream.status >= 300 && upstream.status < 400 && location) {
          await upstream.body?.cancel();
          currentUrl = new URL(location, currentUrl).toString();
          continue;
        }
        break;
      }

      const resBody =
        request.method === "HEAD" || NULL_BODY_STATUSES.has(upstream.status)
          ? null
          : await upstream.arrayBuffer();

      const resHeaders = new Headers();
      for (const [k, v] of upstream.headers.entries()) {
        if (!SKIP_RES_HEADERS.has(k.toLowerCase())) {
          resHeaders.append(k, v);
        }
      }

      const cors = getCorsHeaders(request, upstream.headers);
      for (const [k, v] of Object.entries(cors)) {
        resHeaders.set(k, v);
      }
      resHeaders.set("Cache-Control", "no-store");

      return new Response(resBody, {
        status: upstream.status,
        headers: resHeaders,
      });
    } catch (err) {
      const status = err?.name === "TimeoutError" ? 504 : 502;
      return new Response(`Error upstream: ${err.message}`, {
        status,
        headers: getCorsHeaders(request),
      });
    }
  },
};
