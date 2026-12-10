const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "*",
  "Access-Control-Expose-Headers": "*",
  "Access-Control-Max-Age": "86400",
};

export default {
  async fetch(request) {
    const reqUrl = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (request.method === "GET" && reqUrl.pathname === "/") {
      return new Response("WV Proxy OK", { status: 200, headers: CORS_HEADERS });
    }

    if (request.method !== "POST") {
      return new Response("Use POST", { status: 405, headers: CORS_HEADERS });
    }

    const rawTarget = request.url
      .slice(reqUrl.origin.length + 1)
      .replace(/^(https?:)\/(?!\/)/i, "$1//");

    let targetUrl;
    try {
      targetUrl = new URL(rawTarget);
    } catch {
      return new Response("Falta la URL después de / (ej: /https://...)", {
        status: 400,
        headers: CORS_HEADERS,
      });
    }

    if (targetUrl.protocol !== "https:" && targetUrl.protocol !== "http:") {
      return new Response("Solo URLs http/https", {
        status: 400,
        headers: CORS_HEADERS,
      });
    }

    const body = await request.arrayBuffer();
    if (body.byteLength === 0) {
      return new Response("Body vacío", { status: 400, headers: CORS_HEADERS });
    }

    const headers = new Headers();
    for (const [k, v] of request.headers.entries()) {
      const lower = k.toLowerCase();
      if (
        lower === "host" ||
        lower === "origin" ||
        lower === "referer" ||
        lower === "content-length" ||
        lower === "accept-encoding" ||
        lower.startsWith("cf-") ||
        lower.startsWith("x-forwarded-")
      ) {
        continue;
      }
      headers.set(k, v);
    }
    if (!headers.has("Content-Type")) {
      headers.set("Content-Type", "application/octet-stream");
    }

    try {
      const upstream = await fetch(targetUrl.toString(), {
        method: "POST",
        headers,
        body,
        redirect: "follow",
      });

      const resBody = await upstream.arrayBuffer();

      return new Response(resBody, {
        status: upstream.status,
        headers: {
          ...CORS_HEADERS,
          "Content-Type":
            upstream.headers.get("Content-Type") || "application/octet-stream",
          "Cache-Control": "no-store",
        },
      });
    } catch (err) {
      return new Response(`Error upstream: ${err.message}`, {
        status: 502,
        headers: CORS_HEADERS,
      });
    }
  },
};
