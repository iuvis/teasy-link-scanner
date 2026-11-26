// Fetcher: downloads pages on behalf of the scanner so the scanner's own IP never
// touches the scanned site. No analysis here — only fetching and limits.
//
// POST /  (header X-Scan-Key: <secret>)
//   { "action": "page",    "url": "https://...", "ua": "..." }
//   { "action": "resolve", "urls": ["https://bit.ly/..."], "ua": "..." }

const MAX_REDIRECTS = 3;
const MAX_HTML_BYTES = 2 * 1024 * 1024;
const MAX_JS_BYTES = 1024 * 1024;
const MAX_SCRIPTS = 15;
const MAX_RESOLVE = 10;
const TIMEOUT_MS = 8000;

export default {
  async fetch(request, env) {
    // 404 instead of 403: from outside it should look like nothing is here.
    if (
      request.method !== "POST" ||
      !env.SCAN_KEY ||
      request.headers.get("X-Scan-Key") !== env.SCAN_KEY
    ) {
      return new Response("not found", { status: 404 });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "bad_json" }, 400);
    }

    if (body.action === "page") return json(await scanPage(body.url, body.ua));
    if (body.action === "resolve") return json(await resolveMany(body.urls, body.ua));
    return json({ error: "bad_action" }, 400);
  },
};

async function scanPage(startUrl, ua) {
  const chain = [];
  let url = startUrl;

  while (true) {
    if (!isAllowedUrl(url)) return result(chain, "invalid_url");

    let res;
    try {
      res = await fetch(url, { redirect: "manual", headers: headers(ua), signal: AbortSignal.timeout(TIMEOUT_MS) });
    } catch (e) {
      return result(chain, "fetch_error", null, [], String(e));
    }

    const location = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && location) {
      let next;
      try {
        next = new URL(location, url).toString();
      } catch {
        next = location;
      }
      chain.push({ url, status: res.status, location: next });
      await res.body?.cancel();

      // intent://, x-safari-https:// etc. — that is an in-app escape, nothing more to fetch.
      if (!/^https?:/i.test(next)) return result(chain, "non_http_redirect");
      if (chain.length > MAX_REDIRECTS) return result(chain, "too_many_redirects");
      url = next;
      continue;
    }

    const contentType = res.headers.get("content-type") || "";
    const page = await readCapped(res, MAX_HTML_BYTES);
    const final = {
      url,
      status: res.status,
      content_type: contentType,
      content_disposition: res.headers.get("content-disposition"),
      body: page.text,
      truncated: page.truncated,
    };

    const scripts = contentType.includes("html") ? await fetchScripts(page.text, url, ua) : [];
    return result(chain, null, final, scripts);
  }
}

async function fetchScripts(html, baseUrl, ua) {
  const srcs = [];
  await new HTMLRewriter()
    .on("script[src]", { element: (el) => srcs.push(el.getAttribute("src")) })
    .transform(new Response(html))
    .arrayBuffer();

  const urls = [];
  for (const src of srcs) {
    try {
      const u = new URL(src, baseUrl).toString();
      if (isAllowedUrl(u) && !urls.includes(u)) urls.push(u);
    } catch {}
  }

  return Promise.all(
    urls.slice(0, MAX_SCRIPTS).map(async (u) => {
      try {
        const res = await fetch(u, { headers: headers(ua), signal: AbortSignal.timeout(TIMEOUT_MS) });
        const js = await readCapped(res, MAX_JS_BYTES);
        return { url: u, status: res.status, body: js.text, truncated: js.truncated };
      } catch (e) {
        return { url: u, status: 0, body: "", truncated: false, error: String(e) };
      }
    }),
  );
}

async function resolveMany(urls, ua) {
  const list = (Array.isArray(urls) ? urls : []).slice(0, MAX_RESOLVE);
  return {
    resolved: await Promise.all(
      list.map(async (u) => {
        if (!isAllowedUrl(u)) return { url: u, status: 0, location: null, error: "invalid_url" };
        try {
          const res = await fetch(u, { redirect: "manual", headers: headers(ua), signal: AbortSignal.timeout(TIMEOUT_MS) });
          await res.body?.cancel();
          const loc = res.headers.get("location");
          return { url: u, status: res.status, location: loc ? new URL(loc, u).toString() : null };
        } catch (e) {
          return { url: u, status: 0, location: null, error: String(e) };
        }
      }),
    ),
  };
}

// Same rules as the scanner's input validation, re-checked on every hop.
function isAllowedUrl(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return false;
  if (u.username || u.password || u.port) return false;
  const host = u.hostname.toLowerCase();
  if (/^[\d.]+$/.test(host) || host.includes(":") || host.startsWith("[")) return false; // IPv4 / IPv6
  if (!host.includes(".")) return false;
  if (/\.(local|internal|lan|localhost)$/.test(host) || host === "localhost") return false;
  return true;
}

function headers(ua) {
  return {
    "User-Agent": ua || "Mozilla/5.0",
    Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
  };
}

async function readCapped(res, cap) {
  if (!res.body) return { text: "", truncated: false };
  const reader = res.body.getReader();
  const chunks = [];
  let size = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (size + value.byteLength > cap) {
      chunks.push(value.slice(0, cap - size));
      truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(value);
    size += value.byteLength;
  }
  const buf = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let off = 0;
  for (const c of chunks) {
    buf.set(c, off);
    off += c.byteLength;
  }
  return { text: new TextDecoder().decode(buf), truncated };
}

function result(chain, stop, final = null, scripts = [], error = null) {
  return { chain, stop, final, scripts, error };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
}
