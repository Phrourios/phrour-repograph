// PhrourRepograph service worker. Same origin only.
// The page shell and read-only views are network first: a new deployment shows on the next load,
// and the last answer stays readable when the server is unreachable (the page shows "offline").
// Review jobs and git refs are never cached.
"use strict";

const VERSION = "rg-v4";
const SHELL = ["/", "/app.js", "/graph.js", "/hub.js", "/app.css", "/icon.svg", "/icon-192.png", "/manifest.webmanifest"];
const CACHED_API = new Set(["stats", "atlas", "changes", "posture", "map", "lens", "repos", "recent", "advisories", "reach"]);

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(VERSION).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

function offlineJson() {
  return new Response(JSON.stringify({ error: "offline: the server is unreachable and no saved copy exists" }), {
    status: 503, headers: { "Content-Type": "application/json", "X-RG-Offline": "1" },
  });
}

async function networkFirst(request, save) {
  const cache = await caches.open(VERSION);
  try {
    const response = await fetch(request);
    // A proxy in front (tailscale serve) answers 502 when the server is down, and 503/504 say
    // "try later": those use the saved copy. Any other 5xx is a real error and is shown as one.
    if (response.status === 502 || response.status === 503 || response.status === 504) throw new Error("unavailable " + response.status);
    if (save && response.ok) cache.put(request, response.clone());
    return response;
  } catch {
    const hit = await cache.match(request, { ignoreSearch: false });
    if (!hit) return request.url.includes("/api/") ? offlineJson() : Response.error();
    // Mark the copy so the page can say it is showing saved data.
    const headers = new Headers(hit.headers);
    headers.set("X-RG-Offline", "1");
    return new Response(await hit.blob(), { status: hit.status, headers });
  }
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) {
    const route = url.pathname.slice(5);
    if (CACHED_API.has(route)) event.respondWith(networkFirst(event.request, true));
    return; // review, refs, impact, search: always live
  }
  event.respondWith(networkFirst(event.request, SHELL.includes(url.pathname)));
});
