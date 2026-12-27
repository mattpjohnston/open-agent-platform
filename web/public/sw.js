const SHELL_CACHE = "oap-cockpit-shell-v2";
const SHELL_ASSETS = [
  "/",
  "/manifest.webmanifest",
  "/assets/cockpit.js",
  "/assets/cockpit.css",
  "/fonts/paper.woff2",
  "/fonts/sans.woff2",
  "/icon.svg",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE).then((cache) => cache.addAll(SHELL_ASSETS)).catch(() => undefined),
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== SHELL_CACHE).map((k) => caches.delete(k))),
      ),
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") {
    return;
  }
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) {
    return;
  }
  // Never cache authenticated API, auth, or WebSocket endpoints.
  if (
    url.pathname.startsWith("/api/") ||
    url.pathname.startsWith("/auth/") ||
    url.pathname === "/ws" ||
    url.pathname.startsWith("/ws/")
  ) {
    return;
  }
  event.respondWith(
    fetch(req)
      .then((resp) => {
        if (resp.ok && SHELL_ASSETS.includes(url.pathname)) {
          const clone = resp.clone();
          caches.open(SHELL_CACHE).then((cache) => cache.put(req, clone)).catch(() => undefined);
        }
        return resp;
      })
      .catch(() => caches.match(req).then((hit) => hit || caches.match("/"))),
  );
});

self.addEventListener("push", (event) => {
  event.waitUntil(
    self.registration.showNotification("Open Agent Platform", {
      body: "Thread awaiting review or approval.",
      icon: "/icon.svg",
      tag: "oap-attention",
      data: { url: "/" },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if ("focus" in client) {
          return client.focus();
        }
      }
      return self.clients.openWindow("/");
    }),
  );
});
