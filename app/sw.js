// Keeps the app shell available when the phone has no signal. Network first,
// so a new deployment is picked up on the next open; cache only as fallback.
// The relay is on another origin and is never touched here.
const CACHE = 'revenant-shell-1';
const SHELL = ['/', '/style.css', '/app.js', '/proto.js', '/manifest.webmanifest', '/icon.svg', '/fonts/doto-900.woff2'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin) return;
  event.respondWith(
    fetch(event.request).then((res) => {
      if (res.ok) {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(event.request, copy));
      }
      return res;
    }).catch(() => caches.match(event.request, { ignoreSearch: true }).then((hit) => hit || caches.match('/'))),
  );
});
