/* فاحص أمان المواقع — service worker: تخزين هيكل التطبيق عشان يفتح بسرعة وبدون نت */
const CACHE = 'site-audit-v2';
const SHELL = ['/', '/index.html', '/style.css', '/app.js', '/manifest.webmanifest',
               '/icon-192.png', '/icon-512.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) =>
    Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== location.origin) return;   // الفحص دايمًا بيتم من السيرفر
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/r/')) return;
  e.respondWith(
    caches.match(req).then((hit) => hit || fetch(req).then((res) => {
      const copy = res.clone();
      caches.open(CACHE).then((c) => c.put(req, copy)).catch(() => {});
      return res;
    }).catch(() => caches.match('/index.html')))
  );
});
