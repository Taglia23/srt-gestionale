// Service worker: fa funzionare l'app installata e la apre anche con rete lenta.
// Strategia "prima la rete": ogni aggiornamento del sito arriva subito.
const CACHE = "srt-v15";
const SHELL = ["./", "index.html", "lab.html", "car.png", "config.js", "logo.png", "manifest.webmanifest", "icon-192.png", "icon-512.png"];
self.addEventListener("install", e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL))); self.skipWaiting(); });
self.addEventListener("activate", e => { e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== CACHE).map(x => caches.delete(x))))); self.clients.claim(); });
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin) return; // Supabase e CDN: sempre dalla rete
  e.respondWith(fetch(e.request,{cache:"no-cache"}).then(r => { const c = r.clone(); caches.open(CACHE).then(x => x.put(e.request, c)); return r; })
    .catch(() => caches.match(e.request).then(r => r || caches.match("index.html"))));
});
