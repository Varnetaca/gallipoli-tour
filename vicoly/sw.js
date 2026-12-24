const V='gt-v100',SHELL=['./','index.html','app.webmanifest','icon-192.png','old/ponte.jpg','i18n/de.js','i18n/zh.js','i18n/ja.js','i18n/ar.js','old/fontana.jpg','old/fontana-oggi.jpg','icon-512.png','avvio-icona.png','https://cdn.jsdelivr.net/npm/maplibre-gl@5.6.1/dist/maplibre-gl.js','https://cdn.jsdelivr.net/npm/maplibre-gl@5.6.1/dist/maplibre-gl.css'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(V).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x.startsWith('gt-')&&x!==V&&x!=='gt-tiles'&&x!=='gt-foto').map(x=>caches.delete(x)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{
  const u=new URL(e.request.url);
  if(e.request.method!=='GET')return;
  if(u.hostname==='tiles.openfreemap.org'){
    e.respondWith(caches.open('gt-tiles').then(c=>c.match(e.request).then(r=>r||fetch(e.request).then(n=>{if(n.ok)c.put(e.request,n.clone());return n}))));return;
  }
  if(u.hostname==='thumb.wikimedia.org'){
    e.respondWith(caches.open('gt-foto').then(c=>c.match(e.request).then(r=>r||fetch(e.request).then(n=>{if(n.ok)c.put(e.request,n.clone());return n}))));return;
  }
  if(e.request.mode==='navigate'||u.origin===location.origin){
    e.respondWith(fetch(e.request).then(n=>{const cl=n.clone();caches.open(V).then(c=>c.put(e.request,cl));return n}).catch(()=>caches.match(e.request).then(r=>r||caches.match('index.html'))));return;
  }
  e.respondWith(caches.match(e.request).then(r=>r||fetch(e.request)));
});
