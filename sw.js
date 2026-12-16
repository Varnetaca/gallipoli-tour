const V='gt-v2',SHELL=['./','index.html','manifest.webmanifest','icon-192.png','icon-512.png','https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.js','https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.css'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(V).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==V&&x!=='gt-tiles').map(x=>caches.delete(x)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{
  const u=new URL(e.request.url);
  if(e.request.method!=='GET')return;
  if(u.hostname.endsWith('basemaps.cartocdn.com')||u.hostname==='tile.openstreetmap.org'){
    e.respondWith(caches.open('gt-tiles').then(c=>c.match(e.request).then(r=>r||fetch(e.request).then(n=>{if(n.ok)c.put(e.request,n.clone());return n}))));return;
  }
  if(e.request.mode==='navigate'||u.origin===location.origin){
    e.respondWith(fetch(e.request).then(n=>{const cl=n.clone();caches.open(V).then(c=>c.put(e.request,cl));return n}).catch(()=>caches.match(e.request).then(r=>r||caches.match('index.html'))));return;
  }
  e.respondWith(caches.match(e.request).then(r=>r||fetch(e.request)));
});
