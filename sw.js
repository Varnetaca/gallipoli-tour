/* vecchio service worker di VICOLY alla radice: si autodistrugge e lascia libere le altre app */
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>{e.waitUntil((async()=>{const k=await caches.keys();await Promise.all(k.filter(x=>x.startsWith('gt-')).map(x=>caches.delete(x)));await self.registration.unregister();const cs=await self.clients.matchAll({type:'window'});cs.forEach(c=>c.navigate(c.url))})())});
