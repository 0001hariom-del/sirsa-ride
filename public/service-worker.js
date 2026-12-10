/* Sirsa Ride Web Push Service Worker */
self.addEventListener("push", event => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; }
  catch (_) { data = { title: "Sirsa Ride", body: event.data ? event.data.text() : "आपके लिए नया अपडेट है।" }; }
  const title = data.title || "Sirsa Ride";
  const options = {
    body: data.body || "आपकी Ride में नया अपडेट है।",
    tag: data.tag || "sirsa-ride-update",
    renotify: true,
    data: {
      url: data.url || "/",
      kind: data.kind || "customer",
      rideId: data.rideId || null
    }
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const target = new URL(event.notification.data?.url || "/", self.location.origin).href;
  event.waitUntil((async () => {
    const windows = await clients.matchAll({ type: "window", includeUncontrolled: true });
    const targetPath = new URL(target).pathname;
    for (const client of windows) {
      if (new URL(client.url).origin === self.location.origin &&
          new URL(client.url).pathname === targetPath && "focus" in client) {
        await client.navigate(target);
        return client.focus();
      }
    }
    return clients.openWindow(target);
  })());
});
