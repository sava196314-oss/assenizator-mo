/*
 * Service worker только для страницы водителя (/driver-sim.html).
 * Нужен, чтобы Chrome на Android мог установить ярлык как приложение (WebAPK)
 * со значком-каплей «АС» и названием «Ассенизатор».
 *
 * Кэширования нет: все запросы идут в сеть как обычно, поэтому свежесть
 * данных и обновления сайта не ломаются. Регистрируется из driver-sim/main.tsx
 * только после входа и сохранения анкеты водителя, со scope '/driver-sim.html'.
 */
self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  event.respondWith(fetch(event.request));
});
