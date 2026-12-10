# Sirsa Ride Web Push setup

Background Push Notifications require VAPID keys and PostgreSQL.

## 1. Generate VAPID keys

After installing the project dependencies, run:

```bash
npx web-push generate-vapid-keys
```

Keep the **Private Key secret**. Never commit it to GitHub or paste it into chat.

## 2. Add Render environment variables

In the Render service `sirsa-ride-1`, open Environment and add:

- `VAPID_PUBLIC_KEY` — generated public key
- `VAPID_PRIVATE_KEY` — generated private key
- `VAPID_SUBJECT` — a valid contact, for example `mailto:your-real-email@example.com`

Do not put the private key in customer or captain HTML. Only the public key is exposed to browsers.

## 3. Deploy only after approval

The current work is on `approved-screen-implementation`. Do not merge to `main` or deploy Render until real browser/device testing and explicit approval.

On server startup, PostgreSQL creates the `push_subscriptions` table. Customers enable push from Track Booking; Captains enable it from their dashboard. Subscriptions are tied to the authenticated booking token or captain session.

## 4. Test

1. Open the HTTPS app in Android Chrome.
2. Track a booking and tap **Ride Notifications चालू करें**.
3. Allow notifications.
4. Close the app tab and have the captain accept/start/complete the ride.
5. Confirm the phone receives the relevant notification and tapping it opens the correct screen.
6. Repeat on the Captain dashboard using **Push Notifications चालू करें**, then create a new booking and confirm the captain receives an offer alert.

Push delivery depends on browser/device notification settings and the browser's push service. The app must be served over HTTPS.
