# Sirsa Ride MVP

A responsive customer + driver ride-booking prototype with an Express API, Socket.IO live updates, and optional PostgreSQL persistence.

## Run locally
1. Install Node.js 20+.
2. In this folder run `npm install`.
3. Copy `.env.example` to `.env`.
4. For a quick demo, leave `DATABASE_URL` empty (rides are stored in memory and reset when the server restarts).
5. Run `npm start`.
6. Open `http://localhost:3000`.

## Connect cloud PostgreSQL
Create a PostgreSQL database with a managed provider (for example Render, Supabase, or Neon). Set `DATABASE_URL` in the hosting provider's environment variables. Set `DB_SSL=true` if required by that provider. The `rides` table is created automatically at startup.

## Deploy
Deploy this repository as a Node web service on a Node-compatible host. Set the build command to `npm install` and start command to `npm start`. Add `DATABASE_URL` and (if needed) `DB_SSL=true` as environment variables. Use HTTPS in production.

## Important MVP limitations
- This is a prototype, not a production-ready public ride-hailing service.
- Demo mode stores rides in server memory; configure PostgreSQL for persistent cloud storage.
- No OTP authentication, verified driver onboarding, live GPS tracking, map routing, payments, fare calculation, push notifications, or safety workflow yet.
- Before public launch, add authentication/authorization, input validation and rate limits, secure driver/customer roles, location consent, trip sharing, emergency support, audit logs, backups, privacy terms, and applicable local transport/legal compliance.
- Do not use this prototype to dispatch real passengers until these safeguards and operational approvals are in place.
