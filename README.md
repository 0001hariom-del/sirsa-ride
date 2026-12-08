# Sirsa Ride

Responsive customer and Captain ride-booking application with Express, Socket.IO and PostgreSQL.

## Run locally
1. Install Node.js 20+.
2. Run `npm install`.
3. Copy `.env.example` to `.env`.
4. Configure `DATABASE_URL` for persistent PostgreSQL storage.
5. Optionally set `GEOAPIFY_API_KEY` (server-side only) for production geocoding, reverse geocoding and short-route calculation.
6. Run `npm start` and open `http://localhost:3000`.

## Maps and location selection
- Customer Pickup and Drop use separate autocomplete fields.
- Search is location-biased by the customer's GPS fix or selected Pickup, supports Devanagari Hindi via transliteration fallback, English and Hinglish input, and searches beyond the Sirsa city boundary.
- Geoapify is used when `GEOAPIFY_API_KEY` is configured. Otherwise Photon (OpenStreetMap data) is used for autocomplete and reverse geocoding.
- Nominatim's public endpoint is not used for autocomplete.
- Nearby named places are fetched through a small-radius Overpass query and cached in PostgreSQL.
- Drop suggestions and manually placed pins require an explicit **Confirm Drop Location** action. If reverse geocoding cannot resolve a street address, the UI labels it as an unverified map pin instead of inventing an address.
- Confirmed Pickup/Drop selections are saved to `customer_location_selections`; ride bookings also save both locations in `customer_location_history` and store structured location metadata and route geometry on `rides`.
- Route previews and booking distance are calculated server-side. Geoapify uses its short-route mode when configured; the Photon/OSRM fallback selects the shortest distance among OSRM's returned alternatives.

## Required production configuration
- Set `DATABASE_URL` and, if required by the provider, `DB_SSL=true`.
- Configure `GEOAPIFY_API_KEY` in Render Environment for commercial/production geocoding and routing. Do not expose it in frontend code.
- The public Photon and OSRM demo endpoints are best-effort fallbacks and do not provide a production SLA. For high-volume production, use a paid provider or self-host the geocoding/routing stack.
- OSM-derived map data requires visible OpenStreetMap attribution. Geoapify attribution is also displayed when using Geoapify.

## Validation
Run `npm test` for automated tests and `node --check server.js` for backend syntax validation.
