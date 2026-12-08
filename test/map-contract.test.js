const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const server = fs.readFileSync('server.js', 'utf8');
const customer = fs.readFileSync('public/index.html', 'utf8');

test('map APIs exist for autocomplete, reverse lookup, nearby places, routes and saved selections', () => {
  for (const route of [
    'app.get("/api/maps/search"',
    'app.get("/api/maps/reverse"',
    'app.get("/api/maps/nearby"',
    'app.get("/api/maps/route"',
    'app.post("/api/maps/selections"'
  ]) assert.ok(server.includes(route), route);
});

test('confirmed customer locations persist in PostgreSQL', () => {
  assert.ok(server.includes('CREATE TABLE IF NOT EXISTS customer_location_selections'));
  assert.ok(server.includes('CREATE TABLE IF NOT EXISTS customer_location_history'));
  assert.ok(server.includes('pickup_complete_address'));
  assert.ok(server.includes('dropoff_complete_address'));
  assert.ok(server.includes('route_geometry'));
  assert.ok(server.includes('req.body?.dropoff_confirmed!==true'));
});

test('customer has separate pickup and drop search with explicit drop confirmation', () => {
  assert.ok(customer.includes('id="pickup" type="text"'));
  assert.ok(customer.includes('id="dropoff"'));
  assert.ok(customer.includes('id="confirmDropLocationBtn"'));
  assert.ok(customer.includes('dropoff_confirmed:dropoffConfirmed'));
  assert.ok(customer.includes('searchPickupText'));
  assert.ok(customer.includes('searchDropoffText'));
});

test('browser does not call public geocoding or routing demo APIs directly', () => {
  for (const forbidden of [
    'nominatim.openstreetmap.org',
    'photon.komoot.io',
    'overpass-api.de/api/interpreter',
    'router.project-osrm.org'
  ]) assert.ok(!customer.includes(forbidden), forbidden);
  assert.ok(customer.includes('fetch("/api/maps/search?'));
  assert.ok(customer.includes('fetch("/api/maps/reverse?'));
  assert.ok(customer.includes('fetch("/api/maps/route?'));
});

test('server keeps Geoapify key on backend and has Hindi transliteration fallback', () => {
  assert.ok(server.includes('process.env.GEOAPIFY_API_KEY'));
  assert.ok(server.includes('function transliterateHindiToLatin'));
  assert.ok(!customer.includes('GEOAPIFY_API_KEY'));
});
