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

test('map search retries Photon when Geoapify is missing, empty or unavailable', () => {
  assert.ok(server.includes('async function fetchMapSearch(query,lat,lon)'));
  assert.ok(server.includes('https://api.geoapify.com/v1/geocode/autocomplete'));
  assert.ok(server.includes('https://photon.komoot.io/api/'));
  assert.ok(server.includes('Promise.allSettled(queries.map'));
  assert.ok(server.includes('function transliterateHindiToLatin'));
});

test('map cache failures do not block live autocomplete', () => {
  assert.ok(server.includes('Map search cache read skipped:'));
  assert.ok(server.includes('Map search cache write skipped:'));
  assert.ok(server.includes('Map Search सेवा से जवाब नहीं मिला।'));
});

test('customer autocomplete is debounced for pickup and drop', () => {
  assert.match(customer, /pickupSearchTimer=setTimeout\(searchPickupText,500\)/);
  assert.match(customer, /dropoffSearchTimer=setTimeout\(searchDropoffText,500\)/);
});

test('route distance and the approved per-kilometre rates are recalculated on the server', () => {
  assert.ok(server.includes('selectedRoute=await fetchRoadRoute(pickupLatitude,pickupLongitude,dropoffLatitude,dropoffLongitude,rideVehicleType==="auto"?"drive":"motorcycle")'));
  assert.ok(server.includes('Math.max(1, Math.ceil(routeDistanceKm)) * fareRate'));
  assert.ok(server.includes('bike_per_km_fare ?? 10'));
  assert.ok(server.includes('auto_per_km_fare ?? 12'));
  assert.ok(customer.includes('Math.max(1,Math.ceil(km))'));
});

test('booking requires a confirmed drop and valid coordinates before creation', () => {
  assert.ok(server.includes('req.body?.dropoff_confirmed!==true'));
  assert.ok(server.includes('Pickup और Drop दोनों Map पर चुनना जरूरी है।'));
  assert.ok(customer.includes('if(!dropoffConfirmed)'));
});


test('drop pin reverse-geocode responses cannot overwrite a newer selected drop location', () => {
  assert.ok(customer.includes('dropoffReverseSeq=0'));
  assert.ok(customer.includes('const reverseRequest=++dropoffReverseSeq'));
  assert.ok(customer.includes('reverseGeocodeDropoff(lat,lng,reverseRequest)'));
  assert.ok(customer.includes('if(request!==dropoffReverseSeq)return'));
});

test('fast local POI search merges nearby named businesses with geocoder suggestions', () => {
  assert.ok(server.includes('async function fetchLocalNamedPlaces(query,lat,lon)'));
  assert.ok(server.includes('Local POI autocomplete fallback:'));
  assert.ok(server.includes('Promise.allSettled(['));
  assert.ok(server.includes('shop="chemist"'));
  assert.ok(server.includes('amenity="hospital"'));
  assert.ok(server.includes('amenity="restaurant"'));
  assert.ok(server.includes('shop="convenience"'));
});
test('pickup and drop autocomplete use a 500ms debounce', () => {
  assert.match(customer, /pickupSearchTimer=setTimeout\(searchPickupText,500\)/);
  assert.match(customer, /dropoffSearchTimer=setTimeout\(searchDropoffText,500\)/);
});

test('GPS city scopes local search, maps and local ride endpoints', () => {
  assert.ok(server.includes('const SERVICE_AREAS='));
  assert.ok(server.includes('function getServiceArea(lat,lon)'));
  assert.ok(server.includes('startArea.id!==endArea.id'));
  assert.ok(server.includes('pickupArea.id!==dropoffArea.id'));
  assert.ok(customer.includes('function currentBookingServiceArea()'));
  assert.ok(customer.includes('dropArea.id!==activeArea.id'));
});

test('captain navigation uses an authenticated endpoint and labels fastest and shortest routes', () => {
  assert.ok(server.includes('app.get("/api/driver/navigation-route",requireDriver'));
  assert.ok(server.includes('const types=process.env.GEOAPIFY_API_KEY?["balanced","short"]:["balanced"]'));
  assert.ok(server.includes('types.map(type=>fetchRoadRoute(a[0],a[1],b[0],b[1],"motorcycle",type))'));
  assert.ok(server.includes('traffic_available:false'));
  assert.ok(customer.includes('dropArea.id!==activeArea.id'));
  const driver = fs.readFileSync('public/driver.html', 'utf8');
  assert.ok(driver.includes('/api/driver/navigation-route?'));
  assert.ok(driver.includes('route.fastest'));
  assert.ok(driver.includes('route.shortest'));
});

test('unsupported device GPS clears any stale manual pickup and drop selection', () => {
  assert.match(customer, /if\(source===\"device_gps\"\)\{customerGpsCoords=null;pickupCoords=null;pickupPlaceMetadata=null;dropoffCoords=null;dropoffPlaceMetadata=null;dropoffConfirmed=false;/);
});

test('captain navigation refreshes after meaningful GPS movement and supports manual refresh', () => {
  const driver = fs.readFileSync('public/driver.html', 'utf8');
  assert.ok(driver.includes('window.captainNavigationCache'));
  assert.ok(driver.includes('navigationDistanceMeters'));
  assert.ok(driver.includes('moved<120'));
  assert.ok(driver.includes('Date.now()-previous.savedAt<30000'));
  assert.ok(driver.includes('Route Refresh'));
  assert.ok(driver.includes('loadCaptainRoutes(true)'));
  assert.ok(driver.includes('window.captainMapInstances'));
});
 
test('captain navigation periodically checks GPS for rerouting while ride is active', () => {
  const driver = fs.readFileSync('public/driver.html', 'utf8');
  assert.ok(driver.includes('window.captainRouteRefreshTimers'));
  assert.ok(driver.includes('setInterval(()=>'));
  assert.ok(driver.includes('},15000)'));
  assert.ok(driver.includes('loadCaptainRoutes();'));
});


test("Intercity booking is limited to the fixed Ellenabad and Sirsa bus terminals", () => {
  assert.ok(server.includes('["ride", "parcel", "intercity"]'));
  assert.ok(server.includes('serviceType==="intercity"'));
  assert.ok(server.includes('Intercity अभी केवल Ellenabad Bus Stand ↔ Sirsa Bus Stand'));
  assert.ok(server.includes('["ride","intercity"].includes(serviceType)'));
  assert.ok(customer.includes('id="intercityModeBtn"'));
  assert.ok(customer.includes('id="intercityDirectionBtn"'));
  assert.ok(customer.includes('Sirsa → Ellenabad'));
  assert.ok(customer.includes('Ellenabad Bus Stand'));
  assert.ok(customer.includes('Sirsa Bus Terminal'));
  assert.ok(customer.includes('$("serviceType").value="intercity"'));
  assert.ok(customer.includes("const wasIntercity=$(\"serviceType\").value===\"intercity\""));
});


test('captain must be KYC-approved and provide valid GPS before going online', () => {
  const availability = server.slice(server.indexOf('app.post("/api/driver/availability"'), server.indexOf('// DRIVER ASSIGNED RIDES'));
  assert.ok(availability.includes('req.body?.online===true'));
  assert.ok(availability.includes('Number.isFinite(lat)'));
  assert.ok(availability.includes('lat < -90||lat > 90||lng < -180||lng > 180'));
  assert.ok(availability.includes('driverForKyc.kyc_status !== "approved"'));
  assert.ok(availability.includes('status=\'active\''));
});

test('online captain GPS is refreshed while browser GPS watch is active', () => {
  const driver = fs.readFileSync('public/driver.html', 'utf8');
  assert.ok(driver.includes('navigator.geolocation.watchPosition'));
  assert.ok(driver.includes('if(isOnline)sendAvailability(true)'));
  assert.ok(driver.includes('sendAvailability(true).catch'));
  assert.ok(server.includes("location_updated_at>NOW()-INTERVAL '90 seconds'"));
});

test('captain going offline clears coordinates so dispatch cannot use an old location', () => {
  const availability = server.slice(server.indexOf('app.post("/api/driver/availability"'), server.indexOf('// DRIVER ASSIGNED RIDES'));
  assert.ok(availability.includes('latitude=CASE WHEN $2 THEN $3::double precision ELSE NULL::double precision END'));
  assert.ok(availability.includes('longitude=CASE WHEN $2 THEN $4::double precision ELSE NULL::double precision END'));
  assert.ok(availability.includes('location_updated_at=CASE WHEN $2 THEN NOW() ELSE NULL END'));
});


test('captain offer expires after 30 seconds and dispatches to another eligible captain', () => {
  const dispatch = server.slice(server.indexOf('async function dispatchRideNow'), server.indexOf('// =====================================\n// ADMIN LOGIN'));
  assert.ok(dispatch.includes("offer_expires_at=NOW()+INTERVAL '30 seconds'"));
  assert.ok(dispatch.includes('attemptedDriverIds: tried'));
  assert.ok(dispatch.includes('dispatch_attempted_driver_ids=dispatch_attempted_driver_ids||jsonb_build_array(driver_id::text)'));
  assert.ok(dispatch.includes('async function expireAndRedispatch()'));
  assert.ok(server.includes('setInterval(() => expireAndRedispatch().catch'));
  assert.ok(server.includes('5000);'));
});

test('one captain cannot receive multiple active ride offers simultaneously', () => {
  const dispatch = server.slice(server.indexOf('async function dispatchRideNow'), server.indexOf('// =====================================\n// ADMIN LOGIN'));
  assert.ok(dispatch.includes("status IN ('accepted','started')"));
  assert.ok(dispatch.includes("(status='requested' AND offer_expires_at>NOW())"));
  assert.ok(dispatch.includes('busyDriverIds: [...busy]'));
  assert.ok(dispatch.includes('let dispatchQueue = Promise.resolve()'));
  assert.ok(dispatch.includes('pg_advisory_xact_lock'));
});


test('captain ride lifecycle enforces requested → accepted → started → completed transitions', () => {
  const start = server.indexOf('app.patch(\n  "/api/driver/rides/:id/status"');
  const end = server.indexOf('// DRIVER LIVE GPS LOCATION', start);
  const lifecycle = server.slice(start, end);
  assert.ok(lifecycle.includes('requested: "accepted"'));
  assert.ok(lifecycle.includes('accepted: "started"'));
  assert.ok(lifecycle.includes('started: "completed"'));
  assert.ok(lifecycle.includes('offer_expires_at > NOW()'));
  assert.ok(lifecycle.includes('status=$4'));
});

test('captain live GPS accepts only fresh valid coordinates for its own started ride', () => {
  const start = server.indexOf('"/api/driver/rides/:id/location"');
  const end = server.indexOf('//', start);
  const gps = server.slice(start, server.indexOf('app.', start + 10) > -1 ? server.indexOf('app.', start + 10) : start + 5000);
  assert.ok(gps.includes('latitude < -90 || latitude > 90'));
  assert.ok(gps.includes('longitude < -180 || longitude > 180'));
  assert.ok(gps.includes('Date.now() - positionTimestamp > 20000'));
  assert.ok(gps.includes("status='started'"));
  assert.ok(gps.includes('driver_id=$2'));
});

test('ride completion requires fresh GPS within 200 metres of the confirmed drop pin', () => {
  const start = server.indexOf('app.patch(\n  "/api/driver/rides/:id/status"');
  const end = server.indexOf('// DRIVER LIVE GPS LOCATION', start);
  const lifecycle = server.slice(start, end);
  assert.ok(lifecycle.includes('gpsAgeMs > 30000'));
  assert.ok(lifecycle.includes('distanceToDrop > 200'));
  assert.ok(lifecycle.includes('distanceMeters('));
});

test('customer tracking endpoint returns driver coordinates only after booking-token verification', () => {
  const start = server.indexOf('app.get("/api/rides/:id/tracking"');
  const end = server.indexOf('app.', start + 20);
  const tracking = server.slice(start, end > start ? end : start + 10000);
  assert.ok(tracking.includes('x-booking-token'));
  assert.ok(tracking.includes('customer_token_hash'));
  assert.ok(tracking.includes('driver_latitude'));
  assert.ok(tracking.includes('driver_longitude'));
});


test('captain app sends fresh GPS timestamp with each active ride location update', () => {
  const driver = fs.readFileSync('public/driver.html', 'utf8');
  assert.ok(driver.includes('"/location"'));
  assert.ok(driver.includes('position_timestamp:latestPosition.timestamp'));
  assert.ok(driver.includes('method:"PATCH"'));
});

test('captain ride history API does not expose customer mobile number', () => {
  const start = server.indexOf('app.get("/api/driver/rides"');
  const end = server.indexOf('// DRIVER EARNINGS', start);
  const history = server.slice(start, end);
  assert.ok(history.includes('SELECT id,customer_name,pickup,dropoff'));
  const sqlSelect = history.slice(history.indexOf('SELECT'), history.indexOf('return res.json(result.rows)'));
  assert.ok(!sqlSelect.includes('customer_phone'));
  assert.ok(history.includes('.map(({ customer_phone, ...ride }) => ride)'));
  const driver = fs.readFileSync('public/driver.html', 'utf8');
  assert.ok(!driver.includes('ride.customer_phone'));
});


test('captain ride history strips customer phone from the in-memory fallback too', () => {
  const start = server.indexOf('app.get("/api/driver/rides"');
  const end = server.indexOf('// DRIVER EARNINGS', start);
  const history = server.slice(start, end);
  assert.ok(history.includes('.map(({ customer_phone, ...ride }) => ride)'));
});


test('motorcycle route profile is used for bike bookings when Geoapify is configured', () => {
  assert.ok(server.includes('&mode="+travelMode+"&type="+(routeType==="short"?"short":"balanced")+"&details=instruction_details&lang=hi'));
  assert.ok(server.includes('rideVehicleType==="auto"?"drive":"motorcycle"'));
  assert.ok(server.includes('mode:"driving_fallback"'));
});

test('customer map route preview requests the profile matching selected vehicle', () => {
  const index = fs.readFileSync('public/index.html', 'utf8');
  assert.ok(index.includes('mode:selectedRideVehicleType==="auto"?"drive":"motorcycle"'));
  assert.ok(index.includes('bookingMiniRoutePoints'));
});

test('captain app reports GPS accuracy to help riders improve location quality', () => {
  const driver = fs.readFileSync('public/driver.html', 'utf8');
  assert.ok(driver.includes('position.coords.accuracy'));
  assert.ok(driver.includes('GPS बेहतर करें'));
});


test('customer live tracking reports road-based route distance and provider ETA', () => {
  const index = fs.readFileSync('public/index.html', 'utf8');
  assert.ok(index.includes('id="roadEtaInfo"'));
  assert.ok(index.includes('सीधी दूरी:'));
  assert.ok(index.includes('सड़क की दूरी:'));
  assert.ok(index.includes('data.duration_s'));
});


test('captain navigation renders turn-by-turn instructions returned by the routing provider', () => {
  const driver = fs.readFileSync('public/driver.html', 'utf8');
  assert.ok(driver.includes('route.instructions.slice(0,12)'));
  assert.ok(driver.includes('captain-turns'));
});


test('Ellenabad hybrid autocomplete combines the built-in GPS directory with online results', () => {
  assert.ok(customer.includes('getEllenabadLocalPlaceResults(raw,lat,lon,currentSeq)'));
  assert.ok(customer.includes('const results=[...(localResults||[]),...(data.results||[])'));
  assert.ok(customer.includes('const lat=Number(center?.latitude??29.4520),lon=Number(center?.longitude??74.6610)'));
  assert.ok(customer.includes('A local hit must not hide other useful online matches.'));
  assert.ok(!customer.includes('return localResults.slice(0,12)'));
});
