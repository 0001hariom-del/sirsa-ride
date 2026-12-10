require("dotenv").config();

const express = require("express");
const http = require("http");
const crypto = require("crypto");
const { Pool } = require("pg");
const path = require("path");
const webpush = require("web-push");

const app = express();
const server = http.createServer(app);


const port = process.env.PORT || 3000;
const SESSION_MS = 8 * 60 * 60 * 1000;

const ADMIN_COOKIE = "sirsa_admin_session";
const DRIVER_COOKIE = "sirsa_driver_session";

const sessionSecret =
  process.env.ADMIN_SESSION_SECRET || process.env.ADMIN_PASSWORD;

let pool = null;
let memoryRides = [];
let memoryDrivers = [];
let memoryWithdrawals = [];
let memorySupportTickets = [];
let memorySafetyIncidents = [];
const safetyIncidentRateLimits = new Map();
let memoryAppSettings = { bike_enabled:true, parcel_enabled:true, base_fare:99, per_km_fare:5, platform_commission_percent:15, service_areas:["Sirsa","Ellenabad"] };
const memoryRideTokens = new Map();
const memoryTripShares = new Map();
const memoryRouteDeviationState = new Map();

const loginAttempts = new Map();
const bookingRateLimits = new Map();

app.set("trust proxy", 1);
app.use(express.json({ limit: "18mb" }));
app.use(express.static(path.join(__dirname, "public")));

if (process.env.DATABASE_URL) {
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DB_SSL === "true"
      ? { rejectUnauthorized: false }
      : undefined
  });
}

const vapidPublicKey = String(process.env.VAPID_PUBLIC_KEY || "").trim();
const vapidPrivateKey = String(process.env.VAPID_PRIVATE_KEY || "").trim();
const vapidSubject = String(process.env.VAPID_SUBJECT || "").trim();
const pushConfigured = Boolean(vapidPublicKey && vapidPrivateKey && vapidSubject);
if (pushConfigured) {
  webpush.setVapidDetails(vapidSubject, vapidPublicKey, vapidPrivateKey);
}

function validPushSubscription(value) {
  if (!value || typeof value !== "object" ||
      typeof value.endpoint !== "string" ||
      !value.keys || typeof value.keys.p256dh !== "string" ||
      typeof value.keys.auth !== "string") return false;
  try {
    const endpoint = new URL(value.endpoint);
    const host = endpoint.hostname.toLowerCase();
    const trustedHost =
      host === "fcm.googleapis.com" ||
      host.endsWith(".googleapis.com") ||
      host === "updates.push.services.mozilla.com" ||
      host.endsWith(".push.apple.com") ||
      host.endsWith(".notify.windows.com") ||
      host === "wns.windows.com";
    return endpoint.protocol === "https:" &&
      (!endpoint.port || endpoint.port === "443") &&
      trustedHost;
  } catch (_) { return false; }
}

async function sendPush(subscription, payload, subscriptionId) {
  if (!pushConfigured || !subscription) return false;
  try {
    await webpush.sendNotification(subscription, JSON.stringify(payload), { TTL: 60 * 60 });
    return true;
  } catch (error) {
    if (error.statusCode === 404 || error.statusCode === 410) {
      if (pool && subscriptionId) {
        await pool.query("DELETE FROM push_subscriptions WHERE id=$1", [subscriptionId]).catch(() => {});
      }
      return false;
    }
    console.error("Web Push delivery failed:", error.statusCode || error.message);
    return false;
  }
}

async function notifyCaptain(driverId, payload) {
  if (!pool || !pushConfigured || !driverId) return;
  try {
    const result = await pool.query(
      "SELECT id,subscription FROM push_subscriptions WHERE role='captain' AND driver_id=$1",
      [driverId]
    );
    await Promise.all(result.rows.map(row => sendPush(row.subscription, payload, row.id)));
  } catch (error) {
    console.error("Captain push lookup failed:", error.message);
  }
}

async function notifyAdmin(payload) {
  if (!pool || !pushConfigured) return;
  try {
    const result = await pool.query("SELECT id,subscription FROM push_subscriptions WHERE role='admin'");
    await Promise.all(result.rows.map(row => sendPush(row.subscription,payload,row.id)));
  } catch (error) { console.error("Admin push lookup failed:",error.message); }
}

async function notifyCustomerRide(rideId, payload) {
  if (!pool || !pushConfigured || !rideId) return;
  try {
    const result = await pool.query(
      "SELECT id,subscription FROM push_subscriptions WHERE role='customer' AND ride_id=$1",
      [rideId]
    );
    await Promise.all(result.rows.map(row => sendPush(row.subscription, payload, row.id)));
  } catch (error) {
    console.error("Customer push lookup failed:", error.message);
  }
}

// =====================================
// SECURITY HELPERS
// =====================================

function distanceMeters(lat1, lon1, lat2, lon2) {
  const toRad = value => value * Math.PI / 180;
  const earthRadius = 6371000;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a = Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) *
    Math.sin(dLon / 2) ** 2;
  return earthRadius * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function distanceToRouteMeters(latitude, longitude, coordinates) {
  if (!Array.isArray(coordinates) || coordinates.length < 2) return null;
  const lat0 = latitude * Math.PI / 180, scaleX = 111320 * Math.cos(lat0), scaleY = 110540;
  const px = longitude * scaleX, py = latitude * scaleY; let minimum = Infinity;
  for (let i=1;i<coordinates.length;i++) {
    const a=coordinates[i-1], b=coordinates[i];
    if (!Array.isArray(a)||!Array.isArray(b)||![a[0],a[1],b[0],b[1]].every(v=>Number.isFinite(Number(v)))) continue;
    const ax=Number(a[0])*scaleX, ay=Number(a[1])*scaleY, bx=Number(b[0])*scaleX, by=Number(b[1])*scaleY;
    const dx=bx-ax, dy=by-ay, len=dx*dx+dy*dy;
    const t=len?Math.max(0,Math.min(1,((px-ax)*dx+(py-ay)*dy)/len)):0;
    minimum=Math.min(minimum,Math.hypot(px-(ax+t*dx),py-(ay+t*dy)));
  }
  return Number.isFinite(minimum)?minimum:null;
}
function safeEqual(a, b) {
  const x = Buffer.from(String(a || ""));
  const y = Buffer.from(String(b || ""));

  if (x.length !== y.length) return false;

  return crypto.timingSafeEqual(x, y);
}

function sign(value) {
  return crypto
    .createHmac("sha256", sessionSecret || "missing-secret")
    .update(value)
    .digest("base64url");
}

function makeSession(data) {
  const payload = Buffer.from(JSON.stringify({
    ...data,
    exp: Date.now() + SESSION_MS
  })).toString("base64url");

  return payload + "." + sign(payload);
}

function readCookie(req, name) {
  const cookies = (req.headers.cookie || "").split(";");

  const item = cookies.find(c =>
    c.trim().startsWith(name + "=")
  );

  return item
    ? decodeURIComponent(item.trim().slice(name.length + 1))
    : "";
}

function readSession(req, cookieName, role) {
  const token = readCookie(req, cookieName);
  const parts = token.split(".");

  if (parts.length !== 2) throw new Error("Invalid session");

  const [payload, signature] = parts;

  if (!safeEqual(signature, sign(payload))) {
    throw new Error("Invalid signature");
  }

  const data = JSON.parse(
    Buffer.from(payload, "base64url").toString()
  );

  if (data.role !== role || !data.exp || data.exp < Date.now()) {
    throw new Error("Session expired");
  }

  return data;
}

function setCookie(res, name, token) {
  res.setHeader(
    "Set-Cookie",
    `${name}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Strict; Secure; Max-Age=${SESSION_MS / 1000}`
  );
}

function clearCookie(res, name) {
  res.setHeader(
    "Set-Cookie",
    `${name}=; HttpOnly; Path=/; SameSite=Strict; Secure; Max-Age=0`
  );
}

function requireAdmin(req, res, next) {
  if (!process.env.ADMIN_PASSWORD || !sessionSecret) {
    return res.status(503).json({
      error: "Admin login is not configured"
    });
  }

  try {
    readSession(req, ADMIN_COOKIE, "admin");
    next();
  } catch {
    res.status(401).json({
      error: "Admin login required"
    });
  }
}

async function requireDriver(req, res, next) {
  if (!sessionSecret) return res.status(503).json({ error: "Driver login is not configured" });
  try {
    const data = readSession(req, DRIVER_COOKIE, "driver");
    const driver = await getDriver(String(data.driverId));
    if (!driver || driver.status !== "active") {
      clearCookie(res, DRIVER_COOKIE);
      return res.status(403).json({
        error: driver?.status === "cancelled"
          ? "Captain ID permanently cancelled. Admin से संपर्क करें।"
          : "Captain ID suspended. Admin से संपर्क करें।"
      });
    }
    req.driverId = String(data.driverId);
    next();
  } catch {
    res.status(401).json({ error: "Driver login required" });
  }
}

function checkLoginLimit(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);

  if (!entry || now - entry.started > 15 * 60 * 1000) {
    loginAttempts.set(ip, { started: now, count: 1 });
    return true;
  }

  entry.count++;
  return entry.count <= 10;
}

// PIN HASHING

function hashPin(pin, salt) {
  return crypto.scryptSync(pin, salt, 64).toString("hex");
}

function makePinHash(pin) {
  const salt = crypto.randomBytes(16).toString("hex");

  return {
    pin_salt: salt,
    pin_hash: hashPin(pin, salt)
  };
}

function validPin(pin) {
  return /^[0-9]{4,6}$/.test(String(pin || ""));
}

// =====================================
// DATABASE
// =====================================

async function initDb() {
  if (!pool) return;

  await pool.query(`
    CREATE TABLE IF NOT EXISTS rides (
      id BIGSERIAL PRIMARY KEY,
      customer_name TEXT NOT NULL,
      pickup TEXT NOT NULL,
      dropoff TEXT NOT NULL,
      driver_name TEXT,
      status TEXT NOT NULL DEFAULT 'requested',
      fare INTEGER NOT NULL DEFAULT 99,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ride_customer_tokens (
      ride_id BIGINT PRIMARY KEY REFERENCES rides(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS trip_share_links (
      token_hash TEXT PRIMARY KEY,
      ride_id BIGINT NOT NULL REFERENCES rides(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query("CREATE INDEX IF NOT EXISTS trip_share_links_ride_idx ON trip_share_links(ride_id,expires_at)");


  await pool.query(`
    CREATE TABLE IF NOT EXISTS drivers (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      phone TEXT NOT NULL UNIQUE,
      vehicle_type TEXT NOT NULL,
      vehicle_number TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    ALTER TABLE rides
    ADD COLUMN IF NOT EXISTS driver_id BIGINT
    REFERENCES drivers(id) ON DELETE SET NULL
  `);

  await pool.query(`
    ALTER TABLE drivers
    ADD COLUMN IF NOT EXISTS pin_hash TEXT
  `);

  await pool.query(`
    ALTER TABLE drivers
    ADD COLUMN IF NOT EXISTS pin_salt TEXT
  `);
  await pool.query(`ALTER TABLE drivers ADD COLUMN IF NOT EXISTS is_online BOOLEAN NOT NULL DEFAULT FALSE`);
  await pool.query(`ALTER TABLE drivers ADD COLUMN IF NOT EXISTS latitude DOUBLE PRECISION`);
  await pool.query(`ALTER TABLE drivers ADD COLUMN IF NOT EXISTS longitude DOUBLE PRECISION`);
  await pool.query(`ALTER TABLE drivers ADD COLUMN IF NOT EXISTS location_updated_at TIMESTAMPTZ`);
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS upi_id TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS kyc_status TEXT NOT NULL DEFAULT 'pending'");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS kyc_note TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS rc_front TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS rc_back TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS number_plate_photo TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS dl_front TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS dl_back TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS selfie_photo TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS aadhaar_front TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS aadhaar_back TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS daily_selfie TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS daily_selfie_date TEXT");
  await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS daily_verification_status TEXT");
  await pool.query("CREATE TABLE IF NOT EXISTS captain_withdrawals (id BIGSERIAL PRIMARY KEY, driver_id BIGINT NOT NULL REFERENCES drivers(id) ON DELETE CASCADE, amount INTEGER NOT NULL CHECK (amount > 0), upi_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','paid','rejected')), payment_reference TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), processed_at TIMESTAMPTZ)");
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS dispatch_attempted_driver_ids JSONB NOT NULL DEFAULT '[]'::jsonb`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS offer_expires_at TIMESTAMPTZ`);
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS payment_method TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS payment_status TEXT NOT NULL DEFAULT 'unpaid'");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS razorpay_order_id TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS razorpay_payment_id TEXT");

  // LIVE GPS COLUMNS

  await pool.query(`
    ALTER TABLE rides
    ADD COLUMN IF NOT EXISTS driver_latitude DOUBLE PRECISION
  `);

  await pool.query(`
    ALTER TABLE rides
    ADD COLUMN IF NOT EXISTS driver_longitude DOUBLE PRECISION
  `);

  await pool.query(`
    ALTER TABLE rides
    ADD COLUMN IF NOT EXISTS driver_location_updated_at TIMESTAMPTZ
  `);

  // CUSTOMER PICKUP MAP COORDINATES

  await pool.query(`
    ALTER TABLE rides
    ADD COLUMN IF NOT EXISTS pickup_latitude DOUBLE PRECISION
  `);

  await pool.query(`
    ALTER TABLE rides
    ADD COLUMN IF NOT EXISTS pickup_longitude DOUBLE PRECISION
  `);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS dropoff_latitude DOUBLE PRECISION`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS dropoff_longitude DOUBLE PRECISION`);
  await pool.query(`ALTER TABLE rides ADD COLUMN IF NOT EXISTS route_distance_km DOUBLE PRECISION`);
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS route_geometry JSONB");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS route_deviation_streak INTEGER NOT NULL DEFAULT 0");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS route_deviation_last_alert_at TIMESTAMPTZ");
  await pool.query("ALTER TABLE safety_incidents DROP CONSTRAINT IF EXISTS safety_incidents_incident_type_check");
  await pool.query("ALTER TABLE safety_incidents ADD CONSTRAINT safety_incidents_incident_type_check CHECK (incident_type IN ('emergency','accident','unsafe','route_deviation'))");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS service_type TEXT NOT NULL DEFAULT 'ride'");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS package_category TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS package_weight_kg NUMERIC(7,2)");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS package_dimensions TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS receiver_name TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS receiver_phone TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS delivery_stops JSONB NOT NULL DEFAULT '[]'::jsonb");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS delivery_instructions TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS is_fragile BOOLEAN NOT NULL DEFAULT FALSE");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS customer_phone TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS customer_phone TEXT");
  await pool.query(`CREATE TABLE IF NOT EXISTS support_tickets (
    id BIGSERIAL PRIMARY KEY,
    ride_id BIGINT NOT NULL REFERENCES rides(id) ON DELETE CASCADE,
    customer_name TEXT NOT NULL,
    category TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_progress','resolved')),
    admin_note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS safety_incidents (
    id BIGSERIAL PRIMARY KEY,
    ride_id BIGINT NOT NULL REFERENCES rides(id) ON DELETE CASCADE,
    reported_by TEXT NOT NULL CHECK (reported_by IN ('customer','captain')),
    reporter_id TEXT,
    incident_type TEXT NOT NULL CHECK (incident_type IN ('emergency','accident','unsafe')),
    message TEXT NOT NULL DEFAULT '',
    latitude DOUBLE PRECISION,
    longitude DOUBLE PRECISION,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved')),
    admin_note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
  `);
  await pool.query(`CREATE INDEX IF NOT EXISTS safety_incidents_status_created_idx ON safety_incidents(status,created_at DESC)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS app_settings (id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id=1), settings JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS push_subscriptions (
    id BIGSERIAL PRIMARY KEY,
    endpoint TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('customer','captain')),
    ride_id BIGINT REFERENCES rides(id) ON DELETE CASCADE,
    driver_id BIGINT REFERENCES drivers(id) ON DELETE CASCADE,
    subscription JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query("ALTER TABLE push_subscriptions DROP CONSTRAINT IF EXISTS push_subscriptions_role_check");
  await pool.query("ALTER TABLE push_subscriptions ADD CONSTRAINT push_subscriptions_role_check CHECK (role IN ('customer','captain','admin'))");
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS push_subscriptions_target_unique
    ON push_subscriptions (endpoint, role, COALESCE(ride_id,0), COALESCE(driver_id,0))`);
  await pool.query(`INSERT INTO app_settings (id,settings) VALUES (1,$1::jsonb) ON CONFLICT (id) DO NOTHING`,[JSON.stringify(memoryAppSettings)]);
}

// Verify Firebase ID tokens against Google's Identity Toolkit before accepting bookings.
async function verifyFirebaseCustomerToken(idToken) {
 const apiKey = "AIzaSyB7-WrxDlWROMVZkPdtdMLqYgPwmNqfrJc";
 const response = await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" + apiKey, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ idToken }),
  signal: AbortSignal.timeout(8000)
 });
 if (!response.ok) throw new Error("Firebase token verification failed");
 const data = await response.json();
 const user = data.users && data.users[0];
 if (!user || user.emailVerified === false || !user.phoneNumber || user.disabled) {
  throw new Error("Verified mobile number required");
 }
 return user;
}

// =====================================
// DATA HELPERS
// =====================================

async function allRides() {
  if (pool) {
    const result = await pool.query(
      "SELECT * FROM rides ORDER BY created_at DESC LIMIT 100"
    );
    return result.rows;
  }

  return memoryRides;
}

async function allDrivers() {
  if (pool) {
    const result = await pool.query(
      `SELECT id, name, phone, vehicle_type,
       vehicle_number, status, kyc_status, kyc_note, rc_front, rc_back,
       number_plate_photo, dl_front, dl_back, selfie_photo, aadhaar_front, aadhaar_back,
       daily_selfie, daily_selfie_date, daily_verification_status, is_online, latitude, longitude, created_at
       FROM drivers ORDER BY created_at DESC`
    );
    return result.rows;
  }

  return memoryDrivers.map(({ pin_hash, pin_salt, ...driver }) => driver);
}

async function getDriver(id) {
  if (pool) { const result=await pool.query("SELECT * FROM drivers WHERE id=$1",[id]); return result.rows[0]; }
  return memoryDrivers.find(d=>String(d.id)===String(id));
}
function distanceKm(aLat,aLng,bLat,bLng) {
  const rad=v=>v*Math.PI/180,dLat=rad(bLat-aLat),dLng=rad(bLng-aLng);
  const x=Math.sin(dLat/2)**2+Math.cos(rad(aLat))*Math.cos(rad(bLat))*Math.sin(dLng/2)**2;
  return 6371*2*Math.atan2(Math.sqrt(x),Math.sqrt(1-x));
}
async function dispatchRideNow(rideId) {
  // A database advisory transaction lock serializes dispatch across every app instance,
  // not just requests handled by this Node.js process.
  if (pool) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock($1)", [73190421]);
      const rideResult = await client.query(
        "SELECT * FROM rides WHERE id=$1 AND status='requested' AND driver_id IS NULL FOR UPDATE",
        [rideId]
      );
      const ride = rideResult.rows[0];
      if (!ride || ride.pickup_latitude == null || ride.pickup_longitude == null) {
        await client.query("COMMIT");
        return null;
      }

      const busyRows = await client.query(
        "SELECT DISTINCT driver_id FROM rides WHERE driver_id IS NOT NULL AND (status IN ('accepted','started') OR (status='requested' AND offer_expires_at>NOW()))"
      );
      const busy = new Set(busyRows.rows.map(row => String(row.driver_id)));
      const candidateRows = await client.query(
        `SELECT id,name,latitude,longitude FROM drivers
         WHERE status='active' AND kyc_status='approved' AND is_online=TRUE
           AND latitude IS NOT NULL AND longitude IS NOT NULL
           AND location_updated_at>NOW()-INTERVAL '90 seconds'
           AND LOWER(vehicle_type)='bike'`
      );
      const tried = Array.isArray(ride.dispatch_attempted_driver_ids)
        ? ride.dispatch_attempted_driver_ids.map(String) : [];
      const eligible = candidateRows.rows
        .filter(driver => !busy.has(String(driver.id)) && !tried.includes(String(driver.id)))
        .map(driver => ({
          ...driver,
          distance: distanceKm(
            Number(ride.pickup_latitude), Number(ride.pickup_longitude),
            Number(driver.latitude), Number(driver.longitude)
          )
        }))
        .filter(driver => Number.isFinite(driver.distance) && driver.distance <= 25)
        .sort((a, b) => a.distance - b.distance);
      const nearest = eligible[0];
      if (!nearest) {
        await client.query("COMMIT");
        return null;
      }

      const assigned = await client.query(
        `UPDATE rides
         SET driver_id=$2,driver_name=$3,offer_expires_at=NOW()+INTERVAL '30 seconds'
         WHERE id=$1 AND status='requested' AND driver_id IS NULL
         RETURNING *`,
        [rideId, nearest.id, nearest.name]
      );
      await client.query("COMMIT");
      const assignedRide=assigned.rows[0] || null;
      if(assignedRide) {
        void notifyCaptain(nearest.id, {
          title:"Sirsa Ride · नई Booking",
          body:"Booking #"+assignedRide.id+" आपके पास आई है। 30 सेकंड में Accept या Reject करें।",
          url:"/driver.html",
          tag:"sirsa-captain-ride-"+assignedRide.id,
          kind:"captain"
        });
      }
      return assignedRide;
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }

  let ride = memoryRides.find(r =>
    String(r.id) === String(rideId) && r.status === 'requested' && !r.driver_id
  );
  if (!ride || ride.pickup_latitude == null || ride.pickup_longitude == null) return null;
  const busy = new Set();
  memoryRides.filter(r => r.driver_id &&
    (['accepted','started'].includes(r.status) ||
     (r.status === 'requested' && r.offer_expires_at &&
      new Date(r.offer_expires_at).getTime() > Date.now()))
  ).forEach(r => busy.add(String(r.driver_id)));
  const candidates = memoryDrivers.filter(d =>
    d.status === 'active' && d.kyc_status === 'approved' && d.is_online &&
    d.latitude != null && d.longitude != null &&
    Date.now() - new Date(d.location_updated_at || 0).getTime() < 90000 &&
    String(d.vehicle_type).toLowerCase() === 'bike'
  );
  const tried = Array.isArray(ride.dispatch_attempted_driver_ids)
    ? ride.dispatch_attempted_driver_ids.map(String) : [];
  const eligible = candidates
    .filter(d => !busy.has(String(d.id)) && !tried.includes(String(d.id)))
    .map(d => ({
      ...d,
      distance: distanceKm(
        Number(ride.pickup_latitude), Number(ride.pickup_longitude),
        Number(d.latitude), Number(d.longitude)
      )
    }))
    .filter(d => Number.isFinite(d.distance) && d.distance <= 25)
    .sort((a, b) => a.distance - b.distance);
  const nearest = eligible[0];
  if (!nearest) return null;
  ride = memoryRides.find(r =>
    String(r.id) === String(rideId) && r.status === 'requested' && !r.driver_id
  );
  if (!ride) return null;
  ride.driver_id = nearest.id;
  ride.driver_name = nearest.name;
  ride.offer_expires_at = new Date(Date.now() + 30000).toISOString();
  void notifyCaptain(nearest.id, {
    title:"Sirsa Ride · नई Booking",
    body:"Booking #"+ride.id+" आपके पास आई है। 30 सेकंड में Accept या Reject करें।",
    url:"/driver.html",
    tag:"sirsa-captain-ride-"+ride.id,
    kind:"captain"
  });
  return ride;
}

// Serialize dispatch decisions so one online driver is not offered two rides at once.
let dispatchQueue = Promise.resolve();
async function dispatchRide(rideId) {
  const task = dispatchQueue.then(() => dispatchRideNow(rideId));
  dispatchQueue = task.catch(() => null);
  return task;
}

async function expireAndRedispatch(){
  let expired=[];
  if(pool)expired=(await pool.query(`UPDATE rides SET dispatch_attempted_driver_ids=dispatch_attempted_driver_ids||jsonb_build_array(driver_id::text),driver_id=NULL,driver_name=NULL,offer_expires_at=NULL WHERE status='requested' AND driver_id IS NOT NULL AND offer_expires_at<NOW() RETURNING id`)).rows;
  else memoryRides.forEach(r=>{if(r.status==='requested'&&r.driver_id&&r.offer_expires_at&&new Date(r.offer_expires_at).getTime()<Date.now()){r.dispatch_attempted_driver_ids=[...(r.dispatch_attempted_driver_ids||[]),String(r.driver_id)];r.driver_id=null;r.driver_name=null;r.offer_expires_at=null;expired.push({id:r.id});}});
  for(const item of expired)await dispatchRide(item.id);
}

// =====================================
// ADMIN LOGIN
// =====================================

app.post("/api/admin/login", (req, res) => {
  if (!process.env.ADMIN_PASSWORD || !sessionSecret) {
    return res.status(503).json({
      error: "Admin password is not configured"
    });
  }

  const ip = req.ip || "unknown";

  if (!checkLoginLimit(ip)) {
    return res.status(429).json({
      error: "Too many attempts. Try again later."
    });
  }

  const password = String(req.body?.password || "");

  if (!safeEqual(password, process.env.ADMIN_PASSWORD)) {
    return res.status(401).json({
      error: "Incorrect password"
    });
  }

  loginAttempts.delete(ip);

  setCookie(
    res,
    ADMIN_COOKIE,
    makeSession({ role: "admin" })
  );

  res.json({ ok: true, message: "Admin login successful" });
});

app.get("/api/admin/me", requireAdmin, (_req, res) => {
  res.json({ ok: true, role: "admin" });
});

app.post("/api/admin/logout", requireAdmin, (_req, res) => {
  clearCookie(res, ADMIN_COOKIE);
  res.json({ ok: true });
});

// =====================================
// ADMIN DASHBOARD
// =====================================

app.get("/api/admin/rides", requireAdmin, async (_req, res) => {
  try {
    res.json(await allRides());
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Could not load rides" });
  }
});

app.get("/api/admin/summary", requireAdmin, async (_req, res) => {
  try {
    if (pool) {
      const result = await pool.query(`
        SELECT
          COUNT(*)::int AS total,
          COUNT(*) FILTER (WHERE status='requested')::int AS requested,
          COUNT(*) FILTER (WHERE status='accepted')::int AS accepted,
          COUNT(*) FILTER (WHERE status='started')::int AS started,
          COUNT(*) FILTER (WHERE status='completed')::int AS completed,
          COUNT(*) FILTER (WHERE status='cancelled')::int AS cancelled,
          COALESCE(SUM(fare) FILTER (WHERE status='completed'),0)::int AS earnings
        FROM rides
      `);

      return res.json(result.rows[0]);
    }

    const summary = {
      total: memoryRides.length,
      requested: 0,
      accepted: 0,
      started: 0,
      completed: 0,
      cancelled: 0,
      earnings: 0
    };

    for (const ride of memoryRides) {
      if (summary[ride.status] !== undefined) {
        summary[ride.status]++;
      }

      if (ride.status === "completed") {
        summary.earnings += Number(ride.fare || 0);
      }
    }

    res.json(summary);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Could not load summary" });
  }
});

app.get("/api/admin/captain-stats", requireAdmin, async (_req,res) => {
  try {
    if (pool) {
      const result = await pool.query(`
        SELECT d.id,d.name,d.status,d.is_online,
          COUNT(r.id)::int AS total_rides,
          COUNT(r.id) FILTER (WHERE r.status='completed')::int AS completed_rides,
          COUNT(r.id) FILTER (WHERE r.status='cancelled')::int AS cancelled_rides,
          COUNT(r.id) FILTER (WHERE r.status='started')::int AS ongoing_rides,
          COUNT(r.id) FILTER (WHERE r.created_at >= date_trunc('day', NOW() AT TIME ZONE 'Asia/Kolkata') AT TIME ZONE 'Asia/Kolkata')::int AS today_rides
        FROM drivers d LEFT JOIN rides r ON r.driver_id=d.id
        GROUP BY d.id,d.name,d.status,d.is_online
        ORDER BY total_rides DESC,d.name ASC
      `);
      return res.json(result.rows);
    }
    const stats = memoryDrivers.map(driver => {
      const own = memoryRides.filter(ride => String(ride.driver_id) === String(driver.id));
      const today = new Date().toLocaleDateString("en-CA", {timeZone:"Asia/Kolkata"});
      return {
        id:driver.id,name:driver.name,status:driver.status,is_online:Boolean(driver.is_online),
        total_rides:own.length,
        completed_rides:own.filter(r=>r.status==="completed").length,
        cancelled_rides:own.filter(r=>r.status==="cancelled").length,
        ongoing_rides:own.filter(r=>r.status==="started").length,
        today_rides:own.filter(r=>r.created_at && new Date(r.created_at).toLocaleDateString("en-CA",{timeZone:"Asia/Kolkata"})===today).length
      };
    });
    res.json(stats);
  } catch(error) {
    console.error(error);
    res.status(500).json({error:"Could not load captain ride statistics"});
  }
});

app.get("/api/admin/withdrawals", requireAdmin, async (_req,res) => {
  try {
    if(pool) {
      const result=await pool.query("SELECT w.id,w.driver_id,d.name AS driver_name,d.phone AS driver_phone,w.amount,w.upi_id,w.status,w.payment_reference,w.created_at,w.processed_at FROM captain_withdrawals w JOIN drivers d ON d.id=w.driver_id ORDER BY CASE WHEN w.status='pending' THEN 0 ELSE 1 END,w.created_at DESC LIMIT 200");
      return res.json(result.rows);
    }
    res.json(memoryWithdrawals.map(w=>{
      const driver=memoryDrivers.find(d=>String(d.id)===String(w.driver_id))||{};
      return {...w,driver_name:driver.name||"Captain",driver_phone:driver.phone||""};
    }).sort((x,y)=>new Date(y.created_at)-new Date(x.created_at)));
  } catch(error) {
    console.error(error);
    res.status(500).json({error:"Could not load withdrawal requests"});
  }
});

app.patch("/api/admin/withdrawals/:id", requireAdmin, async (req,res) => {
  const id=String(req.params.id||"");
  const status=String(req.body?.status||"");
  const reference=String(req.body?.payment_reference||"").trim();
  if(!/^[0-9]+$/.test(id)||!["paid","rejected"].includes(status)) return res.status(400).json({error:"Invalid withdrawal update"});
  if(status==="paid"&&reference.length<4) return res.status(400).json({error:"Paid mark करने के लिए UTR/Transaction Reference दर्ज करें।"});
  try {
    if(pool) {
      const result=await pool.query("UPDATE captain_withdrawals SET status=$2,payment_reference=$3,processed_at=NOW() WHERE id=$1 AND status='pending' RETURNING id,status,payment_reference,processed_at",[id,status,status==="paid"?reference:null]);
      if(!result.rowCount) return res.status(409).json({error:"यह request पहले ही process हो चुकी है।"});
      return res.json({ok:true,withdrawal:result.rows[0]});
    }
    const item=memoryWithdrawals.find(w=>String(w.id)===id&&w.status==="pending");
    if(!item) return res.status(409).json({error:"यह request पहले ही process हो चुकी है।"});
    item.status=status;item.payment_reference=status==="paid"?reference:null;item.processed_at=new Date().toISOString();
    return res.json({ok:true,withdrawal:item});
  } catch(error) {
    console.error(error);
    res.status(500).json({error:"Could not update withdrawal request"});
  }
});

// =====================================
// CUSTOMER SUPPORT TICKETS
// =====================================
app.post("/api/rides/:id/support", async (req,res) => {
  const rideId=String(req.params.id||"");
  const token=String(req.headers["x-booking-token"]||"");
  const category=String(req.body?.category||"").trim().slice(0,60);
  const message=String(req.body?.message||"").trim().slice(0,1500);
  if(!/^[0-9]+$/.test(rideId)) return res.status(400).json({error:"Invalid Booking ID"});
  if(token.length<40||token.length>100) return res.status(403).json({error:"Booking access token जरूरी है।"});
  if(!["captain","payment","safety","parcel","other"].includes(category)) return res.status(400).json({error:"कृपया complaint category चुनें।"});
  if(message.length<10) return res.status(400).json({error:"कृपया कम से कम 10 अक्षरों में समस्या लिखें।"});
  try {
    const tokenHash=crypto.createHash("sha256").update(token).digest("hex");
    let ride=null;
    if(pool){
      const result=await pool.query(`SELECT r.id,r.customer_name,t.token_hash FROM rides r
        JOIN ride_customer_tokens t ON t.ride_id=r.id WHERE r.id=$1`,[rideId]);
      ride=result.rows[0];
      if(!ride||!safeEqual(ride.token_hash||"",tokenHash)) return res.status(404).json({error:"Booking नहीं मिली या access token गलत है।"});
      const saved=await pool.query(`INSERT INTO support_tickets (ride_id,customer_name,category,message)
        VALUES ($1,$2,$3,$4) RETURNING id,ride_id,category,message,status,created_at`,
        [rideId,ride.customer_name,category,message]);
      return res.status(201).json({ok:true,ticket:saved.rows[0]});
    }
    ride=memoryRides.find(x=>String(x.id)===rideId);
    if(!ride||!safeEqual(memoryRideTokens.get(rideId)||"",tokenHash)) return res.status(404).json({error:"Booking नहीं मिली या access token गलत है।"});
    const ticket={id:Date.now(),ride_id:Number(rideId),customer_name:ride.customer_name,category,message,status:"open",admin_note:null,created_at:new Date().toISOString()};
    memorySupportTickets.unshift(ticket);
    return res.status(201).json({ok:true,ticket});
  } catch(error){console.error("Support ticket create error:",error);res.status(500).json({error:"Complaint दर्ज नहीं हो पाई।"});}
});

app.get("/api/rides/:id/support", async (req,res) => {
  const rideId=String(req.params.id||""),token=String(req.headers["x-booking-token"]||"");
  if(!/^[0-9]+$/.test(rideId)||token.length<40||token.length>100) return res.status(403).json({error:"Booking access token जरूरी है।"});
  try{
    const tokenHash=crypto.createHash("sha256").update(token).digest("hex");
    if(pool){
      const access=await pool.query("SELECT token_hash FROM ride_customer_tokens WHERE ride_id=$1",[rideId]);
      if(!access.rows[0]||!safeEqual(access.rows[0].token_hash,tokenHash)) return res.status(404).json({error:"Booking access नहीं मिला।"});
      const result=await pool.query("SELECT id,ride_id,category,message,status,admin_note,created_at,updated_at FROM support_tickets WHERE ride_id=$1 ORDER BY created_at DESC",[rideId]);
      return res.json(result.rows);
    }
    if(!memoryRides.some(x=>String(x.id)===rideId)||!safeEqual(memoryRideTokens.get(rideId)||"",tokenHash)) return res.status(404).json({error:"Booking access नहीं मिला।"});
    return res.json(memorySupportTickets.filter(x=>String(x.ride_id)===rideId));
  }catch(error){console.error(error);res.status(500).json({error:"Complaints लोड नहीं हो सकीं।"});}
});

app.get("/api/admin/support", requireAdmin, async (_req,res)=>{
  try{
    if(pool){
      const result=await pool.query(`SELECT id,ride_id,customer_name,category,message,status,admin_note,created_at,updated_at
        FROM support_tickets ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 ELSE 2 END,created_at DESC LIMIT 300`);
      return res.json(result.rows);
    }
    return res.json(memorySupportTickets);
  }catch(error){console.error(error);res.status(500).json({error:"Support tickets लोड नहीं हो सके।"});}
});

app.patch("/api/admin/support/:id", requireAdmin, async (req,res)=>{
  const id=String(req.params.id||""),status=String(req.body?.status||""),note=String(req.body?.admin_note||"").trim().slice(0,1000);
  if(!/^[0-9]+$/.test(id)||!["open","in_progress","resolved"].includes(status)) return res.status(400).json({error:"Invalid support update"});
  try{
    if(pool){
      const result=await pool.query("UPDATE support_tickets SET status=$2,admin_note=$3,updated_at=NOW() WHERE id=$1 RETURNING id,status,admin_note,updated_at",[id,status,note||null]);
      if(!result.rowCount)return res.status(404).json({error:"Ticket नहीं मिला।"});
      return res.json({ok:true,ticket:result.rows[0]});
    }
    const ticket=memorySupportTickets.find(x=>String(x.id)===id);
    if(!ticket)return res.status(404).json({error:"Ticket नहीं मिला।"});
    Object.assign(ticket,{status,admin_note:note||null,updated_at:new Date().toISOString()});
    return res.json({ok:true,ticket});
  }catch(error){console.error(error);res.status(500).json({error:"Support ticket update नहीं हुआ।"});}
});

// =====================================
// SECURE LIVE TRIP SHARING
// =====================================
app.post("/api/rides/:id/share",async(req,res)=>{
  const rideId=String(req.params.id||""),token=String(req.headers["x-booking-token"]||"");
  if(!/^[0-9]+$/.test(rideId)||token.length<40||token.length>100)return res.status(403).json({error:"Booking access token जरूरी है।"});
  try{
    const tokenHash=crypto.createHash("sha256").update(token).digest("hex");
    let ride;
    if(pool){
      const access=await pool.query("SELECT r.id,r.status,t.token_hash FROM rides r JOIN ride_customer_tokens t ON t.ride_id=r.id WHERE r.id=$1",[rideId]);
      ride=access.rows[0];
      if(!ride||!safeEqual(ride.token_hash,tokenHash))return res.status(404).json({error:"Booking access नहीं मिला।"});
    }else{
      ride=memoryRides.find(x=>String(x.id)===rideId);
      if(!ride||!safeEqual(memoryRideTokens.get(rideId)||"",tokenHash))return res.status(404).json({error:"Booking access नहीं मिला।"});
    }
    if(!["accepted","started"].includes(ride.status))return res.status(409).json({error:"Live Trip Sharing सिर्फ active ride के दौरान उपलब्ध है।"});
    const rawToken=crypto.randomBytes(32).toString("hex");
    const shareHash=crypto.createHash("sha256").update(rawToken).digest("hex");
    const expiresAt=new Date(Date.now()+24*60*60*1000).toISOString();
    if(pool){
      await pool.query("INSERT INTO trip_share_links(token_hash,ride_id,expires_at) VALUES($1,$2,$3)",[shareHash,rideId,expiresAt]);
    }else{
      memoryTripShares.set(shareHash,{ride_id:Number(rideId),expires_at:expiresAt});
    }
    return res.status(201).json({ok:true,share_url:req.protocol+"://"+req.get("host")+"/share.html?token="+rawToken,expires_at:expiresAt});
  }catch(error){console.error("Trip share create error:",error);return res.status(500).json({error:"Trip share link नहीं बन पाया।"});}
});
app.get("/api/trip-share/:token",async(req,res)=>{
  const rawToken=String(req.params.token||"");
  if(!/^[a-f0-9]{64}$/.test(rawToken))return res.status(404).json({error:"Share link सही नहीं है।"});
  try{
    const shareHash=crypto.createHash("sha256").update(rawToken).digest("hex");
    let ride;
    if(pool){
      const result=await pool.query(`SELECT r.id,r.customer_name,r.pickup,r.dropoff,r.status,r.driver_name,r.driver_latitude,r.driver_longitude,r.driver_location_updated_at,r.created_at,d.vehicle_number
        FROM trip_share_links s JOIN rides r ON r.id=s.ride_id LEFT JOIN drivers d ON d.id=r.driver_id
        WHERE s.token_hash=$1 AND s.expires_at>NOW()`,[shareHash]);
      ride=result.rows[0];
    }else{
      const share=memoryTripShares.get(shareHash);
      if(share&&new Date(share.expires_at).getTime()>Date.now()){
        const source=memoryRides.find(x=>String(x.id)===String(share.ride_id));
        if(source)ride={id:source.id,customer_name:source.customer_name,pickup:source.pickup,dropoff:source.dropoff,status:source.status,driver_name:source.driver_name||null,driver_latitude:source.driver_latitude??null,driver_longitude:source.driver_longitude??null,driver_location_updated_at:source.driver_location_updated_at||null,created_at:source.created_at||null,vehicle_number:source.vehicle_number||null};
      }
    }
    if(!ride)return res.status(404).json({error:"यह Trip Share Link expire या invalid हो चुका है।"});
    return res.json({id:ride.id,customer_name:ride.customer_name,pickup:ride.pickup,dropoff:ride.dropoff,status:ride.status,driver_name:ride.driver_name||null,vehicle_number:ride.vehicle_number||null,driver_latitude:ride.driver_latitude??null,driver_longitude:ride.driver_longitude??null,driver_location_updated_at:ride.driver_location_updated_at||null,expires_in:"24 hours"});
  }catch(error){console.error("Trip share read error:",error);return res.status(500).json({error:"Trip details अभी उपलब्ध नहीं हैं।"});}
});

// =====================================
// SAFETY INCIDENTS / SOS
// =====================================
function validIncidentLocation(body){
  const lat=body?.latitude==null?null:Number(body.latitude);
  const lng=body?.longitude==null?null:Number(body.longitude);
  if(lat===null&&lng===null)return {latitude:null,longitude:null};
  if(!Number.isFinite(lat)||!Number.isFinite(lng)||lat < -90||lat > 90||lng < -180||lng > 180)return null;
  return {latitude:lat,longitude:lng};
}
function safetyRateLimited(key){
  const now=Date.now(),last=safetyIncidentRateLimits.get(key)||0;
  if(now-last<10000)return true;
  safetyIncidentRateLimits.set(key,now);
  if(safetyIncidentRateLimits.size>5000)for(const [k,v] of safetyIncidentRateLimits)if(now-v>60000)safetyIncidentRateLimits.delete(k);
  return false;
}
app.post("/api/rides/:id/sos",async(req,res)=>{
  const rideId=String(req.params.id||""),token=String(req.headers["x-booking-token"]||"");
  const incidentType=String(req.body?.incident_type||"emergency"),message=String(req.body?.message||"").trim().slice(0,500),location=validIncidentLocation(req.body||{});
  if(!/^[0-9]+$/.test(rideId))return res.status(400).json({error:"Invalid Booking ID"});
  if(token.length<40||token.length>100)return res.status(403).json({error:"Booking access token जरूरी है।"});
  if(!["emergency","accident","unsafe"].includes(incidentType))return res.status(400).json({error:"Incident type सही नहीं है।"});
  if(!location)return res.status(400).json({error:"GPS coordinates सही नहीं हैं।"});
  try{
    const tokenHash=crypto.createHash("sha256").update(token).digest("hex");let ride;
    if(pool){const result=await pool.query(`SELECT r.id,r.status,t.token_hash FROM rides r JOIN ride_customer_tokens t ON t.ride_id=r.id WHERE r.id=$1`,[rideId]);ride=result.rows[0];if(!ride||!safeEqual(ride.token_hash,tokenHash))return res.status(404).json({error:"Booking access नहीं मिला।"});}
    else{ride=memoryRides.find(x=>String(x.id)===rideId);if(!ride||!safeEqual(memoryRideTokens.get(rideId)||"",tokenHash))return res.status(404).json({error:"Booking access नहीं मिला।"});}
    if(!["accepted","started"].includes(ride.status))return res.status(409).json({error:"SOS सिर्फ Active Ride के दौरान भेज सकते हैं।"});
    if(safetyRateLimited("customer:"+rideId))return res.status(429).json({error:"SOS request अभी भेजी गई है। कुछ सेकंड बाद दोबारा कोशिश करें।"});
    let incident;
    if(pool){const saved=await pool.query(`INSERT INTO safety_incidents(ride_id,reported_by,incident_type,message,latitude,longitude) VALUES($1,'customer',$2,$3,$4,$5) RETURNING id,ride_id,reported_by,incident_type,message,latitude,longitude,status,created_at`,[rideId,incidentType,message,location.latitude,location.longitude]);incident=saved.rows[0];}
    else{incident={id:memorySafetyIncidents.length+1,ride_id:Number(rideId),reported_by:"customer",incident_type:incidentType,message,...location,status:"open",admin_note:null,created_at:new Date().toISOString()};memorySafetyIncidents.unshift(incident);}
    void notifyAdmin({title:"Sirsa Ride · SOS Emergency",body:"Booking #"+rideId+" · "+incidentType+" · Customer alert",url:"/admin.html",tag:"sirsa-admin-safety-"+incident.id,kind:"admin",rideId:String(rideId)});
    return res.status(201).json({ok:true,message:"SOS Alert Admin Control Center को भेज दिया गया है। जरूरत पड़ने पर स्थानीय Emergency Services को भी कॉल करें।",incident});
  }catch(error){console.error("Customer SOS error:",error);return res.status(500).json({error:"SOS alert नहीं भेजा जा सका।"});}
});
app.post("/api/driver/rides/:id/sos",requireDriver,async(req,res)=>{
  const rideId=String(req.params.id||""),incidentType=String(req.body?.incident_type||"emergency"),message=String(req.body?.message||"").trim().slice(0,500),location=validIncidentLocation(req.body||{});
  if(!/^[0-9]+$/.test(rideId))return res.status(400).json({error:"Invalid Booking ID"});
  if(!["emergency","accident","unsafe"].includes(incidentType))return res.status(400).json({error:"Incident type सही नहीं है।"});
  if(!location)return res.status(400).json({error:"GPS coordinates सही नहीं हैं।"});
  try{
    let ride;
    if(pool){const result=await pool.query("SELECT id,status FROM rides WHERE id=$1 AND driver_id=$2",[rideId,req.driverId]);ride=result.rows[0];}
    else ride=memoryRides.find(x=>String(x.id)===rideId&&String(x.driver_id)===req.driverId);
    if(!ride)return res.status(404).json({error:"यह Booking आपके Captain Account से जुड़ी नहीं है।"});
    if(!["accepted","started"].includes(ride.status))return res.status(409).json({error:"SOS सिर्फ Active Ride के दौरान भेज सकते हैं।"});
    if(safetyRateLimited("captain:"+req.driverId+":"+rideId))return res.status(429).json({error:"SOS request अभी भेजी गई है। कुछ सेकंड बाद दोबारा कोशिश करें।"});
    let incident;
    if(pool){const saved=await pool.query(`INSERT INTO safety_incidents(ride_id,reported_by,reporter_id,incident_type,message,latitude,longitude) VALUES($1,'captain',$2,$3,$4,$5,$6) RETURNING id,ride_id,reported_by,incident_type,message,latitude,longitude,status,created_at`,[rideId,req.driverId,incidentType,message,location.latitude,location.longitude]);incident=saved.rows[0];}
    else{incident={id:memorySafetyIncidents.length+1,ride_id:Number(rideId),reported_by:"captain",reporter_id:req.driverId,incident_type:incidentType,message,...location,status:"open",admin_note:null,created_at:new Date().toISOString()};memorySafetyIncidents.unshift(incident);}
    void notifyAdmin({title:"Sirsa Ride · Captain SOS",body:"Booking #"+rideId+" · "+incidentType+" · Captain alert",url:"/admin.html",tag:"sirsa-admin-safety-"+incident.id,kind:"admin",rideId:String(rideId)});
    return res.status(201).json({ok:true,message:"SOS Alert Admin Control Center को भेज दिया गया है। जरूरत पड़ने पर स्थानीय Emergency Services को भी कॉल करें।",incident});
  }catch(error){console.error("Captain SOS error:",error);return res.status(500).json({error:"SOS alert नहीं भेजा जा सका।"});}
});
app.get("/api/admin/safety-incidents",requireAdmin,async(_req,res)=>{
  try{
    if(pool){const result=await pool.query(`SELECT s.id,s.ride_id,s.reported_by,s.reporter_id,s.incident_type,s.message,s.latitude,s.longitude,s.status,s.admin_note,s.created_at,s.resolved_at,d.name AS captain_name FROM safety_incidents s LEFT JOIN drivers d ON s.reporter_id=d.id::text ORDER BY CASE s.status WHEN 'open' THEN 0 ELSE 1 END,s.created_at DESC LIMIT 300`);return res.json(result.rows);}
    return res.json(memorySafetyIncidents.map(x=>({...x,captain_name:x.reported_by==="captain"?(memoryDrivers.find(d=>String(d.id)===x.reporter_id)?.name||"Captain"):""})));
  }catch(error){console.error(error);return res.status(500).json({error:"Safety incidents लोड नहीं हो सके।"});}
});
app.patch("/api/admin/safety-incidents/:id",requireAdmin,async(req,res)=>{
  const id=String(req.params.id||""),status=String(req.body?.status||""),note=String(req.body?.admin_note||"").trim().slice(0,1000);
  if(!/^[0-9]+$/.test(id)||!["open","resolved"].includes(status))return res.status(400).json({error:"Invalid incident update"});
  try{
    if(pool){const result=await pool.query(`UPDATE safety_incidents SET status=$2,admin_note=$3,resolved_at=CASE WHEN $2='resolved' THEN NOW() ELSE NULL END WHERE id=$1 RETURNING id,ride_id,status,admin_note,resolved_at`,[id,status,note||null]);if(!result.rowCount)return res.status(404).json({error:"Incident नहीं मिला।"});return res.json({ok:true,incident:result.rows[0]});}
    const incident=memorySafetyIncidents.find(x=>String(x.id)===id);if(!incident)return res.status(404).json({error:"Incident नहीं मिला।"});
    Object.assign(incident,{status,admin_note:note||null,resolved_at:status==="resolved"?new Date().toISOString():null});return res.json({ok:true,incident});
  }catch(error){console.error(error);return res.status(500).json({error:"Incident update नहीं हुआ।"});}
});

// =====================================
// ADMIN APP SETTINGS
// =====================================
async function readAppSettings(){
  if(!pool)return {...memoryAppSettings};
  const result=await pool.query("SELECT settings FROM app_settings WHERE id=1");
  return {...memoryAppSettings,...(result.rows[0]?.settings||{})};
}
app.get("/api/public/settings",async(_req,res)=>{
  try{const x=await readAppSettings();return res.json({bike_enabled:x.bike_enabled!==false,parcel_enabled:x.parcel_enabled!==false,base_fare:Number(x.base_fare??99),per_km_fare:Number(x.per_km_fare??5),service_areas:x.service_areas||["Sirsa","Ellenabad"]});}
  catch(error){console.error(error);return res.status(500).json({error:"Service settings unavailable"});}
});
app.get("/api/admin/settings",requireAdmin,async(_req,res)=>{
  try{return res.json(await readAppSettings());}
  catch(error){console.error(error);return res.status(500).json({error:"Settings load नहीं हुईं।"});}
});
app.patch("/api/admin/settings",requireAdmin,async(req,res)=>{
  const body=req.body||{};
  const next={...await readAppSettings()};
  if(body.bike_enabled!==undefined){if(typeof body.bike_enabled!=="boolean")return res.status(400).json({error:"Bike service setting invalid"});next.bike_enabled=body.bike_enabled;}
  if(body.parcel_enabled!==undefined){if(typeof body.parcel_enabled!=="boolean")return res.status(400).json({error:"Parcel service setting invalid"});next.parcel_enabled=body.parcel_enabled;}
  for(const key of ["base_fare","per_km_fare"]){
    if(body[key]!==undefined){const n=Number(body[key]);if(!Number.isFinite(n)||n<0||n>10000)return res.status(400).json({error:"Fare 0 से 10000 के बीच रखें।"});next[key]=Math.round(n);}
  }
  if(body.platform_commission_percent!==undefined&&Number(body.platform_commission_percent)!==15)return res.status(400).json({error:"Platform commission अभी 15% पर निर्धारित है।"});
  if(body.service_areas!==undefined){
    const areas=Array.isArray(body.service_areas)?body.service_areas.map(x=>String(x).trim()).filter(Boolean).slice(0,20):String(body.service_areas).split(",").map(x=>x.trim()).filter(Boolean).slice(0,20);
    if(!areas.length||areas.some(x=>x.length>60))return res.status(400).json({error:"कम से कम एक valid service area दर्ज करें।"});
    next.service_areas=areas;
  }
  try{
    memoryAppSettings=next;
    if(pool)await pool.query("INSERT INTO app_settings (id,settings,updated_at) VALUES (1,$1::jsonb,NOW()) ON CONFLICT (id) DO UPDATE SET settings=EXCLUDED.settings,updated_at=NOW()",[JSON.stringify(next)]);
    return res.json({ok:true,settings:next});
  }catch(error){console.error(error);return res.status(500).json({error:"Settings save नहीं हुईं।"});}
});

// =====================================
// ADMIN DRIVER MANAGEMENT
// =====================================

app.get("/api/admin/drivers", requireAdmin, async (_req, res) => {
  try {
    res.json(await allDrivers());
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Could not load drivers" });
  }
});

app.post("/api/admin/drivers", requireAdmin, async (req, res) => {
  try {
    const {
      name,
      phone,
      vehicle_type,
      vehicle_number,
      pin
    } = req.body || {};

    const driverName = String(name || "").trim();
    const driverPhone = String(phone || "").trim();
    const vehicleType = String(vehicle_type || "").trim();
    const vehicleNumber = String(vehicle_number || "").trim();

    if (!driverName || !driverPhone || !vehicleType || !vehicleNumber) {
      return res.status(400).json({
        error: "All driver fields are required"
      });
    }

    if (!/^\+?[0-9]{10,15}$/.test(driverPhone)) {
      return res.status(400).json({
        error: "Enter a valid phone number"
      });
    }

    if (pin !== undefined && !validPin(pin)) {
      return res.status(400).json({
        error: "PIN must contain 4 to 6 digits"
      });
    }

    const pinData = pin ? makePinHash(String(pin)) : {};

    let driver;

    if (pool) {
      const result = await pool.query(
        `INSERT INTO drivers
         (name, phone, vehicle_type, vehicle_number, pin_hash, pin_salt)
         VALUES ($1,$2,$3,$4,$5,$6)
         RETURNING id,name,phone,vehicle_type,vehicle_number,status,created_at`,
        [
          driverName,
          driverPhone,
          vehicleType,
          vehicleNumber,
          pinData.pin_hash || null,
          pinData.pin_salt || null
        ]
      );
      driver = result.rows[0];
    } else {
      if (memoryDrivers.some(d => d.phone === driverPhone)) {
        return res.status(409).json({
          error: "Driver phone number already exists"
        });
      }

      driver = {
        id: Date.now(),
        name: driverName,
        phone: driverPhone,
        vehicle_type: vehicleType,
        vehicle_number: vehicleNumber,
        status: "active",
        ...pinData,
        created_at: new Date().toISOString()
      };

      memoryDrivers.unshift(driver);
    }

    res.status(201).json({ ok: true, driver });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "Driver phone number already exists"
      });
    }

    console.error(error);
    res.status(500).json({ error: "Could not add driver" });
  }
});app.patch("/api/admin/drivers/:id", requireAdmin, async (req, res) => {
  try {
    const id = req.params.id;

    if (!/^[0-9]+$/.test(id)) {
      return res.status(400).json({ error: "Invalid driver ID" });
    }

    const {
      name,
      phone,
      vehicle_type,
      vehicle_number,
      status,
      pin
    } = req.body || {};

    const updates = {};

    if (name !== undefined) {
      updates.name = String(name).trim();
      if (!updates.name) {
        return res.status(400).json({ error: "Invalid name" });
      }
    }

    if (phone !== undefined) {
      updates.phone = String(phone).trim();
      if (!/^\+?[0-9]{10,15}$/.test(updates.phone)) {
        return res.status(400).json({ error: "Invalid phone number" });
      }
    }

    if (vehicle_type !== undefined) {
      updates.vehicle_type = String(vehicle_type).trim();
      if (!updates.vehicle_type) {
        return res.status(400).json({ error: "Invalid vehicle type" });
      }
    }

    if (vehicle_number !== undefined) {
      updates.vehicle_number = String(vehicle_number).trim();
      if (!updates.vehicle_number) {
        return res.status(400).json({ error: "Invalid vehicle number" });
      }
    }

    if (status !== undefined) {
      if (!["active", "inactive", "cancelled"].includes(status)) return res.status(400).json({ error: "Invalid driver status" });
      updates.status = status;
      if (status !== "active") {
        updates.is_online = false;
        updates.latitude = null;
        updates.longitude = null;
        updates.location_updated_at = null;
      }
    }

    if (pin !== undefined) {
      if (!validPin(pin)) {
        return res.status(400).json({
          error: "PIN must contain 4 to 6 digits"
        });
      }

      Object.assign(updates, makePinHash(String(pin)));
    }

    if (!Object.keys(updates).length) {
      return res.status(400).json({ error: "No valid fields provided" });
    }

    let driver;

    if (pool) {
      const fields = Object.keys(updates);
      const values = Object.values(updates);

      const setClause = fields
        .map((field, index) => `${field}=$${index + 2}`)
        .join(", ");

      const result = await pool.query(
        `UPDATE drivers SET ${setClause}
         WHERE id=$1
         RETURNING id,name,phone,vehicle_type,vehicle_number,status,created_at`,
        [id, ...values]
      );

      driver = result.rows[0];
    } else {
      driver = await getDriver(id);

      if (driver) {
        if (updates.phone && memoryDrivers.some(
          d => d.phone === updates.phone && String(d.id) !== String(id)
        )) {
          return res.status(409).json({
            error: "Driver phone number already exists"
          });
        }

        Object.assign(driver, updates);
      }
    }

    if (!driver) {
      return res.status(404).json({ error: "Driver not found" });
    }

    res.json({ ok: true, driver });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "Phone number already exists"
      });
    }

    console.error(error);
    res.status(500).json({ error: "Could not update driver" });
  }
});

// =====================================
// =====================================
// DRIVER LOGIN
// =====================================

app.post("/api/driver/login", async (req, res) => {
  try {
    const ip = req.ip || "unknown";

    if (!checkLoginLimit("driver:" + ip)) {
      return res.status(429).json({
        error: "Too many attempts. Try again later."
      });
    }

    const phone = String(req.body?.phone || "").trim();
    const pin = String(req.body?.pin || "");

    if (!phone || !validPin(pin)) {
      return res.status(400).json({
        error: "Enter phone number and a valid PIN"
      });
    }

    let driver;

    if (pool) {
      const result = await pool.query(
        "SELECT * FROM drivers WHERE phone=$1",
        [phone]
      );
      driver = result.rows[0];
    } else {
      driver = memoryDrivers.find(d => d.phone === phone);
    }

    if (!driver || !driver.pin_hash || !driver.pin_salt) return res.status(401).json({ error: "Invalid login details or PIN not configured" });
    if (driver.status === "cancelled") return res.status(403).json({ error: "Captain ID permanently cancelled. Admin से संपर्क करें।" });
    if (driver.status !== "active") return res.status(403).json({ error: "Captain ID suspended. Admin से संपर्क करें।" });

    const submittedHash = hashPin(pin, driver.pin_salt);

    if (!safeEqual(submittedHash, driver.pin_hash)) {
      return res.status(401).json({
        error: "Incorrect phone number or PIN"
      });
    }

    loginAttempts.delete("driver:" + ip);

    setCookie(
      res,
      DRIVER_COOKIE,
      makeSession({
        role: "driver",
        driverId: String(driver.id)
      })
    );

    res.json({
      ok: true,
      driver: {
        id: driver.id,
        name: driver.name,
        phone: driver.phone,
        vehicle_type: driver.vehicle_type,
        vehicle_number: driver.vehicle_number,
        is_online: driver.is_online === true,
        kyc_status: driver.kyc_status || "pending",
        kyc_note: driver.kyc_note || "",
      }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Driver login failed"
    });
  }
});

// =====================================
// CHECK DRIVER SESSION
// =====================================

app.get("/api/driver/me", requireDriver, async (req, res) => {
  try {
    const driver = await getDriver(req.driverId);

    if (!driver || driver.status !== "active") {
      clearCookie(res, DRIVER_COOKIE);
      return res.status(401).json({
        error: "Driver account inactive"
      });
    }

    res.json({
      ok: true,
      driver: {
        id: driver.id,
        name: driver.name,
        phone: driver.phone,
        vehicle_type: driver.vehicle_type,
        vehicle_number: driver.vehicle_number,
        is_online: driver.is_online === true,
        kyc_status: driver.kyc_status || "pending",
        kyc_note: driver.kyc_note || "",
      }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Could not check driver session"
    });
  }
});

// =====================================
// DRIVER LOGOUT
// =====================================

app.post("/api/driver/logout", requireDriver, (_req, res) => {
  clearCookie(res, DRIVER_COOKIE);
  res.json({ ok: true });
});

// DRIVER KYC DOCUMENT UPLOAD
function validKycImage(value) {
  return typeof value === "string" &&
    /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(value) &&
    value.length <= 2500000;
}
app.post("/api/driver/kyc", requireDriver, async (req, res) => {
  try {
    const vehicleNumber=String(req.body?.vehicle_number||"").trim().toUpperCase();
    if(!/^[A-Z0-9 -]{5,15}$/.test(vehicleNumber)) return res.status(400).json({error:"Bike registration number सही दर्ज करें।"});
    const fields = ["aadhaar_front","aadhaar_back","rc_front","rc_back","number_plate_photo","dl_front","dl_back","selfie_photo"];
    const docs = {};
    for (const field of fields) {
      const value = req.body?.[field];
      if (!validKycImage(value)) return res.status(400).json({error:"सभी 8 साफ फोटो अपलोड करें। हर फोटो JPG/PNG/WebP हो और 1.8 MB से कम हो।"});
      docs[field] = value;
    }
    if (pool) {
      const current=await pool.query("SELECT kyc_status FROM drivers WHERE id=$1",[req.driverId]);
      if(!current.rowCount)return res.status(404).json({error:"Driver account नहीं मिला।"});
      if(current.rows[0].kyc_status==="approved")return res.status(409).json({error:"Verified KYC documents Captain खुद edit नहीं कर सकता। Admin से re-verification request करें।"});
      const result = await pool.query("UPDATE drivers SET vehicle_number=$2,aadhaar_front=$3,aadhaar_back=$4,rc_front=$5,rc_back=$6,number_plate_photo=$7,dl_front=$8,dl_back=$9,selfie_photo=$10,kyc_status='pending',kyc_note=NULL,is_online=FALSE,latitude=NULL,longitude=NULL,location_updated_at=NULL WHERE id=$1 RETURNING id,kyc_status",
        [req.driverId,vehicleNumber,docs.aadhaar_front,docs.aadhaar_back,docs.rc_front,docs.rc_back,docs.number_plate_photo,docs.dl_front,docs.dl_back,docs.selfie_photo]);
      if (!result.rowCount) return res.status(404).json({error:"Driver account नहीं मिला।"});
      return res.json({ok:true,kyc_status:"pending",message:"Documents जमा हो गए हैं। Admin verification के बाद ही Online हो पाएँगे।"});
    }
    const driver=await getDriver(req.driverId);
    if(!driver)return res.status(404).json({error:"Driver account नहीं मिला।"});
    if(driver.kyc_status==="approved")return res.status(409).json({error:"Verified KYC documents Captain खुद edit नहीं कर सकता। Admin से re-verification request करें।"});
    Object.assign(driver,docs,{vehicle_number:vehicleNumber,kyc_status:"pending",kyc_note:null,is_online:false,latitude:null,longitude:null,location_updated_at:null});
    return res.json({ok:true,kyc_status:"pending",message:"Documents जमा हो गए हैं। Admin verification के बाद ही Online हो पाएँगे।"});
  } catch(error) {
    console.error("Driver KYC upload error:",error);
    res.status(500).json({error:"KYC documents save नहीं हो पाए।"});
  }
});


app.patch("/api/admin/drivers/:id/kyc", requireAdmin, async (req,res) => {
  try {
    const id=String(req.params.id||""), status=String(req.body?.status||"");
    const note=String(req.body?.note||"").trim().slice(0,500);
    if(!/^[0-9]+$/.test(id)||!["approved","rejected"].includes(status)) return res.status(400).json({error:"Invalid KYC decision"});
    if(pool){
      const result=await pool.query("UPDATE drivers SET kyc_status=$2,kyc_note=$3,is_online=FALSE,latitude=NULL,longitude=NULL,location_updated_at=NULL WHERE id=$1 AND ($2='rejected' OR (aadhaar_front IS NOT NULL AND aadhaar_back IS NOT NULL AND rc_front IS NOT NULL AND rc_back IS NOT NULL AND number_plate_photo IS NOT NULL AND dl_front IS NOT NULL AND dl_back IS NOT NULL AND selfie_photo IS NOT NULL)) RETURNING id,kyc_status,kyc_note",[id,status,note||null]);
      if(!result.rowCount)return res.status(404).json({error:"Driver not found"});
      return res.json({ok:true,driver:result.rows[0]});
    }
    const driver=await getDriver(id);
    if(!driver)return res.status(404).json({error:"Driver not found"});
    if(status==="approved"&&["aadhaar_front","aadhaar_back","rc_front","rc_back","number_plate_photo","dl_front","dl_back","selfie_photo"].some(key=>!driver[key]))return res.status(409).json({error:"सभी KYC documents upload होने के बाद ही approve कर सकते हैं।"});
    Object.assign(driver,{kyc_status:status,kyc_note:note||null,is_online:false,latitude:null,longitude:null,location_updated_at:null});
    return res.json({ok:true,driver:{id:driver.id,kyc_status:status,kyc_note:driver.kyc_note}});
  }catch(error){console.error(error);res.status(500).json({error:"KYC status update failed"});}
});

// =====================================
// DRIVER OPT-IN GPS / ONLINE STATUS
// =====================================
app.post("/api/driver/availability",requireDriver,async(req,res)=>{
  try{
    const online=req.body?.online===true;
    const lat=req.body?.latitude==null?null:Number(req.body.latitude);
    const lng=req.body?.longitude==null?null:Number(req.body.longitude);

    if(online&&(!Number.isFinite(lat)||!Number.isFinite(lng)||lat < -90||lat > 90||lng < -180||lng > 180)){
      return res.status(400).json({error:"Valid GPS coordinates are required"});
    }
    const driverForKyc = await getDriver(req.driverId);
    if(online && (!driverForKyc || driverForKyc.kyc_status !== "approved")){
      return res.status(403).json({error:"KYC verification pending. RC, Number Plate और Driving Licence documents upload करें और Admin approval का इंतज़ार करें।"});
    }


    if(pool){
      const result=await pool.query(
        `UPDATE drivers
         SET is_online=$2,
             latitude=CASE WHEN $2 THEN $3::double precision ELSE NULL::double precision END,
             longitude=CASE WHEN $2 THEN $4::double precision ELSE NULL::double precision END,
             location_updated_at=CASE WHEN $2 THEN NOW() ELSE NULL END
         WHERE id=$1 AND status='active'`,
        [req.driverId,online,lat,lng]
      );

      if(result.rowCount===0){
        return res.status(403).json({error:"Driver account inactive or not found"});
      }
    }else{
      const driver=await getDriver(req.driverId);

      if(!driver||driver.status!=="active"){
        return res.status(403).json({error:"Driver account inactive"});
      }

      Object.assign(driver,{
        is_online:online,
        latitude:online?lat:null,
        longitude:online?lng:null,
        location_updated_at:online?new Date().toISOString():null
      });
    }

    if(online){
      const pending=pool
        ?(await pool.query("SELECT id FROM rides WHERE status='requested' AND driver_id IS NULL ORDER BY created_at")).rows
        :memoryRides.filter(r=>r.status==='requested'&&!r.driver_id);

      for(const ride of pending){
        await dispatchRide(ride.id);
      }
    }

    res.json({ok:true,online});
  }catch(error){
    console.error(error);
    res.status(500).json({error:"Could not update driver availability"});
  }
});

// =====================================
// DRIVER ASSIGNED RIDES
// =====================================

app.get("/api/driver/rides", requireDriver, async (req, res) => {
  try {
    if (pool) {
      const result = await pool.query(
        `SELECT id,customer_name,customer_phone,pickup,dropoff,
         pickup_latitude,pickup_longitude,dropoff_latitude,dropoff_longitude,
         driver_name,driver_id,status,fare,created_at,offer_expires_at,
         service_type,package_category,package_weight_kg,package_dimensions,
         receiver_name,receiver_phone,delivery_stops,delivery_instructions,is_fragile
         FROM rides
         WHERE driver_id=$1
         ORDER BY created_at DESC`,
        [req.driverId]
      );

      return res.json(result.rows);
    }

    res.json(
      memoryRides.filter(
        r => String(r.driver_id) === req.driverId
      )
    );
  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Could not load assigned rides"
    });
  }
});

// =====================================
// DRIVER EARNINGS
// =====================================

app.get("/api/driver/earnings", requireDriver, async (req, res) => {
  try {
    if (pool) {
      const result = await pool.query(
        "SELECT COUNT(*) FILTER (WHERE status='completed')::int AS completed_rides, COALESCE(SUM(ROUND(fare * 0.85)) FILTER (WHERE status='completed' AND payment_status IN ('paid','cash_collected_customer_confirmed')),0)::int AS total_earnings, COALESCE(SUM(fare - ROUND(fare * 0.85)) FILTER (WHERE status='completed' AND payment_status IN ('paid','cash_collected_customer_confirmed')),0)::int AS platform_commission, COALESCE((SELECT SUM(amount) FROM captain_withdrawals WHERE driver_id=$1 AND status='pending'),0)::int AS pending_withdrawal, COALESCE((SELECT SUM(amount) FROM captain_withdrawals WHERE driver_id=$1 AND status='paid'),0)::int AS withdrawn FROM rides WHERE driver_id=$1",
        [req.driverId]
      );
      const data=result.rows[0];
      data.available_balance=Math.max(0,Number(data.total_earnings)-Number(data.pending_withdrawal)-Number(data.withdrawn));
      return res.json(data);
    }
    const completed=memoryRides.filter(r=>String(r.driver_id)===req.driverId&&r.status==="completed");
    const settled=completed.filter(r=>["paid","cash_collected_customer_confirmed"].includes(r.payment_status));
    const total=settled.reduce((sum,r)=>sum+Math.round(Number(r.fare||0)*0.85),0);
    const platform=settled.reduce((sum,r)=>sum+Number(r.fare||0)-Math.round(Number(r.fare||0)*0.85),0);
    const own=memoryWithdrawals.filter(w=>String(w.driver_id)===req.driverId);
    const pending=own.filter(w=>w.status==="pending").reduce((sum,w)=>sum+w.amount,0);
    const withdrawn=own.filter(w=>w.status==="paid").reduce((sum,w)=>sum+w.amount,0);
    res.json({completed_rides:completed.length,total_earnings:total,platform_commission:platform,pending_withdrawal:pending,withdrawn,available_balance:Math.max(0,total-pending-withdrawn)});
  } catch(error) {
    console.error(error);
    res.status(500).json({error:"Could not load earnings"});
  }
});

app.get("/api/driver/withdrawals", requireDriver, async (req,res) => {
  try {
    if(pool) {
      const result=await pool.query("SELECT id,amount,upi_id,status,payment_reference,created_at,processed_at FROM captain_withdrawals WHERE driver_id=$1 ORDER BY created_at DESC LIMIT 50",[req.driverId]);
      return res.json(result.rows);
    }
    res.json(memoryWithdrawals.filter(w=>String(w.driver_id)===req.driverId).sort((x,y)=>new Date(y.created_at)-new Date(x.created_at)));
  } catch(error) {
    console.error(error);
    res.status(500).json({error:"Could not load withdrawal history"});
  }
});

app.post("/api/driver/withdrawals", requireDriver, async (req,res) => {
  const amount=Number(req.body?.amount);
  const upiId=String(req.body?.upi_id||"").trim();
  if(!Number.isSafeInteger(amount)||amount<1) return res.status(400).json({error:"Withdrawal amount कम से कम ₹1 और पूरे रुपये में होना चाहिए।"});
  if(!/^[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}$/.test(upiId)) return res.status(400).json({error:"सही UPI ID दर्ज करें, जैसे name@upi।"});
  let client;
  try {
    if(pool) {
      client=await pool.connect();
      await client.query("BEGIN");
      const driver=await client.query("SELECT id FROM drivers WHERE id=$1 FOR UPDATE",[req.driverId]);
      if(!driver.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({error:"Captain account नहीं मिला।"}); }
      const earned=await client.query("SELECT COALESCE(SUM(ROUND(fare * 0.85)),0)::int AS amount FROM rides WHERE driver_id=$1 AND status='completed' AND payment_status IN ('paid','cash_collected_customer_confirmed')",[req.driverId]);
      const reserved=await client.query("SELECT COALESCE(SUM(amount),0)::int AS amount FROM captain_withdrawals WHERE driver_id=$1 AND status IN ('pending','paid')",[req.driverId]);
      const available=Number(earned.rows[0].amount)-Number(reserved.rows[0].amount);
      if(amount>available) { await client.query("ROLLBACK"); return res.status(400).json({error:"Available balance केवल ₹"+Math.max(0,available)+" है।"}); }
      await client.query("UPDATE drivers SET upi_id=$2 WHERE id=$1",[req.driverId,upiId]);
      const inserted=await client.query("INSERT INTO captain_withdrawals (driver_id,amount,upi_id) VALUES ($1,$2,$3) RETURNING id,amount,upi_id,status,created_at",[req.driverId,amount,upiId]);
      await client.query("COMMIT");
      return res.status(201).json({ok:true,message:"Withdrawal request भेज दी गई है। Admin payment करके Paid mark करेगा।",withdrawal:inserted.rows[0]});
    }
    const driver=memoryDrivers.find(item=>String(item.id)===req.driverId);
    if(!driver) return res.status(404).json({error:"Captain account नहीं मिला।"});
    const completed=memoryRides.filter(r=>String(r.driver_id)===req.driverId&&r.status==="completed"&&["paid","cash_collected_customer_confirmed"].includes(r.payment_status));
    const earned=completed.reduce((sum,r)=>sum+Math.round(Number(r.fare||0)*0.85),0);
    const reserved=memoryWithdrawals.filter(w=>String(w.driver_id)===req.driverId&&["pending","paid"].includes(w.status)).reduce((sum,w)=>sum+w.amount,0);
    const available=earned-reserved;
    if(amount>available) return res.status(400).json({error:"Available balance केवल ₹"+Math.max(0,available)+" है।"});
    driver.upi_id=upiId;
    const withdrawal={id:memoryWithdrawals.length+1,driver_id:req.driverId,amount,upi_id:upiId,status:"pending",created_at:new Date().toISOString()};
    memoryWithdrawals.push(withdrawal);
    return res.status(201).json({ok:true,message:"Withdrawal request भेज दी गई है।",withdrawal});
  } catch(error) {
    if(client) await client.query("ROLLBACK").catch(()=>{});
    console.error(error);
    res.status(500).json({error:"Withdrawal request नहीं भेजी जा सकी।"});
  } finally {
    if(client) client.release();
  }
});

// =====================================
// DRIVER UPDATE RIDE STATUS
// =====================================

app.patch(
  "/api/driver/rides/:id/status",
  requireDriver,
  async (req, res) => {
    try {
      const rideId = req.params.id;
      const newStatus = String(req.body?.status || "");

      if (!/^[0-9]+$/.test(rideId)) {
        return res.status(400).json({
          error: "Invalid ride ID"
        });
      }

      const transitions = {
        requested: "accepted",
        accepted: "started",
        started: "completed"
      };

      if (!Object.values(transitions).includes(newStatus)) {
        return res.status(400).json({
          error: "Invalid ride status"
        });
      }

      let ride;
      let plannedRouteGeometry = null;
      if (newStatus === "started") {
        try {
          let pins;
          if (pool) {
            const result = await pool.query("SELECT pickup_latitude,pickup_longitude,dropoff_latitude,dropoff_longitude FROM rides WHERE id=$1 AND driver_id=$2 AND status='accepted'",[rideId,req.driverId]);
            pins = result.rows[0];
          } else {
            pins = memoryRides.find(r=>String(r.id)===String(rideId)&&String(r.driver_id)===String(req.driverId)&&r.status==="accepted");
          }
          if (pins && [pins.pickup_latitude,pins.pickup_longitude,pins.dropoff_latitude,pins.dropoff_longitude].every(v=>Number.isFinite(Number(v)))) {
            const url = "https://router.project-osrm.org/route/v1/driving/"+Number(pins.pickup_longitude)+","+Number(pins.pickup_latitude)+";"+Number(pins.dropoff_longitude)+","+Number(pins.dropoff_latitude)+"?overview=full&geometries=geojson&steps=false";
            const response = await fetch(url,{signal:AbortSignal.timeout(7000)});
            const data = response.ok ? await response.json() : null;
            const coordinates = data && data.routes && data.routes[0] && data.routes[0].geometry && data.routes[0].geometry.coordinates;
            if (data && data.code==="Ok" && Array.isArray(coordinates) && coordinates.length>=2) plannedRouteGeometry=coordinates;
          }
        } catch (routeError) { console.warn("Route deviation monitoring unavailable for ride",rideId,routeError.message); }
      }

      // Completing a ride requires a fresh GPS fix within 200 metres of the saved drop pin.
      if (newStatus === "completed") {
        let current;
        if (pool) {
          const check = await pool.query(
            `SELECT dropoff_latitude,dropoff_longitude,driver_latitude,driver_longitude,
                    driver_location_updated_at
             FROM rides WHERE id=$1 AND driver_id=$2 AND status='started'`,
            [rideId, req.driverId]
          );
          current = check.rows[0];
        } else {
          current = memoryRides.find(r =>
            String(r.id) === rideId &&
            String(r.driver_id) === req.driverId &&
            r.status === "started"
          );
        }

        if (!current ||
            current.dropoff_latitude == null || current.dropoff_longitude == null ||
            current.driver_latitude == null || current.driver_longitude == null ||
            !current.driver_location_updated_at) {
          return res.status(409).json({
            error: "Ride Complete करने से पहले Drop Location पर GPS update जरूरी है।"
          });
        }

        const gpsAgeMs = Date.now() - new Date(current.driver_location_updated_at).getTime();
        if (!Number.isFinite(gpsAgeMs) || gpsAgeMs < 0 || gpsAgeMs > 30000) {
          return res.status(409).json({
            error: "आपकी Live GPS Location पुरानी है। GPS चालू करके दोबारा कोशिश करें।"
          });
        }

        const distanceToDrop = distanceMeters(
          Number(current.driver_latitude), Number(current.driver_longitude),
          Number(current.dropoff_latitude), Number(current.dropoff_longitude)
        );
        if (!Number.isFinite(distanceToDrop) || distanceToDrop > 200) {
          return res.status(409).json({
            error: "Ride अभी Complete नहीं हो सकती। Drop Location से लगभग " +
              Math.ceil(distanceToDrop) + " मीटर दूर हैं। Drop पर पहुँचकर Complete करें।"
          });
        }
      }

      if (pool) {
        const previousStatus = Object.keys(transitions).find(
          key => transitions[key] === newStatus
        );

        const result = await pool.query(
          `UPDATE rides
           SET status=$3,
               offer_expires_at=CASE WHEN $3='accepted' THEN NULL ELSE offer_expires_at END,
               driver_latitude=CASE WHEN $3='completed' THEN NULL ELSE driver_latitude END,
               driver_longitude=CASE WHEN $3='completed' THEN NULL ELSE driver_longitude END,
               driver_location_updated_at=CASE WHEN $3='completed' THEN NULL ELSE driver_location_updated_at END,
               route_geometry=CASE WHEN $3='started' THEN $5::jsonb ELSE route_geometry END,
               route_deviation_streak=CASE WHEN $3='started' THEN 0 ELSE route_deviation_streak END,
               route_deviation_last_alert_at=CASE WHEN $3='started' THEN NULL ELSE route_deviation_last_alert_at END
           WHERE id=$1
             AND driver_id=$2
             AND status=$4
             AND ($3 <> 'accepted' OR offer_expires_at > NOW())
           RETURNING *`,
          [rideId, req.driverId, newStatus, previousStatus, plannedRouteGeometry ? JSON.stringify(plannedRouteGeometry) : null]
        );

        ride = result.rows[0];
      } else {
        ride = memoryRides.find(
          r => String(r.id) === rideId &&
               String(r.driver_id) === req.driverId
        );

        const offerStillValid = !ride?.offer_expires_at || new Date(ride.offer_expires_at).getTime() > Date.now();
        if (ride && transitions[ride.status] === newStatus && (newStatus !== "accepted" || offerStillValid)) {
          ride.status = newStatus;
          if (newStatus === "accepted") ride.offer_expires_at = null;
          if (newStatus === "started") { ride.route_geometry=plannedRouteGeometry; ride.route_deviation_streak=0; ride.route_deviation_last_alert_at=null; memoryRouteDeviationState.set(String(rideId),{streak:0,lastAlertAt:null}); }

          if (newStatus === "completed") {
            ride.driver_latitude = null;
            ride.driver_longitude = null;
            ride.driver_location_updated_at = null;
          }
        } else {
          ride = null;
        }
      }

      if (!ride) {
        return res.status(400).json({
          error: "Ride not assigned to you or invalid status transition"
        });
      }

     

      void notifyCustomerRide(rideId, {
        title:"Sirsa Ride · Booking #"+rideId,
        body:({
          accepted:"Captain ने आपकी Booking स्वीकार कर ली है।",
          started:"आपकी Ride शुरू हो गई है। Live Tracking उपलब्ध है।",
          completed:"आपकी Ride पूरी हो गई है। धन्यवाद!",
        })[newStatus] || "आपकी Ride का Status अपडेट हुआ है।",
        url:"/?bookingId="+encodeURIComponent(rideId),
        tag:"sirsa-customer-ride-"+rideId,
        kind:"customer",
        rideId:String(rideId)
      });
      res.json({
        ok: true,
        message: "Ride status updated",
        ride
      });
    } catch (error) {
      console.error(error);
      res.status(500).json({
        error: "Could not update ride status"
      });
    }
  }
);

// =====================================
// REJECT OFFER; TRY NEXT NEAREST DRIVER
// =====================================

 app.post("/api/driver/rides/:id/reject", requireDriver, async (req, res) => {
  try {
    const id = req.params.id;

    if (!/^[0-9]+$/.test(id)) {
      return res.status(400).json({ error: "Invalid ride ID" });
    }

    let rejected = false;

    if (pool) {
      const result = await pool.query(
        `UPDATE rides
         SET dispatch_attempted_driver_ids =
               dispatch_attempted_driver_ids || jsonb_build_array(driver_id::text),
             driver_id = NULL,
             driver_name = NULL,
             offer_expires_at = NULL
         WHERE id = $1
           AND driver_id = $2
           AND status = 'requested'
         RETURNING id`,
        [id, req.driverId]
      );

      rejected = result.rowCount > 0;
    } else {
      const ride = memoryRides.find(
        r =>
          String(r.id) === id &&
          String(r.driver_id) === req.driverId &&
          r.status === "requested"
      );

      if (ride) {
        ride.dispatch_attempted_driver_ids = [
          ...(ride.dispatch_attempted_driver_ids || []),
          String(req.driverId)
        ];

        ride.driver_id = null;
        ride.driver_name = null;
        ride.offer_expires_at = null;

        rejected = true;
      }
    }

    if (!rejected) {
      return res.status(409).json({
        error: "Offer is no longer available"
      });
    }

    const next = await dispatchRide(id);

    return res.json({
      ok: true,
      message: "Offer rejected successfully",
      redispatched: !!next
    });

  } catch (error) {
    console.error(error);

    return res.status(500).json({
      error: "Could not reject ride"
    });
  }
});



// =====================================
// DRIVER CANCEL ACCEPTED RIDE; OFFER TO NEXT DRIVER
// =====================================
app.post("/api/driver/rides/:id/cancel", requireDriver, async (req, res) => {
  try {
    const id = req.params.id;
    if (!/^[0-9]+$/.test(id)) {
      return res.status(400).json({ error: "Invalid ride ID" });
    }
    let cancelled = false;
    if (pool) {
      const result = await pool.query(
        `UPDATE rides
         SET dispatch_attempted_driver_ids =
               dispatch_attempted_driver_ids || jsonb_build_array(driver_id::text),
             driver_id=NULL, driver_name=NULL, status='requested',
             offer_expires_at=NULL,
             driver_latitude=NULL, driver_longitude=NULL,
             driver_location_updated_at=NULL
         WHERE id=$1 AND driver_id=$2 AND status='accepted'
         RETURNING id`,
        [id, req.driverId]
      );
      cancelled = result.rowCount > 0;
    } else {
      const ride = memoryRides.find(
        r => String(r.id) === id &&
             String(r.driver_id) === req.driverId &&
             r.status === "accepted"
      );
      if (ride) {
        ride.dispatch_attempted_driver_ids = [
          ...(ride.dispatch_attempted_driver_ids || []),
          String(req.driverId)
        ];
        ride.driver_id = null;
        ride.driver_name = null;
        ride.status = "requested";
        ride.offer_expires_at = null;
        ride.driver_latitude = null;
        ride.driver_longitude = null;
        ride.driver_location_updated_at = null;
        cancelled = true;
      }
    }
    if (!cancelled) {
      return res.status(409).json({
        error: "केवल Accepted Ride को Cancel करके अगला Driver खोजा जा सकता है।"
      });
    }
    const next = await dispatchRide(id);
  
    res.json({ ok: true, redispatched: !!next });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Could not cancel ride" });
  }
});

// =====================================
// DRIVER LIVE GPS LOCATION
// =====================================

app.patch(
  "/api/driver/rides/:id/location",
  requireDriver,
  async (req, res) => {
    try {
      const rideId = req.params.id;
      const latitude = Number(req.body?.latitude);
      const longitude = Number(req.body?.longitude);
      const positionTimestamp = Number(req.body?.position_timestamp);

      if (!/^[0-9]+$/.test(rideId)) {
        return res.status(400).json({
          error: "Invalid ride ID"
        });
      }

      if (
        !Number.isFinite(latitude) ||
        !Number.isFinite(longitude) ||
        latitude < -90 || latitude > 90 ||
        longitude < -180 || longitude > 180 ||
        !Number.isFinite(positionTimestamp) ||
        Date.now() - positionTimestamp < 0 ||
        Date.now() - positionTimestamp > 20000
      ) {
        return res.status(400).json({
          error: "Invalid GPS coordinates"
        });
      }

      let location;
      let routeGeometry=null;
      let deviationState={streak:0,lastAlertAt:null};

      if (pool) {
        const result = await pool.query(
          `UPDATE rides
           SET driver_latitude=$3,
               driver_longitude=$4,
               driver_location_updated_at=NOW()
           WHERE id=$1
             AND driver_id=$2
             AND status='started'
           RETURNING id,driver_latitude,driver_longitude,driver_location_updated_at,route_geometry,route_deviation_streak,route_deviation_last_alert_at`,
          [rideId, req.driverId, latitude, longitude]
        );
        location=result.rows[0];
        routeGeometry=location && location.route_geometry;
        deviationState={streak:Number(location && location.route_deviation_streak || 0),lastAlertAt:location && location.route_deviation_last_alert_at};
      } else {
        const ride = memoryRides.find(
          r => String(r.id) === rideId &&
               String(r.driver_id) === req.driverId &&
               r.status === "started"
        );

        if (ride) {
          ride.driver_latitude = latitude;
          ride.driver_longitude = longitude;
          ride.driver_location_updated_at = new Date().toISOString();
          routeGeometry=ride.route_geometry||null;
          deviationState=memoryRouteDeviationState.get(String(rideId))||{streak:0,lastAlertAt:null};
          location={id:ride.id,driver_latitude:ride.driver_latitude,driver_longitude:ride.driver_longitude,driver_location_updated_at:ride.driver_location_updated_at};
        }
      }

      if (!location) {
        return res.status(403).json({
          error: "GPS is allowed only for your started ride"
        });
      }

      let deviationDistance=null;
      if(routeGeometry){
        deviationDistance=distanceToRouteMeters(latitude,longitude,routeGeometry);
        const nextStreak=deviationDistance!=null&&deviationDistance>200?deviationState.streak+1:0;
        const lastAlertTime=deviationState.lastAlertAt?new Date(deviationState.lastAlertAt).getTime():0;
        const cooldownElapsed=!lastAlertTime||Date.now()-lastAlertTime>=5*60*1000;
        if(pool){await pool.query("UPDATE rides SET route_deviation_streak=$2 WHERE id=$1 AND driver_id=$3 AND status='started'",[rideId,nextStreak,req.driverId]);}
        else{const current=memoryRides.find(r=>String(r.id)===rideId&&String(r.driver_id)===String(req.driverId));if(current)current.route_deviation_streak=nextStreak;}
        deviationState.streak=nextStreak;
        if(nextStreak>=3&&cooldownElapsed){
          const message="Captain की GPS planned route से लगभग "+Math.round(deviationDistance)+" मीटर दूर लगातार 3 updates पर मिली। Admin कृपया जाँच करें।";
          try{
            if(pool){
              await pool.query("INSERT INTO safety_incidents(ride_id,reported_by,reporter_id,incident_type,message,latitude,longitude) VALUES($1,'captain',$2,'route_deviation',$3,$4,$5)",[rideId,req.driverId,message,latitude,longitude]);
              await pool.query("UPDATE rides SET route_deviation_last_alert_at=NOW() WHERE id=$1",[rideId]);
              void notifyAdmin({title:"Sirsa Ride · Route Deviation",body:"Booking #"+rideId+" · Captain planned route से "+Math.round(deviationDistance)+" मीटर दूर है।",url:"/admin.html",tag:"sirsa-admin-route-"+rideId,kind:"admin",rideId:String(rideId)});
               void notifyCustomerRide(rideId,{title:"Sirsa Ride · Safety Update",body:"आपकी Ride के रास्ते में बदलाव detect हुआ है। कृपया Captain से संपर्क करें या Live Trip Map देखें।",url:"/index.html?bookingId="+encodeURIComponent(rideId),tag:"sirsa-customer-route-"+rideId,kind:"customer",rideId:String(rideId)});
            }else{
              memorySafetyIncidents.unshift({id:memorySafetyIncidents.length+1,ride_id:Number(rideId),reported_by:"captain",reporter_id:req.driverId,incident_type:"route_deviation",message,latitude,longitude,status:"open",admin_note:null,created_at:new Date().toISOString()});
              deviationState.lastAlertAt=new Date().toISOString();memoryRouteDeviationState.set(String(rideId),deviationState);
              const current=memoryRides.find(r=>String(r.id)===rideId);if(current)current.route_deviation_last_alert_at=deviationState.lastAlertAt;
            }
          }catch(alertError){console.error("Route deviation alert failed:",alertError.message);}
        }
      }
      res.json({ok:true,location,route_deviation:deviationDistance==null?null:{distance_meters:Math.round(deviationDistance),threshold_meters:200,consecutive_updates:deviationState.streak}});
    } catch (error) {
      console.error(error);
      res.status(500).json({
        error: "Could not update GPS location"
      });
    }
  }
);// =====================================
// PUBLIC CUSTOMER APIs
// =====================================

app.get("/api/push/public-key", (_req,res) => {
  res.set("Cache-Control","no-store");
  res.json({ enabled: pushConfigured, publicKey: pushConfigured ? vapidPublicKey : null });
});

app.post("/api/push/customer/:id", async (req,res) => {
  try {
    if (!pushConfigured) return res.status(503).json({error:"Server Push keys अभी configure नहीं हैं।"});
    if (!pool) return res.status(503).json({error:"Push notifications के लिए PostgreSQL जरूरी है।"});
    const rideId=String(req.params.id||"");
    const token=String(req.headers["x-booking-token"]||"");
    if(!/^[0-9]+$/.test(rideId)||token.length<40||token.length>100||!validPushSubscription(req.body?.subscription)) {
      return res.status(400).json({error:"Booking access या Push subscription invalid है।"});
    }
    const tokenHash=crypto.createHash("sha256").update(token).digest("hex");
    const access=await pool.query("SELECT token_hash FROM ride_customer_tokens WHERE ride_id=$1",[rideId]);
    if(!access.rows[0]||!safeEqual(access.rows[0].token_hash,tokenHash)) return res.status(403).json({error:"Booking access verify नहीं हुआ।"});
    const subscription=req.body.subscription;
    await pool.query("DELETE FROM push_subscriptions WHERE endpoint=$1 AND role='customer' AND ride_id=$2",[subscription.endpoint,rideId]);
    await pool.query("INSERT INTO push_subscriptions (endpoint,role,ride_id,subscription) VALUES ($1,'customer',$2,$3::jsonb)",[subscription.endpoint,rideId,JSON.stringify(subscription)]);
    return res.json({ok:true,message:"इस Booking के Push Notifications चालू हो गए।"});
  } catch(error) {
    console.error("Customer push subscribe failed:",error);
    return res.status(500).json({error:"Customer Push subscription save नहीं हुई।"});
  }
});

app.post("/api/push/captain", requireDriver, async (req,res) => {
  try {
    if (!pushConfigured) return res.status(503).json({error:"Server Push keys अभी configure नहीं हैं।"});
    if (!pool) return res.status(503).json({error:"Push notifications के लिए PostgreSQL जरूरी है।"});
    const subscription=req.body?.subscription;
    if(!validPushSubscription(subscription)) return res.status(400).json({error:"Push subscription invalid है।"});
    await pool.query("DELETE FROM push_subscriptions WHERE endpoint=$1 AND role='captain' AND driver_id=$2",[subscription.endpoint,req.driverId]);
    await pool.query("INSERT INTO push_subscriptions (endpoint,role,driver_id,subscription) VALUES ($1,'captain',$2,$3::jsonb)",[subscription.endpoint,req.driverId,JSON.stringify(subscription)]);
    return res.json({ok:true,message:"Captain Push Notifications चालू हो गए।"});
  } catch(error) {
    console.error("Captain push subscribe failed:",error);
    return res.status(500).json({error:"Captain Push subscription save नहीं हुई।"});
  }
});

app.post("/api/push/admin", requireAdmin, async (req,res) => {
  try {
    if (!pushConfigured) return res.status(503).json({error:"Server Push keys अभी configure नहीं हैं।"});
    if (!pool) return res.status(503).json({error:"Admin Push के लिए PostgreSQL जरूरी है।"});
    const subscription=req.body?.subscription;
    if (!validPushSubscription(subscription)) return res.status(400).json({error:"Push subscription invalid है।"});
    await pool.query("DELETE FROM push_subscriptions WHERE endpoint=$1 AND role='admin'",[subscription.endpoint]);
    await pool.query("INSERT INTO push_subscriptions(endpoint,role,subscription) VALUES($1,'admin',$2::jsonb)",[subscription.endpoint,JSON.stringify(subscription)]);
    return res.json({ok:true,message:"Admin Safety Push Notifications चालू हो गए।"});
  } catch(error) { console.error("Admin push subscribe failed:",error.message); return res.status(500).json({error:"Admin Push subscription save नहीं हुई।"}); }
});

app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    database: pool ? "postgres-configured" : "demo-memory-mode"
  });
});

app.get("/api/rides", (_req, res) => {
  return res.status(403).json({
    error: "Access to the public ride list is not allowed"
  });
});
// =====================================

app.post("/api/rides", async (req, res) => {
  try {
    // OTP is postponed on Firebase Spark; set CUSTOMER_OTP_REQUIRED=true to enforce it later.
    let customerPhone = String(req.body?.customer_phone || "").trim().replace(/[\s()-]/g, "");
    if (/^\d{10}$/.test(customerPhone)) customerPhone = "+91" + customerPhone;
    if (!/^\+91[6-9]\d{9}$/.test(customerPhone)) {
      return res.status(400).json({ error: "कृपया सही 10 अंकों का मोबाइल नंबर डालें।" });
    }
    if (process.env.CUSTOMER_OTP_REQUIRED === "true") {
      const authHeader = String(req.headers.authorization || "");
      const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
      if (!idToken) return res.status(401).json({ error: "Booking से पहले मोबाइल OTP verify करें।" });
      let firebaseCustomer;
      try {
        firebaseCustomer = await verifyFirebaseCustomerToken(idToken);
      } catch (authError) {
        return res.status(401).json({ error: "मोबाइल OTP verification expire है। दोबारा Verify करें।" });
      }
      if (customerPhone !== firebaseCustomer.phoneNumber) {
        return res.status(403).json({ error: "Verified mobile number और booking number match नहीं करते।" });
      }
      customerPhone = firebaseCustomer.phoneNumber;
    }
    const bookingIp = String(req.ip || req.socket?.remoteAddress || "unknown");
    const now = Date.now();
    const previous = bookingRateLimits.get(bookingIp);
    if (previous && previous.resetAt > now && previous.count >= 5) {
      return res.status(429).json({ error: "बहुत अधिक booking requests आई हैं। 15 मिनट बाद दोबारा कोशिश करें।" });
    }
    if (!previous || previous.resetAt <= now) bookingRateLimits.set(bookingIp, { count: 1, resetAt: now + 15 * 60 * 1000 });
    else previous.count += 1;
    if (bookingRateLimits.size > 10000) {
      for (const [ip, entry] of bookingRateLimits) if (entry.resetAt <= now) bookingRateLimits.delete(ip);
    }
    const customerName = String(req.body?.customer_name || "").trim();
    const pickup = String(req.body?.pickup || "").trim();
    const dropoff = String(req.body?.dropoff || "").trim();
    const serviceType = String(req.body?.service_type || "ride");
    const packageCategory = req.body?.package_category ? String(req.body.package_category) : null;
    const packageWeight = req.body?.package_weight_kg == null || req.body.package_weight_kg === "" ? null : Number(req.body.package_weight_kg);
    const packageDimensions = String(req.body?.package_dimensions || "").trim().slice(0, 80);
    const receiverName = String(req.body?.receiver_name || "").trim().slice(0, 100);
    const receiverPhone = String(req.body?.receiver_phone || "").trim().slice(0, 15);
    const deliveryInstructions = String(req.body?.delivery_instructions || "").trim().slice(0, 250);
    const isFragile = req.body?.is_fragile === true;
    const deliveryStops = Array.isArray(req.body?.delivery_stops) ? req.body.delivery_stops.map(x => String(x || "").trim()).filter(Boolean).slice(0, 5) : [];
    if (!["ride", "parcel"].includes(serviceType)) return res.status(400).json({ error: "Invalid service type" });
    const activeSettings=await readAppSettings();
    if(serviceType==="ride"&&!activeSettings.bike_enabled)return res.status(403).json({error:"Bike Taxi service फिलहाल बंद है।"});
    if(serviceType==="parcel"&&!activeSettings.parcel_enabled)return res.status(403).json({error:"Parcel service फिलहाल बंद है।"});
    if (serviceType === "parcel") {
      if (!["documents", "food", "electronics", "fragile", "general", "other"].includes(packageCategory)) return res.status(400).json({ error: "Parcel category चुनें" });
      if (packageWeight !== null && (!Number.isFinite(packageWeight) || packageWeight <= 0 || packageWeight > 25)) return res.status(400).json({ error: "Bike parcel का वजन 25 KG तक होना चाहिए" });
      if (deliveryStops.some(x => x.length > 250)) return res.status(400).json({ error: "Drop address बहुत लंबा है" });
    }

    const pickupLatitude =
      req.body?.pickup_latitude == null || req.body.pickup_latitude === ""
        ? null
        : Number(req.body.pickup_latitude);

    const pickupLongitude =
      req.body?.pickup_longitude == null || req.body.pickup_longitude === ""
        ? null
        : Number(req.body.pickup_longitude);

    if (!customerName || !pickup || !dropoff) {
      return res.status(400).json({
        error: "Name, pickup and drop-off are required"
      });
    }

    if (
      customerName.length > 100 ||
      pickup.length > 250 ||
      dropoff.length > 250
    ) {
      return res.status(400).json({
        error: "Booking details are too long"
      });
    }

    const hasPickupLatitude = pickupLatitude !== null;
    const hasPickupLongitude = pickupLongitude !== null;

    if (
      hasPickupLatitude !== hasPickupLongitude ||
      (
        hasPickupLatitude &&
        (
          !Number.isFinite(pickupLatitude) ||
          pickupLatitude < -90 ||
          pickupLatitude > 90
        )
      ) ||
      (
        hasPickupLongitude &&
        (
          !Number.isFinite(pickupLongitude) ||
          pickupLongitude < -180 ||
          pickupLongitude > 180
        )
      )
    ) {
      return res.status(400).json({
        error: "Invalid pickup map coordinates"
      });
    }

    const dropoffLatitude = req.body?.dropoff_latitude == null || req.body.dropoff_latitude === "" ? null : Number(req.body.dropoff_latitude);
    const dropoffLongitude = req.body?.dropoff_longitude == null || req.body.dropoff_longitude === "" ? null : Number(req.body.dropoff_longitude);
    if (pickupLatitude === null || pickupLongitude === null || dropoffLatitude === null || dropoffLongitude === null || !Number.isFinite(dropoffLatitude) || !Number.isFinite(dropoffLongitude) || dropoffLatitude < -90 || dropoffLatitude > 90 || dropoffLongitude < -180 || dropoffLongitude > 180) return res.status(400).json({ error: "Pickup और Drop दोनों Map पर चुनना जरूरी है।" });
    const routeUrl = `https://router.project-osrm.org/route/v1/driving/${pickupLongitude},${pickupLatitude};${dropoffLongitude},${dropoffLatitude}?overview=false`;
    const routeResponse = await fetch(routeUrl, { signal: AbortSignal.timeout(10000) });
    if (!routeResponse.ok) throw new Error("Route service unavailable");
    const routeData = await routeResponse.json();
    const distanceMeters = routeData?.routes?.[0]?.distance;
    if (routeData.code !== "Ok" || !Number.isFinite(distanceMeters) || distanceMeters <= 0) return res.status(400).json({ error: "इस Pickup और Drop के बीच सड़क का Route नहीं मिला।" });
    const routeDistanceKm = distanceMeters / 1000;
    const calculatedFare = Number(activeSettings.base_fare ?? 99) + Math.max(0, Math.ceil(routeDistanceKm) - 1) * Number(activeSettings.per_km_fare ?? 5);
    const customerAccessToken = crypto.randomBytes(32).toString("base64url");
    const customerTokenHash = crypto.createHash("sha256").update(customerAccessToken).digest("hex");
    let ride;

    if (pool) {
      const result = await pool.query(
        `INSERT INTO rides
         (
           customer_name,
           customer_phone,
           pickup,
           dropoff,
           fare,
           pickup_latitude,
           pickup_longitude,
           dropoff_latitude,
           dropoff_longitude,
           route_distance_km,
           service_type,
           package_category,
           package_weight_kg,
           package_dimensions,
           receiver_name,
           receiver_phone,
           delivery_stops,
           delivery_instructions,
           is_fragile
         )
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
         RETURNING *`,
        [
          customerName,
          customerPhone,
          pickup,
          dropoff,
          calculatedFare,
          pickupLatitude,
          pickupLongitude,
          dropoffLatitude,
          dropoffLongitude,
          routeDistanceKm,
          serviceType,
          serviceType === "parcel" ? packageCategory : null,
          serviceType === "parcel" ? packageWeight : null,
          serviceType === "parcel" ? packageDimensions : null,
          serviceType === "parcel" ? receiverName : null,
          serviceType === "parcel" ? receiverPhone : null,
          JSON.stringify(serviceType === "parcel" ? deliveryStops : []),
          serviceType === "parcel" ? deliveryInstructions : null,
          serviceType === "parcel" && isFragile
        ]
      );

      ride = result.rows[0];
      await pool.query(
        "INSERT INTO ride_customer_tokens (ride_id, token_hash) VALUES ($1,$2)",
        [ride.id, customerTokenHash]
      );
    } else {
      ride = {
        id: Date.now(),
        customer_name: customerName,
        customer_phone: customerPhone,
        pickup,
        dropoff,
        driver_id: null,
        driver_name: null,
        status: "requested",
        fare: calculatedFare,
        pickup_latitude: pickupLatitude,
        pickup_longitude: pickupLongitude,
        dropoff_latitude: dropoffLatitude,
        dropoff_longitude: dropoffLongitude,
        route_distance_km: routeDistanceKm,
        service_type: serviceType,
        package_category: serviceType === "parcel" ? packageCategory : null,
        package_weight_kg: serviceType === "parcel" ? packageWeight : null,
        package_dimensions: serviceType === "parcel" ? packageDimensions : null,
        receiver_name: serviceType === "parcel" ? receiverName : null,
        receiver_phone: serviceType === "parcel" ? receiverPhone : null,
        delivery_stops: serviceType === "parcel" ? deliveryStops : [],
        delivery_instructions: serviceType === "parcel" ? deliveryInstructions : null,
        is_fragile: serviceType === "parcel" && isFragile,
        driver_latitude: null,
        driver_longitude: null,
        driver_location_updated_at: null,
        created_at: new Date().toISOString()
      };

      memoryRides.unshift(ride);
      memoryRideTokens.set(String(ride.id), customerTokenHash);
    }

    // Return the latest dispatch result so the customer immediately sees the offered driver.
    ride = await dispatchRide(ride.id) || ride;

    res.status(201).json({ ...ride, fare: calculatedFare, route_distance_km: routeDistanceKm, customer_access_token: customerAccessToken });
  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Could not create booking"
    });
  }
});


// =====================================
// CUSTOMER CANCEL BOOKING
// =====================================
app.post("/api/rides/:id/cancel", async (req, res) => {
  try {
    const id = req.params.id;
    const accessToken = String(req.headers["x-booking-token"] || "");
    if (!/^[0-9]+$/.test(id)) {
      return res.status(400).json({ error: "Invalid booking ID" });
    }
    if (accessToken.length < 40 || accessToken.length > 100) {
      return res.status(403).json({ error: "इस Booking को Cancel करने की अनुमति नहीं है। उसी डिवाइस से Booking खोलें जिससे आपने Ride बुक की थी।" });
    }

    const suppliedHash = crypto.createHash("sha256").update(accessToken).digest("hex");
    let cancelled;
    if (pool) {
      const result = await pool.query(
        `UPDATE rides
         SET status='cancelled', offer_expires_at=NULL
         WHERE id=$1
           AND status IN ('requested','accepted')
           AND EXISTS (
             SELECT 1 FROM ride_customer_tokens t
             WHERE t.ride_id=rides.id AND t.token_hash=$2
           )
         RETURNING id,status`,
        [id, suppliedHash]
      );
      cancelled = result.rows[0];
    } else {
      const ride = memoryRides.find(r => String(r.id) === id);
      const storedHash = memoryRideTokens.get(id) || "";
      if (ride && safeEqual(storedHash, suppliedHash) &&
          ["requested","accepted"].includes(ride.status)) {
        ride.status = "cancelled";
        ride.offer_expires_at = null;
        cancelled = { id: ride.id, status: ride.status };
      }
    }
    if (!cancelled) {
      return res.status(409).json({
        error: "Booking Cancel नहीं हुई। Access Token गलत है या Ride अब Cancel नहीं हो सकती।"
      });
    }
   
    void notifyCustomerRide(id, {
      title:"Sirsa Ride · Booking #"+id,
      body:"आपकी Booking Cancel हो गई है।",
      url:"/?bookingId="+encodeURIComponent(id),
      tag:"sirsa-customer-ride-"+id,
      kind:"customer",
      rideId:String(id)
    });
    res.json({ ok: true, message: "Booking cancelled", ride: cancelled });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Could not cancel booking" });
  }
});

// =====================================
// CUSTOMER PAYMENT METHOD (CASH LIVE; ONLINE GATEWAY PENDING)
// =====================================
app.post("/api/rides/:id/payment", async (req, res) => {
  try {
    const rideId = req.params.id;
    const method = String(req.body?.method || "").toLowerCase();
    const accessToken = String(req.headers["x-booking-token"] || "");
    if (!/^[0-9]+$/.test(rideId)) return res.status(400).json({ error: "Invalid booking ID" });
    if (!["cash", "upi", "card"].includes(method)) return res.status(400).json({ error: "Payment method सही नहीं है।" });
    if (accessToken.length < 40 || accessToken.length > 100) return res.status(403).json({ error: "Booking access token जरूरी है।" });
    if (method !== "cash") return res.status(400).json({ error: "UPI/Card के लिए Razorpay Checkout शुरू करें।" });
    const tokenHash = crypto.createHash("sha256").update(accessToken).digest("hex");
    if (pool) {
      const result = await pool.query(
        `UPDATE rides r
         SET payment_method='cash', payment_status='cash_collected_customer_confirmed'
         WHERE r.id=$1 AND r.status='completed'
           AND COALESCE(r.payment_status,'unpaid')='unpaid' AND r.payment_method IS NULL
           AND EXISTS (SELECT 1 FROM ride_customer_tokens t WHERE t.ride_id=r.id AND t.token_hash=$2)
         RETURNING id,payment_method,payment_status`,
        [rideId, tokenHash]
      );
      if (!result.rowCount) return res.status(409).json({ error: "Ride पूरी नहीं हुई या Booking Token गलत है।" });
      return res.json({ ok: true, message: "Cash payment को Customer द्वारा paid mark कर दिया गया। Captain को नकद भुगतान सुनिश्चित करें।", payment: result.rows[0] });
    }
    const ride = memoryRides.find(r => String(r.id) === rideId);
    const storedHash = memoryRideTokens.get(rideId) || "";
    if (!ride || ride.status !== "completed" || !safeEqual(storedHash, tokenHash)) return res.status(409).json({ error: "Ride पूरी नहीं हुई या Booking Token गलत है।" });
    if (ride.payment_method && ride.payment_method !== "cash") return res.status(409).json({ error: "Payment method पहले से दर्ज है।" });
    ride.payment_method = "cash";
    ride.payment_status = "cash_collected_customer_confirmed";
    return res.json({ ok: true, message: "Cash payment को Customer द्वारा paid mark कर दिया गया। Captain को नकद भुगतान सुनिश्चित करें।", payment: { id: ride.id, payment_method: ride.payment_method, payment_status: ride.payment_status } });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Payment method save नहीं हो पाया।" });
  }
});

// =====================================
// RAZORPAY ONLINE PAYMENT
// =====================================
function razorpayCredentials() {
  const keyId = String(process.env.RAZORPAY_KEY_ID || "").trim();
  const keySecret = String(process.env.RAZORPAY_KEY_SECRET || "").trim();
  if (!keyId || !keySecret) throw new Error("Razorpay API keys Render Environment में configure नहीं हैं।");
  if (process.env.PAYMENTS_TEST_MODE !== "false" && !keyId.startsWith("rzp_test_")) {
    throw new Error("अभी Razorpay Test Mode Key लगाएँ। Live payments फिलहाल बंद हैं।");
  }
  return { keyId, keySecret };
}
async function razorpayApi(url, method, body, credentials) {
  const response = await fetch("https://api.razorpay.com/v1" + url, {
    method: method || "GET",
    headers: {
      "Authorization": "Basic " + Buffer.from(credentials.keyId + ":" + credentials.keySecret).toString("base64"),
      ...(body ? { "Content-Type": "application/json" } : {})
    },
    ...(body ? { body: JSON.stringify(body) } : {})
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error?.description || "Razorpay API request failed");
    error.status = response.status;
    throw error;
  }
  return data;
}
async function getCustomerPaymentRide(rideId, tokenHash) {
  if (pool) {
    const result = await pool.query(
      `SELECT r.id,r.status,r.fare,r.payment_method,r.payment_status,r.razorpay_order_id,r.razorpay_payment_id,
              t.token_hash AS customer_token_hash
       FROM rides r LEFT JOIN ride_customer_tokens t ON t.ride_id=r.id WHERE r.id=$1`,
      [rideId]
    );
    const ride = result.rows[0];
    if (!ride || !safeEqual(ride.customer_token_hash || "", tokenHash)) return null;
    return ride;
  }
  const ride = memoryRides.find(r => String(r.id) === String(rideId));
  if (!ride || !safeEqual(memoryRideTokens.get(String(rideId)) || "", tokenHash)) return null;
  return ride;
}
app.post("/api/rides/:id/payment/order", async (req, res) => {
  let claimedRide = null;
  let claimedInDatabase = false;
  let razorpayOrderCreated = false;
  try {
    const rideId = String(req.params.id || "");
    const method = String(req.body?.method || "").toLowerCase();
    const accessToken = String(req.headers["x-booking-token"] || "");
    if (!/^[0-9]+$/.test(rideId)) return res.status(400).json({ error: "Invalid booking ID" });
    if (!["upi", "card"].includes(method)) return res.status(400).json({ error: "UPI या Card चुनें।" });
    if (accessToken.length < 40 || accessToken.length > 100) return res.status(403).json({ error: "Booking access token जरूरी है।" });

    const tokenHash = crypto.createHash("sha256").update(accessToken).digest("hex");
    const ride = await getCustomerPaymentRide(rideId, tokenHash);
    if (!ride || ride.status !== "completed") return res.status(409).json({ error: "सिर्फ पूरी हुई Ride का भुगतान किया जा सकता है।" });
    if (ride.payment_status === "paid" || ride.payment_status === "cash_collected_customer_confirmed" || ride.payment_method === "cash") {
      return res.status(409).json({ error: "इस Ride का भुगतान पहले ही दर्ज है।" });
    }

    const credentials = razorpayCredentials();

    // Reuse an existing order for a retry; never replace an order that may still be paid.
    if (ride.payment_status === "pending") {
      if (ride.payment_method !== method || !ride.razorpay_order_id) {
        return res.status(409).json({ error: "पहले से एक Payment प्रक्रिया चल रही है। कृपया कुछ देर बाद Booking Refresh करें।" });
      }
      const existing = await razorpayApi("/orders/" + encodeURIComponent(ride.razorpay_order_id), "GET", null, credentials);
      return res.json({ ok: true, key_id: credentials.keyId, order_id: existing.id, amount: existing.amount, currency: existing.currency, name: "Sirsa Ride", description: "Ride #" + rideId + " payment" });
    }

    if (pool) {
      // Atomically reserve the payment method before contacting Razorpay.
      const claim = await pool.query(
        "UPDATE rides SET payment_method=$2,payment_status='pending' WHERE id=$1 AND status='completed' AND COALESCE(payment_status,'unpaid')='unpaid' AND payment_method IS NULL RETURNING id,fare",
        [rideId, method]
      );
      if (!claim.rowCount) return res.status(409).json({ error: "Payment method पहले से चुना जा चुका है। Booking Refresh करें।" });
      claimedRide = { id: rideId, fare: claim.rows[0].fare };
      claimedInDatabase = true;
    } else {
      if (ride.payment_status !== "unpaid" && ride.payment_status !== undefined) {
        return res.status(409).json({ error: "Payment method पहले से चुना जा चुका है। Booking Refresh करें।" });
      }
      if (ride.payment_method) return res.status(409).json({ error: "Payment method पहले से चुना जा चुका है। Booking Refresh करें।" });
      ride.payment_method = method;
      ride.payment_status = "pending";
      claimedRide = ride;
    }

    const amount = Math.round(Number(claimedRide.fare || 0) * 100);
    if (!Number.isSafeInteger(amount) || amount < 100) throw new Error("Ride का किराया सही नहीं है।");
    const order = await razorpayApi("/orders", "POST", {
      amount, currency: "INR", receipt: "ride_" + rideId,
      notes: { ride_id: rideId, payment_method_requested: method, platform: "Sirsa Ride" }
    }, credentials);

    razorpayOrderCreated = true;

    if (pool) {
      const saved = await pool.query(
        "UPDATE rides SET razorpay_order_id=$2 WHERE id=$1 AND payment_status='pending' AND payment_method=$3 AND razorpay_order_id IS NULL RETURNING id",
        [rideId, order.id, method]
      );
      if (!saved.rowCount) return res.status(409).json({ error: "Payment state बदल गई है। Booking Refresh करें।" });
    } else {
      claimedRide.razorpay_order_id = order.id;
    }

    res.json({ ok: true, key_id: credentials.keyId, order_id: order.id, amount: order.amount, currency: order.currency, name: "Sirsa Ride", description: "Ride #" + rideId + " payment" });
  } catch (error) {
    // Release the reservation only when no Razorpay order was saved.
    try {
      if (claimedInDatabase && !razorpayOrderCreated) {
        await pool.query("UPDATE rides SET payment_method=NULL,payment_status='unpaid' WHERE id=$1 AND payment_status='pending' AND razorpay_order_id IS NULL", [String(req.params.id)]);
      } else if (claimedRide && !claimedRide.razorpay_order_id && !razorpayOrderCreated) {
        claimedRide.payment_method = null;
        claimedRide.payment_status = "unpaid";
      }
    } catch (releaseError) {
      console.error("Payment reservation release error:", releaseError.message);
    }
    console.error("Razorpay order error:", error.message);
    res.status(error.status || 500).json({ error: error.message || "Payment order नहीं बन पाया।" });
  }
});
app.post("/api/rides/:id/payment/verify", async (req, res) => {
  try {
    const rideId = String(req.params.id || "");
    const accessToken = String(req.headers["x-booking-token"] || "");
    const orderId = String(req.body?.razorpay_order_id || "");
    const paymentId = String(req.body?.razorpay_payment_id || "");
    const signature = String(req.body?.razorpay_signature || "");
    if (!/^[0-9]+$/.test(rideId) || !orderId || !paymentId || !signature) return res.status(400).json({ error: "Payment verification details अधूरी हैं।" });
    if (accessToken.length < 40 || accessToken.length > 100) return res.status(403).json({ error: "Booking access token जरूरी है।" });
    const tokenHash = crypto.createHash("sha256").update(accessToken).digest("hex");
    const ride = await getCustomerPaymentRide(rideId, tokenHash);
    if (!ride || ride.status !== "completed") return res.status(409).json({ error: "Ride verify नहीं हो सकी।" });
    if (ride.payment_status === "paid") {
      if (ride.razorpay_order_id === orderId && ride.razorpay_payment_id === paymentId) {
        return res.json({ ok: true, message: "Payment पहले ही verify हो चुकी है।" });
      }
      return res.status(409).json({ error: "इस Booking पर दूसरी Payment पहले ही verify हो चुकी है।" });
    }
    if (ride.payment_status !== "pending" || !["upi", "card"].includes(String(ride.payment_method || "").toLowerCase())) {
      return res.status(409).json({ error: "इस Booking पर कोई सक्रिय online payment नहीं मिली।" });
    }
    if (ride.razorpay_order_id !== orderId) return res.status(400).json({ error: "Order ID इस Booking से मेल नहीं खाती।" });
    const credentials = razorpayCredentials();
    const expected = crypto.createHmac("sha256", credentials.keySecret).update(orderId + "|" + paymentId).digest("hex");
    if (!safeEqual(expected, signature)) return res.status(400).json({ error: "Razorpay signature verification असफल।" });
    let payment = await razorpayApi("/payments/" + encodeURIComponent(paymentId), "GET", null, credentials);
    if (payment.order_id !== orderId || Number(payment.amount) !== Math.round(Number(ride.fare || 0) * 100)) return res.status(400).json({ error: "Payment amount या Order ID मेल नहीं खाती।" });
    if (payment.status === "authorized") {
      payment = await razorpayApi("/payments/" + encodeURIComponent(paymentId) + "/capture", "POST", { amount: payment.amount, currency: payment.currency || "INR" }, credentials);
    }
    if (payment.status !== "captured") return res.status(409).json({ error: "Payment capture pending है। Razorpay status: " + payment.status });
    if (pool) {
      const updated = await pool.query(
        "UPDATE rides SET payment_status='paid',razorpay_payment_id=$2 WHERE id=$1 AND razorpay_order_id=$3 AND payment_status='pending' RETURNING id",
        [rideId, paymentId, orderId]
      );
      if (!updated.rowCount) {
        const current = await pool.query("SELECT payment_status,razorpay_payment_id,razorpay_order_id FROM rides WHERE id=$1", [rideId]);
        if (current.rows[0]?.payment_status !== "paid" || current.rows[0]?.razorpay_payment_id !== paymentId || current.rows[0]?.razorpay_order_id !== orderId) {
          return res.status(409).json({ error: "इस Booking पर दूसरी Payment पहले ही verify हो चुकी है या Payment status update नहीं हो पाया।" });
        }
      }
    } else { ride.payment_status = "paid"; ride.razorpay_payment_id = paymentId; }
    res.json({ ok: true, message: "Razorpay payment verify और capture हो गई।", payment_status: "paid" });
  } catch (error) {
    console.error("Razorpay verification error:", error.message);
    res.status(error.status || 500).json({ error: error.message || "Payment verification असफल।" });
  }
});

// =====================================
// CUSTOMER RIDE TRACKING
// =====================================

// Demo endpoint: booking ID alone is not sufficient security for public launch.

app.get("/api/rides/:id/tracking", async (req, res) => {
  try {
    const rideId = req.params.id;

    if (!/^[0-9]+$/.test(rideId)) {
      return res.status(400).json({
        error: "Invalid booking ID"
      });
    }

    const accessToken = String(req.headers["x-booking-token"] || "");
    const suppliedHash = accessToken
      ? crypto.createHash("sha256").update(accessToken).digest("hex")
      : "";
    let ride;
    let storedTokenHash = "";

    if (pool) {
      const result = await pool.query(
        `SELECT
           r.id,
           r.pickup,
           r.dropoff,
           r.driver_id,
           r.driver_name,
           d.phone AS driver_phone,
           r.status,
           r.fare,
           r.payment_method,
           r.payment_status,
           r.pickup_latitude,
           r.pickup_longitude,
           r.driver_latitude,
           r.driver_longitude,
           r.driver_location_updated_at,
           r.created_at,
           t.token_hash AS customer_token_hash
         FROM rides r
         LEFT JOIN drivers d ON d.id=r.driver_id
         LEFT JOIN ride_customer_tokens t ON t.ride_id=r.id
         WHERE r.id=$1`,
        [rideId]
      );

      ride = result.rows[0];
      storedTokenHash = ride?.customer_token_hash || "";
      if (ride) delete ride.customer_token_hash;
    } else {
      const found = memoryRides.find(
        r => String(r.id) === rideId
      );

      if (found) {
        ride = {
          id: found.id,
          created_at: found.created_at ?? null,
          pickup: found.pickup,
          dropoff: found.dropoff,
          driver_id: found.driver_id ?? null,
          driver_name: found.driver_name,
          driver_phone: found.driver_id
            ? (memoryDrivers.find(d => String(d.id) === String(found.driver_id))?.phone || null)
            : null,
          status: found.status,
          fare: found.fare,
          payment_method: found.payment_method ?? null,
          payment_status: found.payment_status ?? "unpaid",
          pickup_latitude: found.pickup_latitude ?? null,
          pickup_longitude: found.pickup_longitude ?? null,
          driver_latitude: found.driver_latitude ?? null,
          driver_longitude: found.driver_longitude ?? null,
          driver_location_updated_at:
            found.driver_location_updated_at ?? null
        };
        storedTokenHash = memoryRideTokens.get(rideId) || "";
      }
    }

    if (!ride) {
      return res.status(404).json({
        error: "Booking not found"
      });
    }

    // New bookings require their private access token; older bookings remain trackable.
    if (
  !storedTokenHash ||
  !suppliedHash ||
  !safeEqual(storedTokenHash, suppliedHash)
) {
  return res.status(403).json({
    error: "Valid booking access token required"
  });
}

    res.json(ride);
  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Could not load tracking information"
    });
  }
});

// =====================================
// DISABLE OLD UNAUTHENTICATED RIDE UPDATE
// =====================================

app.patch("/api/rides/:id", (_req, res) => {
  res.status(403).json({
    error: "Direct ride updates are disabled. Use authenticated driver or admin actions."
  });
});

// =====================================
// PAGES
// =====================================

app.get("/admin", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "admin.html"));
});

app.get("/driver", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "driver.html"));
});

app.get("*", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// =====================================
// START SERVER
// =====================================

initDb()
  .then(() => {
    setInterval(() => expireAndRedispatch().catch(error => console.error("Dispatch sweep failed:",error)),5000);
    server.listen(port, () => {
      console.log(`Sirsa Ride running on ${port}`);
    });
  })
  .catch(error => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
