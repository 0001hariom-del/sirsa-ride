require("dotenv").config();

const express = require("express");
const http = require("http");
const crypto = require("crypto");
const { Pool } = require("pg");
const path = require("path");
const majorMapLocations = require("./data/major-map-locations.json");
const { selectNearestEligibleDriver } = require("./dispatch-utils");
const { dedupeRoutes } = require("./route-utils");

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
let memoryAppSettings = { bike_enabled:true, auto_enabled:true, parcel_enabled:true, base_fare:0, per_km_fare:10, bike_per_km_fare:10, auto_per_km_fare:12, platform_commission_percent:15, service_areas:["Sirsa","Ellenabad"] };
const memoryRideTokens = new Map();
const memoryRideRatings = new Map();

const loginAttempts = new Map();
const bookingRateLimits = new Map();
const mapSearchRateLimits = new Map();
const mapReverseRateLimits = new Map();
const mapNavigationRateLimits = new Map();
const mapRouteMemoryCache = new Map();
const mapSearchMemoryCache = new Map();
const mapReverseMemoryCache = new Map();

app.set("trust proxy", 1);
app.use(express.json({ limit: "18mb", verify: (req, res, buffer) => { req.rawBody = Buffer.from(buffer); } }));
app.use(express.static(path.join(__dirname, "public")));

if (process.env.DATABASE_URL) {
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DB_SSL === "true"
      ? { rejectUnauthorized: false }
      : undefined
  });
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
      fare INTEGER NOT NULL DEFAULT 0,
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
    CREATE TABLE IF NOT EXISTS customer_profiles (
      firebase_uid TEXT PRIMARY KEY,
      phone TEXT NOT NULL UNIQUE,
      full_name TEXT NOT NULL,
      email TEXT,
      email_consent BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query("CREATE INDEX IF NOT EXISTS customer_profiles_created_idx ON customer_profiles(created_at DESC)");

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
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS payment_reference TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS payment_submitted_at TIMESTAMPTZ");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS payment_verified_at TIMESTAMPTZ");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS share_token_hash TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS cancellation_reason TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS admin_completion_note TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS admin_completed_at TIMESTAMPTZ");
  await pool.query(`CREATE TABLE IF NOT EXISTS captain_cash_deposits (id BIGSERIAL PRIMARY KEY, ride_id BIGINT NOT NULL UNIQUE REFERENCES rides(id) ON DELETE CASCADE, driver_id BIGINT NOT NULL REFERENCES drivers(id) ON DELETE CASCADE, amount INTEGER NOT NULL CHECK (amount > 0), payment_reference TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','verified','rejected')), admin_note TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), processed_at TIMESTAMPTZ)`);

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
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS pickup_place_name TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS pickup_complete_address TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS pickup_location_source TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS dropoff_place_name TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS dropoff_complete_address TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS dropoff_location_source TEXT");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS route_geometry JSONB");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS intercity_trip_type TEXT NOT NULL DEFAULT 'one_way'");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS intercity_return_date DATE");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS intercity_return_time TIME");
  await pool.query(`CREATE TABLE IF NOT EXISTS customer_location_history (
    id BIGSERIAL PRIMARY KEY,
    ride_id BIGINT NOT NULL REFERENCES rides(id) ON DELETE CASCADE,
    customer_phone TEXT,
    location_role TEXT NOT NULL CHECK(location_role IN ('pickup','dropoff')),
    place_name TEXT,
    complete_address TEXT NOT NULL,
    latitude DOUBLE PRECISION NOT NULL,
    longitude DOUBLE PRECISION NOT NULL,
    source TEXT NOT NULL DEFAULT 'customer_pin',
    accuracy_m DOUBLE PRECISION,
    selected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(ride_id,location_role)
  )`);
  await pool.query("CREATE INDEX IF NOT EXISTS customer_location_history_coords_idx ON customer_location_history(latitude,longitude)");
  await pool.query("CREATE INDEX IF NOT EXISTS customer_location_history_phone_idx ON customer_location_history(customer_phone,selected_at DESC)");
  await pool.query(`CREATE TABLE IF NOT EXISTS customer_location_selections (
    id BIGSERIAL PRIMARY KEY,
    customer_phone TEXT,
    location_role TEXT NOT NULL CHECK(location_role IN ('pickup','dropoff')),
    place_name TEXT,
    complete_address TEXT NOT NULL,
    latitude DOUBLE PRECISION NOT NULL,
    longitude DOUBLE PRECISION NOT NULL,
    source TEXT NOT NULL DEFAULT 'customer_pin',
    accuracy_m DOUBLE PRECISION,
    selected_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query("CREATE INDEX IF NOT EXISTS customer_location_selections_phone_idx ON customer_location_selections(customer_phone,selected_at DESC)");
  // Shared catalog of customer-confirmed places, reused by future map searches.
  await pool.query(`CREATE TABLE IF NOT EXISTS map_saved_locations (
    id BIGSERIAL PRIMARY KEY,
    location_key TEXT NOT NULL UNIQUE,
    place_name TEXT NOT NULL DEFAULT '',
    complete_address TEXT NOT NULL,
    latitude DOUBLE PRECISION NOT NULL,
    longitude DOUBLE PRECISION NOT NULL,
    source TEXT NOT NULL DEFAULT 'customer_pin',
    selection_count INTEGER NOT NULL DEFAULT 1,
    last_selected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query("CREATE INDEX IF NOT EXISTS map_saved_locations_name_idx ON map_saved_locations(lower(place_name))");
  await pool.query("CREATE INDEX IF NOT EXISTS map_saved_locations_address_idx ON map_saved_locations(lower(complete_address))");
  await pool.query("ALTER TABLE map_saved_locations ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'Other'");
  await pool.query("ALTER TABLE map_saved_locations ADD COLUMN IF NOT EXISTS area_name TEXT NOT NULL DEFAULT 'Ellenabad'");
  await pool.query("ALTER TABLE map_saved_locations ADD COLUMN IF NOT EXISTS search_keywords TEXT NOT NULL DEFAULT ''");

  // Idempotently seed curated, named public map POIs. Existing manual coordinates/names are never overwritten.
  for (const place of majorMapLocations.places) {
    const area = getServiceArea(place.latitude, place.longitude);
    if (!area || area.id !== place.area || !isSirsaServicePoint(place.latitude, place.longitude, place.address)) continue;
    const locationKey = (place.name.toLowerCase().normalize("NFKC").replace(/[^\p{L}\p{N}]+/gu, " ").trim()
      + " " + Number(place.latitude).toFixed(5) + "," + Number(place.longitude).toFixed(5)).slice(0, 450);
    const completeAddress = [place.address, area.name, "Sirsa, Haryana, India"].filter(Boolean).join(", ").slice(0, 500);
    const keywords = [place.name, place.category, area.name, place.keywords].filter(Boolean).join(", ").slice(0, 1200);
    await pool.query(`
      INSERT INTO map_saved_locations
        (location_key, place_name, complete_address, latitude, longitude, source, category, area_name, search_keywords)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
      ON CONFLICT (location_key) DO UPDATE SET
        category = CASE WHEN map_saved_locations.category = 'Other' THEN EXCLUDED.category ELSE map_saved_locations.category END,
        area_name = EXCLUDED.area_name,
        search_keywords = CASE
          WHEN POSITION($9 IN COALESCE(map_saved_locations.search_keywords,'')) > 0 THEN map_saved_locations.search_keywords
          ELSE LEFT(CONCAT_WS(', ', NULLIF(map_saved_locations.search_keywords,''), $9), 1200)
        END
    `, [locationKey, place.name, completeAddress, Number(place.latitude), Number(place.longitude),
      "seed_" + place.source, place.category, area.name, keywords]);
  }
  mapSearchMemoryCache.clear();


  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS service_type TEXT NOT NULL DEFAULT 'ride'");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS ride_vehicle_type TEXT NOT NULL DEFAULT 'bike'");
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
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS wallet_credit_used INTEGER NOT NULL DEFAULT 0");
  await pool.query("ALTER TABLE rides ADD COLUMN IF NOT EXISTS customer_payable INTEGER");
  await pool.query("UPDATE rides SET customer_payable=fare WHERE customer_payable IS NULL");
  await pool.query(`CREATE TABLE IF NOT EXISTS ride_ratings (
    ride_id BIGINT PRIMARY KEY REFERENCES rides(id) ON DELETE CASCADE,
    rating SMALLINT NOT NULL CHECK (rating BETWEEN 1 AND 5),
    feedback TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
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
  await pool.query(`CREATE TABLE IF NOT EXISTS app_settings (id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id=1), settings JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS map_search_cache (query_key TEXT PRIMARY KEY, results JSONB NOT NULL DEFAULT '[]'::jsonb, fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query("ALTER TABLE rides ALTER COLUMN fare SET DEFAULT 0");
  await pool.query("UPDATE app_settings SET settings=jsonb_set(COALESCE(settings,'{}'::jsonb),'{base_fare}','0'::jsonb,true),updated_at=NOW() WHERE id=1 AND COALESCE(settings->>'base_fare','0') <> '0'");
  await pool.query(`INSERT INTO app_settings (id,settings) VALUES (1,$1::jsonb) ON CONFLICT (id) DO NOTHING`,[JSON.stringify(memoryAppSettings)]);
  await pool.query(`UPDATE app_settings SET settings=(CASE WHEN settings ? 'bike_per_km_fare' THEN settings ELSE settings || '{"bike_per_km_fare":10}'::jsonb END) || (CASE WHEN settings ? 'auto_per_km_fare' THEN '{}'::jsonb ELSE '{"auto_per_km_fare":12}'::jsonb END) || (CASE WHEN settings ? 'auto_enabled' THEN '{}'::jsonb ELSE '{"auto_enabled":true}'::jsonb END) WHERE id=1`);

  // Referral reporting and non-cash customer wallet audit tables.
  await pool.query(`CREATE TABLE IF NOT EXISTS referral_claims (
    id BIGSERIAL PRIMARY KEY,
    referral_code TEXT NOT NULL,
    referrer_phone TEXT NOT NULL,
    referred_phone TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','rewarded','rejected')),
    qualifying_ride_id BIGINT UNIQUE REFERENCES rides(id) ON DELETE SET NULL,
    reward_amount INTEGER NOT NULL DEFAULT 50 CHECK (reward_amount=50),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rewarded_at TIMESTAMPTZ,
    CHECK (referrer_phone <> referred_phone)
  )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS referral_claims_referrer_idx ON referral_claims(referrer_phone,created_at DESC)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS customer_wallet_ledger (
    id BIGSERIAL PRIMARY KEY,
    customer_phone TEXT NOT NULL,
    amount INTEGER NOT NULL CHECK (amount <> 0),
    entry_type TEXT NOT NULL CHECK (entry_type IN ('referral_credit','ride_redemption','admin_adjustment')),
    referral_claim_id BIGINT UNIQUE REFERENCES referral_claims(id) ON DELETE SET NULL,
    ride_id BIGINT REFERENCES rides(id) ON DELETE SET NULL,
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query(`CREATE INDEX IF NOT EXISTS customer_wallet_phone_idx ON customer_wallet_ledger(customer_phone,created_at DESC)`);
  await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS customer_wallet_one_redemption_per_ride ON customer_wallet_ledger(ride_id) WHERE entry_type = 'ride_redemption' AND ride_id IS NOT NULL");
  await pool.query(`CREATE TABLE IF NOT EXISTS customer_referral_profiles (
    customer_phone TEXT PRIMARY KEY,
    referral_code TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
}

// Verify Firebase ID tokens against Google's Identity Toolkit before accepting bookings.
async function verifyFirebaseCustomerToken(idToken) {
 const firebaseConfig=JSON.parse(process.env.FIREBASE_WEB_CONFIG||"{}");
 const apiKey = firebaseConfig.apiKey || process.env.FIREBASE_API_KEY || "AIzaSyB7-WrxDlWROMVZkPdtdMLqYgPwmNqfrJc";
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

// Referral reward is granted once, only after the referred customer's first completed and payment-verified ride.
async function awardReferralForRide(rideId) {
  if (!pool) return { awarded:false, reason:"database_unavailable" };
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    const rideResult=await client.query("SELECT id,customer_phone,status,payment_status,created_at FROM rides WHERE id=$1 FOR UPDATE",[rideId]);
    const ride=rideResult.rows[0];
    if(!ride || ride.status!=="completed" || !["paid","cash_deposit_verified"].includes(String(ride.payment_status||""))) {
      await client.query("ROLLBACK"); return {awarded:false,reason:"ride_not_settled"};
    }
    const claimResult=await client.query("SELECT * FROM referral_claims WHERE referred_phone=$1 AND status='pending' FOR UPDATE",[ride.customer_phone]);
    const claim=claimResult.rows[0];
    if(!claim){await client.query("COMMIT");return {awarded:false,reason:"no_pending_referral"};}
    const prior=await client.query(`SELECT 1 FROM rides
      WHERE customer_phone=$1 AND status='completed'
        AND payment_status IN ('paid','cash_deposit_verified')
        AND (created_at<$2 OR (created_at=$2 AND id<$3))
      LIMIT 1`,[ride.customer_phone,ride.created_at,ride.id]);
    if(prior.rowCount){await client.query("UPDATE referral_claims SET status='rejected' WHERE id=$1 AND status='pending'",[claim.id]);await client.query("COMMIT");return {awarded:false,reason:"not_first_paid_ride"};}
    const credit=await client.query(`INSERT INTO customer_wallet_ledger
      (customer_phone,amount,entry_type,referral_claim_id,ride_id,note)
      VALUES($1,50,'referral_credit',$2,$3,'First completed and payment-verified referral ride')
      ON CONFLICT (referral_claim_id) DO NOTHING RETURNING id`,[claim.referrer_phone,claim.id,ride.id]);
    if(credit.rowCount){
      await client.query("UPDATE referral_claims SET status='rewarded',qualifying_ride_id=$2,rewarded_at=NOW() WHERE id=$1",[claim.id,ride.id]);
    }
    await client.query("COMMIT");
    return {awarded:Boolean(credit.rowCount),reason:credit.rowCount?"rewarded":"already_credited"};
  } catch(error) {
    await client.query("ROLLBACK").catch(()=>{}); throw error;
  } finally {client.release();}
}

async function getVerifiedCustomer(req) {
  const header=String(req.headers.authorization||"");
  const token=header.startsWith("Bearer ")?header.slice(7).trim():"";
  if(!token) throw Object.assign(new Error("मोबाइल OTP verify करना जरूरी है।"),{status:401});
  const user=await verifyFirebaseCustomerToken(token);
  return { phone:user.phoneNumber, uid:user.localId };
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

      // Completed rides never make a Captain operationally busy.
      // Cash settlement remains tracked separately in Payments and must not block dispatch.
      const busyRows = await client.query(
        "SELECT DISTINCT driver_id FROM rides WHERE driver_id IS NOT NULL AND (status IN ('accepted','started') OR (status='requested' AND offer_expires_at>NOW()))"
      );
      const busy = new Set(busyRows.rows.map(row => String(row.driver_id)));
      const candidateRows = await client.query(
        `SELECT id,name,latitude,longitude,status,kyc_status,is_online,
                location_updated_at,vehicle_type
         FROM drivers
         WHERE status='active' AND kyc_status='approved' AND is_online=TRUE
           AND latitude IS NOT NULL AND longitude IS NOT NULL
           AND location_updated_at>NOW()-INTERVAL '90 seconds'
           AND LOWER(vehicle_type)=LOWER($1)`
      , [ride.ride_vehicle_type || 'bike']);
      const tried = Array.isArray(ride.dispatch_attempted_driver_ids)
        ? ride.dispatch_attempted_driver_ids.map(String) : [];
      const nearest = selectNearestEligibleDriver({
        pickupLatitude: ride.pickup_latitude,
        pickupLongitude: ride.pickup_longitude,
        candidates: candidateRows.rows,
        requiredVehicleType: ride.ride_vehicle_type || "bike",
        busyDriverIds: [...busy],
        attemptedDriverIds: tried
      });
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
      return assigned.rows[0] || null;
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
  // Completed rides (including cash-settlement-pending rides) do not block new offers.
  // Only an accepted/started ride or a live 30-second offer makes a Captain busy.
  memoryRides.filter(r => r.driver_id &&
    (['accepted','started'].includes(r.status) ||
     (r.status === 'requested' && r.offer_expires_at &&
      new Date(r.offer_expires_at).getTime() > Date.now()))
  ).forEach(r => busy.add(String(r.driver_id)));
  const tried = Array.isArray(ride.dispatch_attempted_driver_ids)
    ? ride.dispatch_attempted_driver_ids.map(String) : [];
  const nearest = selectNearestEligibleDriver({
    pickupLatitude: ride.pickup_latitude,
    pickupLongitude: ride.pickup_longitude,
    candidates: memoryDrivers,
    requiredVehicleType: ride.ride_vehicle_type || 'bike',
    busyDriverIds: [...busy],
    attemptedDriverIds: tried
  });
  if (!nearest) return null;
  ride = memoryRides.find(r =>
    String(r.id) === String(rideId) && r.status === 'requested' && !r.driver_id
  );
  if (!ride) return null;
  ride.driver_id = nearest.id;
  ride.driver_name = nearest.name;
  ride.offer_expires_at = new Date(Date.now() + 30000).toISOString();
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

// Admin emergency completion for a ride stuck in Started state.
// This closes the ride operationally but never marks its payment as paid.
app.patch("/api/admin/rides/:id/complete", requireAdmin, async (req, res) => {
  const rideId = String(req.params.id || "");
  if (!/^\d+$/.test(rideId)) return res.status(400).json({ error: "Invalid Booking ID." });
  try {
    if (pool) {
      const result = await pool.query(
        `UPDATE rides
         SET status='completed',
             admin_completed_at=NOW(),
             payment_status=CASE
               WHEN COALESCE(payment_status,'unpaid')='unpaid' AND payment_method IS NULL THEN 'payment_due'
               ELSE payment_status
             END,
             driver_latitude=NULL,
             driver_longitude=NULL,
             driver_location_updated_at=NULL
         WHERE id=$1 AND status='started'
         RETURNING id,status,payment_status,admin_completed_at`,
        [rideId]
      );
      if (!result.rowCount) {
        const existing = await pool.query("SELECT status FROM rides WHERE id=$1", [rideId]);
        if (!existing.rowCount) return res.status(404).json({ error: "Booking नहीं मिली।" });
        return res.status(409).json({ error: "यह Ride Started स्थिति में नहीं है। Current status: " + existing.rows[0].status });
      }
      await awardReferralForRide(rideId).catch(error => console.error("Referral reward check failed:", error));
      return res.json({ ok: true, ride: result.rows[0], message: "Ride Admin द्वारा force complete कर दी गई। Payment status अलग से verify करें।" });
    }
    const ride = memoryRides.find(item => String(item.id) === rideId);
    if (!ride) return res.status(404).json({ error: "Booking नहीं मिली।" });
    if (ride.status !== "started") return res.status(409).json({ error: "यह Ride Started स्थिति में नहीं है। Current status: " + ride.status });
    ride.status = "completed";
    ride.admin_completed_at = new Date().toISOString();
    if ((!ride.payment_status || ride.payment_status === "unpaid") && !ride.payment_method) ride.payment_status = "payment_due";
    ride.driver_latitude = null;
    ride.driver_longitude = null;
    ride.driver_location_updated_at = null;
    await awardReferralForRide(rideId).catch(error => console.error("Referral reward check failed:", error));
    return res.json({ ok: true, ride: { id: ride.id, status: ride.status, payment_status: ride.payment_status, admin_completed_at: ride.admin_completed_at }, message: "Ride Admin द्वारा force complete कर दी गई। Payment status अलग से verify करें।" });
  } catch (error) {
    console.error("Admin force-complete ride error:", error);
    return res.status(500).json({ error: "Ride complete नहीं हो सकी।" });
  }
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

app.get("/api/admin/live-map", requireAdmin, async (_req,res) => {
  try {
    if (pool) {
      const [driversResult,ridesResult] = await Promise.all([
        pool.query(`SELECT id,name,vehicle_type,vehicle_number,latitude,longitude,location_updated_at,is_online
          FROM drivers WHERE status='active' AND kyc_status='approved' AND is_online=TRUE
          AND latitude IS NOT NULL AND longitude IS NOT NULL
          AND location_updated_at > NOW()-INTERVAL '90 seconds' ORDER BY name`),
        pool.query(`SELECT r.id,r.status,r.customer_name,r.pickup,r.dropoff,r.pickup_latitude,r.pickup_longitude,
          r.dropoff_latitude,r.dropoff_longitude,r.driver_id,r.driver_name,r.driver_latitude,r.driver_longitude,
          r.driver_location_updated_at,d.latitude AS captain_latitude,d.longitude AS captain_longitude,
          d.location_updated_at AS captain_location_updated_at,d.name AS captain_name,d.vehicle_type,d.vehicle_number
          FROM rides r LEFT JOIN drivers d ON d.id=r.driver_id
          WHERE r.status IN ('accepted','started') ORDER BY r.created_at DESC LIMIT 300`)
      ]);
      return res.json({captains:driversResult.rows,rides:ridesResult.rows,server_time:new Date().toISOString()});
    }
    const now=Date.now();
    const captains=memoryDrivers.filter(d=>d.status==='active'&&d.kyc_status==='approved'&&d.is_online&&d.latitude!=null&&d.longitude!=null&&d.location_updated_at&&now-new Date(d.location_updated_at).getTime()<=90000);
    const rides=memoryRides.filter(r=>['accepted','started'].includes(r.status)).map(r=>{const d=memoryDrivers.find(x=>String(x.id)===String(r.driver_id))||{};return {...r,captain_latitude:d.latitude??null,captain_longitude:d.longitude??null,captain_location_updated_at:d.location_updated_at??null,captain_name:d.name??null,vehicle_type:d.vehicle_type??null,vehicle_number:d.vehicle_number??null};});
    return res.json({captains,rides,server_time:new Date().toISOString()});
  } catch(error) { console.error("Admin live map error:",error); return res.status(500).json({error:"Live map data could not be loaded"}); }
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
          COALESCE(SUM(fare) FILTER (WHERE status='completed'),0)::int AS earnings,
          COALESCE(SUM(fare) FILTER (WHERE status='completed' AND (payment_method='cash' OR payment_status='cash_collected_customer_confirmed')),0)::int AS cash_received,
          COALESCE(SUM(fare) FILTER (WHERE status='completed' AND payment_status='paid' AND payment_method IN ('upi','card')),0)::int AS online_received,
          COALESCE(SUM(fare) FILTER (WHERE status='completed' AND (payment_method='cash' OR payment_status='cash_collected_customer_confirmed' OR (payment_status='paid' AND payment_method IN ('upi','card')))),0)::int AS total_collected,
          COALESCE(SUM(route_distance_km) FILTER (WHERE status='completed'),0)::numeric(12,2) AS total_km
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
      earnings: 0,
      cash_received: 0,
      online_received: 0,
      total_collected: 0,
      total_km: 0
    };

    for (const ride of memoryRides) {
      if (summary[ride.status] !== undefined) {
        summary[ride.status]++;
      }

      if (ride.status === "completed") {
        summary.earnings += Number(ride.fare || 0);
        const mode=String(ride.payment_method||"").toLowerCase();
        const paid=String(ride.payment_status||"").toLowerCase();
        if(mode==="cash"||paid==="cash_collected_customer_confirmed") summary.cash_received+=Number(ride.fare||0);
        if(paid==="paid"&&["upi","card"].includes(mode)) summary.online_received+=Number(ride.fare||0);
        if(mode==="cash"||paid==="cash_collected_customer_confirmed"||(paid==="paid"&&["upi","card"].includes(mode))) summary.total_collected+=Number(ride.fare||0);
        summary.total_km += Number(ride.route_distance_km || 0);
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
          COUNT(r.id) FILTER (WHERE r.created_at >= date_trunc('day', NOW() AT TIME ZONE 'Asia/Kolkata') AT TIME ZONE 'Asia/Kolkata')::int AS today_rides,
          COALESCE(SUM(r.route_distance_km) FILTER (WHERE r.status='completed'),0)::numeric(12,2) AS total_km,
          COALESCE(SUM(r.fare) FILTER (WHERE r.status='completed' AND (r.payment_method='cash' OR r.payment_status='cash_collected_customer_confirmed')),0)::int AS cash_received,
          COALESCE(SUM(r.fare) FILTER (WHERE r.status='completed' AND r.payment_status='paid' AND r.payment_method IN ('upi','card')),0)::int AS online_received,
          COALESCE((SELECT ROUND(AVG(rr.rating)::numeric,2) FROM ride_ratings rr JOIN rides rated ON rated.id=rr.ride_id WHERE rated.driver_id=d.id),0)::numeric(4,2) AS average_rating,
          (SELECT COUNT(*)::int FROM ride_ratings rr JOIN rides rated ON rated.id=rr.ride_id WHERE rated.driver_id=d.id) AS rating_count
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
        today_rides:own.filter(r=>r.created_at && new Date(r.created_at).toLocaleDateString("en-CA",{timeZone:"Asia/Kolkata"})===today).length,
        total_km:own.filter(r=>r.status==="completed").reduce((sum,r)=>sum+Number(r.route_distance_km||0),0),
        cash_received:own.filter(r=>r.status==="completed"&&(r.payment_method==="cash"||r.payment_status==="cash_collected_customer_confirmed")).reduce((sum,r)=>sum+Number(r.fare||0),0),
        online_received:own.filter(r=>r.status==="completed"&&r.payment_status==="paid"&&["upi","card"].includes(String(r.payment_method||"").toLowerCase())).reduce((sum,r)=>sum+Number(r.fare||0),0),
        average_rating:(()=>{const ratings=own.map(r=>memoryRideRatings.get(String(r.id))).filter(Boolean);return ratings.length?Number((ratings.reduce((sum,x)=>sum+Number(x.rating),0)/ratings.length).toFixed(2)):0;})(),
        rating_count:own.filter(r=>memoryRideRatings.has(String(r.id))).length
      };
    });
    res.json(stats);
  } catch(error) {
    console.error(error);
    res.status(500).json({error:"Could not load captain ride statistics"});
  }
});

app.get("/api/admin/ratings", requireAdmin, async (_req,res) => {
  try {
    if (pool) {
      const result = await pool.query(
        `SELECT rr.ride_id,rr.rating,rr.feedback,rr.created_at,rr.updated_at,
                r.driver_id,d.name AS captain_name
         FROM ride_ratings rr
         JOIN rides r ON r.id=rr.ride_id
         LEFT JOIN drivers d ON d.id=r.driver_id
         ORDER BY rr.updated_at DESC LIMIT 200`
      );
      return res.json(result.rows);
    }
    const items=[];
    for (const [rideId,feedback] of memoryRideRatings.entries()) {
      const ride=memoryRides.find(r=>String(r.id)===String(rideId));
      if(!ride)continue;
      const driver=memoryDrivers.find(d=>String(d.id)===String(ride.driver_id));
      items.push({ride_id:ride.id,rating:feedback.rating,feedback:feedback.feedback||"",created_at:feedback.updated_at,updated_at:feedback.updated_at,driver_id:ride.driver_id,captain_name:driver?.name||ride.driver_name||"Captain"});
    }
    return res.json(items.sort((a,b)=>new Date(b.updated_at)-new Date(a.updated_at)).slice(0,200));
  } catch(error) {
    console.error("Admin ratings error:",error);
    return res.status(500).json({error:"Could not load customer ratings"});
  }
});

app.get("/api/admin/captains/:id/rides", requireAdmin, async (req,res) => {
  const id=String(req.params.id||"");
  if(!/^[0-9]+$/.test(id)) return res.status(400).json({error:"Invalid Captain ID"});
  try {
    if(pool) {
      const result=await pool.query(
        `SELECT rides.id,rides.customer_name,rides.pickup,rides.dropoff,
          rides.pickup_latitude,rides.pickup_longitude,rides.dropoff_latitude,rides.dropoff_longitude,
          rides.driver_latitude,rides.driver_longitude,rides.driver_location_updated_at,
          rides.route_distance_km,rides.driver_name,rides.driver_id,rides.status,rides.fare,
          rides.payment_method,rides.payment_status,rides.created_at,rides.service_type,
          COALESCE(ROUND(rides.fare*0.15),0)::int AS platform_commission,
          (rides.fare-COALESCE(ROUND(rides.fare*0.15),0))::int AS captain_share,
          rr.rating,rr.feedback AS customer_feedback
         FROM rides LEFT JOIN ride_ratings rr ON rr.ride_id=rides.id
         WHERE rides.driver_id=$1 ORDER BY rides.created_at DESC LIMIT 500`,
        [id]
      );
      return res.json(result.rows);
    }
    return res.json(memoryRides.filter(r=>String(r.driver_id)===id).sort((a,b)=>new Date(b.created_at)-new Date(a.created_at)).map(r=>{const rating=memoryRideRatings.get(String(r.id));const commission=Math.round(Number(r.fare||0)*.15);return {...r,platform_commission:commission,captain_share:Number(r.fare||0)-commission,rating:rating?.rating??null,customer_feedback:rating?.feedback||""};}));
  } catch(error) {
    console.error(error);
    res.status(500).json({error:"Could not load Captain ride details"});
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

app.get("/api/admin/payment-ledger", requireAdmin, async (_req,res) => {
  try {
    if (pool) {
      const result = await pool.query(
        `SELECT id,created_at,customer_name,driver_name,fare,
          COALESCE(customer_payable,fare) AS customer_payable,
          payment_method,payment_status,payment_reference,
          razorpay_payment_id,payment_verified_at,payment_submitted_at
         FROM rides ORDER BY created_at DESC LIMIT 500`
      );
      return res.json(result.rows);
    }
    return res.json(memoryRides.slice().sort((a,b)=>new Date(b.created_at)-new Date(a.created_at)).slice(0,500).map(ride=>({
      id:ride.id,created_at:ride.created_at,customer_name:ride.customer_name,
      driver_name:ride.driver_name,fare:ride.fare,
      customer_payable:ride.customer_payable??ride.fare,
      payment_method:ride.payment_method??null,payment_status:ride.payment_status??"payment_due",
      payment_reference:ride.payment_reference??null,
      razorpay_payment_id:ride.razorpay_payment_id??null,
      payment_verified_at:ride.payment_verified_at??null,
      payment_submitted_at:ride.payment_submitted_at??null
    })));
  } catch(error) {
    console.error("Admin payment ledger error:",error);
    res.status(500).json({error:"Payment ledger load नहीं हो पाया।"});
  }
});

// MANUAL UPI VERIFICATION & CAPTAIN CASH DEPOSITS
app.get("/api/admin/upi-payments", requireAdmin, async (_req,res) => {
  try { if(pool){const q=await pool.query("SELECT id,customer_name,driver_name,fare,COALESCE(customer_payable,fare) AS customer_payable,wallet_credit_used,payment_reference,payment_submitted_at,payment_status FROM rides WHERE payment_method='upi' AND payment_status='upi_verification_pending' ORDER BY payment_submitted_at ASC LIMIT 200");return res.json(q.rows);} return res.json(memoryRides.filter(r=>r.payment_method==="upi"&&r.payment_status==="upi_verification_pending")); }
  catch(error){console.error(error);res.status(500).json({error:"UPI verification list load नहीं हुई।"});}
});
app.patch("/api/admin/rides/:id/payment-verification", requireAdmin, async (req,res) => {
  const id=String(req.params.id||""),status=String(req.body?.status||"");
  if(!/^\d+$/.test(id)||!["paid","rejected"].includes(status))return res.status(400).json({error:"Invalid payment verification"});
  try { if(pool){const q=await pool.query("UPDATE rides SET payment_status=CASE WHEN $2='paid' THEN 'paid' ELSE 'payment_due' END,payment_method=CASE WHEN $2='paid' THEN payment_method ELSE NULL END,payment_reference=CASE WHEN $2='paid' THEN payment_reference ELSE NULL END,payment_verified_at=CASE WHEN $2='paid' THEN NOW() ELSE NULL END WHERE id=$1 AND payment_method='upi' AND payment_status='upi_verification_pending' RETURNING id,payment_status",[id,status]);if(!q.rowCount)return res.status(409).json({error:"Payment पहले process हो चुका है या Booking नहीं मिली।"});if(status==="paid")await awardReferralForRide(id).catch(error=>console.error("Referral reward check failed:",error));return res.json({ok:true,payment:q.rows[0]});}
    const ride=memoryRides.find(r=>String(r.id)===id&&r.payment_method==="upi"&&r.payment_status==="upi_verification_pending");if(!ride)return res.status(409).json({error:"Payment पहले process हो चुका है।"});ride.payment_status=status==="paid"?"paid":"payment_due";if(status!=="paid"){ride.payment_method=null;ride.payment_reference=null;}ride.payment_verified_at=status==="paid"?new Date().toISOString():null;return res.json({ok:true,payment:{id:ride.id,payment_status:ride.payment_status}}); }
  catch(error){console.error(error);res.status(500).json({error:"UPI payment update नहीं हो पाया।"});}
});
app.get("/api/admin/cash-deposits", requireAdmin, async (_req,res)=>{
  try { if(pool){const q=await pool.query("SELECT c.id,c.ride_id,c.driver_id,d.name AS driver_name,c.amount,c.payment_reference,c.status,c.admin_note,c.created_at FROM captain_cash_deposits c JOIN drivers d ON d.id=c.driver_id ORDER BY CASE WHEN c.status='pending' THEN 0 ELSE 1 END,c.created_at DESC LIMIT 200");return res.json(q.rows);} return res.json([]); }
  catch(error){console.error(error);res.status(500).json({error:"Cash deposit history load नहीं हुई।"});}
});
app.get("/api/driver/cash-deposits", requireDriver, async (req,res)=>{
  try { if(pool){const q=await pool.query("SELECT id,ride_id,amount,payment_reference,status,admin_note,created_at FROM captain_cash_deposits WHERE driver_id=$1 ORDER BY created_at DESC LIMIT 100",[req.driverId]);return res.json(q.rows);} return res.json([]); }
  catch(error){console.error(error);res.status(500).json({error:"Cash deposit history load नहीं हुई।"});}
});
app.post("/api/driver/cash-deposits", requireDriver, async (req,res)=>{
  const rideId=String(req.body?.ride_id||""),reference=String(req.body?.payment_reference||"").trim();
  if(!/^\d+$/.test(rideId)||!/^[A-Za-z0-9-]{8,30}$/.test(reference))return res.status(400).json({error:"Booking ID और सही UTR दर्ज करें।"});
  if(!pool)return res.status(503).json({error:"Cash deposit के लिए database connection जरूरी है।"});
  const client=await pool.connect();
  try { await client.query("BEGIN");const q=await client.query("SELECT id,fare,payment_method,payment_status,status FROM rides WHERE id=$1 AND driver_id=$2 FOR UPDATE",[rideId,req.driverId]);const r=q.rows[0];
    if(!r||r.status!=="completed"||r.payment_method!=="cash"||!["cash_collected_customer_confirmed","cash_deposit_rejected"].includes(r.payment_status)){await client.query("ROLLBACK");return res.status(409).json({error:"केवल completed Cash ride, customer confirmation के बाद ही जमा हो सकती है।"});}
    const saved=await client.query("INSERT INTO captain_cash_deposits(ride_id,driver_id,amount,payment_reference) VALUES($1,$2,$3,$4) ON CONFLICT(ride_id) DO UPDATE SET payment_reference=EXCLUDED.payment_reference,status='pending',admin_note=NULL,created_at=NOW(),processed_at=NULL WHERE captain_cash_deposits.status='rejected' RETURNING id,ride_id,amount,status,created_at",[rideId,req.driverId,r.fare,reference]);
    if(!saved.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"इस Ride का Cash Deposit पहले से pending या verified है।"});}
    await client.query("UPDATE rides SET payment_status='cash_deposit_pending',payment_reference=$2,payment_submitted_at=NOW() WHERE id=$1",[rideId,reference]);await client.query("COMMIT");return res.status(201).json({ok:true,deposit:saved.rows[0],message:"Cash deposit Admin verification के लिए भेज दिया गया है।"});
  } catch(error){await client.query("ROLLBACK").catch(()=>{});console.error(error);res.status(500).json({error:"Cash deposit दर्ज नहीं हो पाया।"});} finally {client.release();}
});
app.patch("/api/admin/cash-deposits/:id", requireAdmin, async (req,res)=>{
  const id=String(req.params.id||""),status=String(req.body?.status||""),note=String(req.body?.note||"").trim().slice(0,300);
  if(!/^\d+$/.test(id)||!["verified","rejected"].includes(status))return res.status(400).json({error:"Invalid deposit update"});
  if(!pool)return res.status(503).json({error:"Cash deposit verification के लिए database जरूरी है。"});
  const client=await pool.connect();
  try { await client.query("BEGIN");const q=await client.query("SELECT * FROM captain_cash_deposits WHERE id=$1 FOR UPDATE",[id]);const dep=q.rows[0];if(!dep||dep.status!=="pending"){await client.query("ROLLBACK");return res.status(409).json({error:"Deposit पहले process हो चुका है।"});}
    await client.query("UPDATE captain_cash_deposits SET status=$2,admin_note=$3,processed_at=NOW() WHERE id=$1",[id,status,note||null]);
    await client.query("UPDATE rides SET payment_status=$2,payment_verified_at=CASE WHEN $2='cash_deposit_verified' THEN NOW() ELSE NULL END WHERE id=$1",[dep.ride_id,status==="verified"?"cash_deposit_verified":"cash_deposit_rejected"]);
    await client.query("COMMIT");if(status==="verified")await awardReferralForRide((await pool.query("SELECT ride_id FROM captain_cash_deposits WHERE id=$1",[id])).rows[0]?.ride_id).catch(error=>console.error("Referral reward check failed:",error));return res.json({ok:true,status});
  } catch(error){await client.query("ROLLBACK").catch(()=>{});console.error(error);res.status(500).json({error:"Cash deposit update नहीं हुआ।"});} finally {client.release();}
});

// Admin-only referral and customer wallet audit.
app.get("/api/admin/referrals", requireAdmin, async (_req,res) => {
  try {
    if (!pool) return res.json({summary:{total:0,pending:0,successful:0,rejected:0,rewards_issued:0,wallet_liability:0,rewards_redeemed:0},referrals:[]});
    const [summary, claims, wallet] = await Promise.all([
      pool.query(`SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE status='pending')::int AS pending,
        COUNT(*) FILTER (WHERE status='rewarded')::int AS successful,
        COUNT(*) FILTER (WHERE status='rejected')::int AS rejected,
        COALESCE(SUM(reward_amount) FILTER (WHERE status='rewarded'),0)::int AS rewards_issued
       FROM referral_claims`),
      pool.query(`SELECT c.id,c.referral_code,c.referrer_phone,c.referred_phone,c.status,
        c.reward_amount,c.qualifying_ride_id,c.created_at,c.rewarded_at,
        COALESCE(w.balance,0)::int AS wallet_balance
       FROM referral_claims c
       LEFT JOIN LATERAL (
         SELECT SUM(amount) AS balance FROM customer_wallet_ledger
         WHERE customer_phone=c.referrer_phone
       ) w ON TRUE
       ORDER BY c.created_at DESC LIMIT 300`),
      pool.query(`SELECT
        COALESCE(SUM(amount) FILTER (WHERE amount>0 AND entry_type='referral_credit'),0)::int AS issued,
        COALESCE(SUM(-amount) FILTER (WHERE amount<0 AND entry_type='ride_redemption'),0)::int AS redeemed,
        COALESCE(SUM(amount),0)::int AS liability
       FROM customer_wallet_ledger`)
    ]);
    return res.json({summary:{...summary.rows[0],
      rewards_issued:Number(summary.rows[0]?.rewards_issued||0),
      wallet_liability:Number(wallet.rows[0]?.liability||0),
      rewards_redeemed:Number(wallet.rows[0]?.redeemed||0)},
      referrals:claims.rows});
  } catch(error) {
    console.error("Admin referral report error:",error);
    return res.status(500).json({error:"Referral report load नहीं हो सकी।"});
  }
});


app.post("/api/customer/profile",async(req,res)=>{
  let customer;
  try{customer=await getVerifiedCustomer(req);}catch(e){return res.status(e.status||401).json({error:e.message||"मोबाइल OTP verify करना जरूरी है।"});}
  if(!pool)return res.status(503).json({error:"Customer database उपलब्ध नहीं है।"});
  const name=String(req.body?.name||"").trim().slice(0,100);
  const email=String(req.body?.email||"").trim().toLowerCase().slice(0,254);
  const consent=req.body?.consent===true;
  if(name.length<2)return res.status(400).json({error:"पूरा नाम दर्ज करें।"});
  if(email&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return res.status(400).json({error:"Valid Email ID दर्ज करें।"});
  if(email&&!consent)return res.status(400).json({error:"Email save करने के लिए consent जरूरी है।"});
  try{
    await pool.query(`INSERT INTO customer_profiles(firebase_uid,phone,full_name,email,email_consent)
      VALUES($1,$2,$3,$4,$5)
      ON CONFLICT(firebase_uid) DO UPDATE SET phone=EXCLUDED.phone,full_name=EXCLUDED.full_name,
      email=CASE WHEN EXCLUDED.email_consent THEN EXCLUDED.email ELSE customer_profiles.email END,
      email_consent=customer_profiles.email_consent OR EXCLUDED.email_consent,
      updated_at=NOW(),last_login_at=NOW()`,[customer.uid,customer.phone,name,email||null,consent]);
    return res.json({ok:true});
  }catch(error){console.error("Customer profile save error:",error);return res.status(500).json({error:"Customer details save नहीं हो पाए।"});}
});
app.get("/api/admin/customers",requireAdmin,async(_req,res)=>{
 if(!pool)return res.status(503).json({error:"Database उपलब्ध नहीं है।"});
 try{
  const result=await pool.query(`
   SELECT COALESCE(cp.firebase_uid,'') AS customer_id,
    COALESCE(cp.full_name,MAX(r.customer_name),'Customer') AS name,
    COALESCE(cp.phone,r.customer_phone) AS phone,cp.email,
    cp.created_at AS joined_at,cp.last_login_at,
    COUNT(r.id)::int AS total_bookings,
    COUNT(r.id) FILTER(WHERE r.status='completed')::int AS completed_rides,
    COALESCE(SUM(r.fare) FILTER(WHERE r.status='completed'),0)::int AS total_spend,
    MAX(r.created_at) AS last_booking
   FROM rides r FULL OUTER JOIN customer_profiles cp ON cp.phone=r.customer_phone
   GROUP BY cp.firebase_uid,cp.full_name,cp.phone,cp.email,cp.created_at,cp.last_login_at,r.customer_phone
   ORDER BY COALESCE(cp.last_login_at,MAX(r.created_at),cp.created_at) DESC NULLS LAST
   LIMIT 2000`);
  return res.json(result.rows);
 }catch(error){console.error("Admin customer directory error:",error);return res.status(500).json({error:"Customer database load नहीं हो पाया।"});}
});

// Customer Refer & Earn — all customer endpoints require a verified Firebase phone identity.
app.get("/api/customer/referrals",async(req,res)=>{
  let customer;
  try{customer=await getVerifiedCustomer(req);}catch(e){return res.status(e.status||401).json({error:e.message||"OTP verification जरूरी है।"});}
  if(!pool)return res.status(503).json({error:"Referral wallet के लिए database उपलब्ध नहीं है।"});
  try{
    let profile=(await pool.query("SELECT referral_code FROM customer_referral_profiles WHERE customer_phone=$1",[customer.phone])).rows[0];
    if(!profile){
      for(let attempt=0;attempt<5&&!profile;attempt++){
        const code="SR"+crypto.randomBytes(4).toString("hex").toUpperCase();
        const created=await pool.query("INSERT INTO customer_referral_profiles(customer_phone,referral_code) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING referral_code",[customer.phone,code]);
        profile=created.rows[0]|| (await pool.query("SELECT referral_code FROM customer_referral_profiles WHERE customer_phone=$1",[customer.phone])).rows[0];
      }
    }
    if(!profile)return res.status(503).json({error:"Referral code अभी नहीं बन पाया। दोबारा कोशिश करें।"});
    const [balance,earned,claims]=await Promise.all([
      pool.query("SELECT COALESCE(SUM(amount),0)::int AS balance FROM customer_wallet_ledger WHERE customer_phone=$1",[customer.phone]),
      pool.query("SELECT COALESCE(SUM(amount),0)::int AS earned,COALESCE(SUM(-amount) FILTER(WHERE entry_type='ride_redemption'),0)::int AS redeemed FROM customer_wallet_ledger WHERE customer_phone=$1",[customer.phone]),
      pool.query(`SELECT id,referral_code,referred_phone,status,reward_amount,qualifying_ride_id,created_at,rewarded_at
        FROM referral_claims WHERE referrer_phone=$1 ORDER BY created_at DESC LIMIT 100`,[customer.phone])
    ]);
    return res.json({phone:customer.phone,referral_code:profile.referral_code,balance:Number(balance.rows[0].balance||0),earned:Number(earned.rows[0].earned||0),redeemed:Number(earned.rows[0].redeemed||0),reward_per_referral:50,withdrawals_allowed:false,referrals:claims.rows});
  }catch(error){console.error("Customer referral report error:",error);return res.status(500).json({error:"Refer & Earn विवरण लोड नहीं हुआ।"});}
});

app.post("/api/customer/referrals/claim",async(req,res)=>{
  let customer;
  try{customer=await getVerifiedCustomer(req);}catch(e){return res.status(e.status||401).json({error:e.message||"OTP verification जरूरी है।"});}
  if(!pool)return res.status(503).json({error:"Referral claim के लिए database उपलब्ध नहीं है।"});
  const code=String(req.body?.referral_code||"").trim().toUpperCase();
  if(!/^[A-Z0-9]{6,14}$/.test(code))return res.status(400).json({error:"Valid referral code दर्ज करें।"});
  try{
    const referrer=(await pool.query("SELECT customer_phone FROM customer_referral_profiles WHERE referral_code=$1",[code])).rows[0];
    if(!referrer)return res.status(404).json({error:"यह referral code नहीं मिला।"});
    if(referrer.customer_phone===customer.phone)return res.status(400).json({error:"अपना referral code खुद इस्तेमाल नहीं कर सकते।"});
    const prior=await pool.query("SELECT 1 FROM rides WHERE customer_phone=$1 AND status='completed' AND payment_status IN ('paid','cash_deposit_verified') LIMIT 1",[customer.phone]);
    if(prior.rowCount)return res.status(409).json({error:"Referral code केवल पहली सफल paid ride से पहले लगाया जा सकता है।"});
    const result=await pool.query(`INSERT INTO referral_claims(referral_code,referrer_phone,referred_phone)
      VALUES($1,$2,$3) ON CONFLICT(referred_phone) DO NOTHING RETURNING id,status,reward_amount`,[code,referrer.customer_phone,customer.phone]);
    if(!result.rowCount){
      const existing=(await pool.query("SELECT status FROM referral_claims WHERE referred_phone=$1",[customer.phone])).rows[0];
      return res.status(409).json({error:"इस मोबाइल नंबर पर referral पहले ही इस्तेमाल हो चुका है।",status:existing?.status||"claimed"});
    }
    return res.status(201).json({ok:true,claim:result.rows[0],message:"Referral code जुड़ गया। ₹50 reward referred customer की पहली completed और payment-verified ride के बाद inviter को मिलेगा।"});
  }catch(error){console.error("Referral claim error:",error);return res.status(500).json({error:"Referral code apply नहीं हो पाया।"});}
});

// =====================================
// CUSTOMER SUPPORT TICKETS
// =====================================

app.post("/api/rides/:id/sos", async (req,res)=>{
 const id=String(req.params.id||""),token=String(req.headers["x-booking-token"]||"");
 const message=String(req.body?.message||"Customer ने Emergency SOS दबाया।").trim().slice(0,500);
 if(!/^\d+$/.test(id)||token.length<40||token.length>100)return res.status(403).json({error:"Booking access token जरूरी है।"});
 try{
  const tokenHash=crypto.createHash("sha256").update(token).digest("hex");
  let ride;
  if(pool){
   const q=await pool.query("SELECT r.id,r.customer_name,r.status,t.token_hash FROM rides r JOIN ride_customer_tokens t ON t.ride_id=r.id WHERE r.id=$1",[id]);
   ride=q.rows[0];
   if(!ride||!safeEqual(ride.token_hash||"",tokenHash))return res.status(404).json({error:"Booking access नहीं मिला।"});
   if(!["accepted","started"].includes(ride.status))return res.status(409).json({error:"SOS केवल Accepted या Started Ride में उपलब्ध है।"});
   const recent=await pool.query("SELECT id FROM support_tickets WHERE ride_id=$1 AND category='safety' AND message LIKE 'SOS ALERT:%' AND created_at>NOW()-INTERVAL '2 minutes' LIMIT 1",[id]);
   if(recent.rowCount)return res.json({ok:true,duplicate:true,message:"आपका SOS पहले ही Admin Support तक पहुँच चुका है।"});
   const saved=await pool.query("INSERT INTO support_tickets (ride_id,customer_name,category,message) VALUES ($1,$2,'safety',$3) RETURNING id",[id,ride.customer_name,"SOS ALERT: "+message]);
   return res.status(201).json({ok:true,ticket_id:saved.rows[0].id,message:"SOS Alert Admin Support में दर्ज हो गया है। जरूरत हो तो 112 पर भी कॉल करें।"});
  }
  ride=memoryRides.find(x=>String(x.id)===id);
  if(!ride||!safeEqual(memoryRideTokens.get(id)||"",tokenHash))return res.status(404).json({error:"Booking access नहीं मिला।"});
  if(!["accepted","started"].includes(ride.status))return res.status(409).json({error:"SOS केवल Accepted या Started Ride में उपलब्ध है।"});
  if(memorySupportTickets.some(t=>String(t.ride_id)===id&&t.category==="safety"&&String(t.message).startsWith("SOS ALERT:")&&Date.now()-new Date(t.created_at).getTime()<120000))return res.json({ok:true,duplicate:true,message:"आपका SOS पहले ही दर्ज हो चुका है।"});
  const ticket={id:Date.now(),ride_id:Number(id),customer_name:ride.customer_name,category:"safety",message:"SOS ALERT: "+message,status:"open",admin_note:null,created_at:new Date().toISOString()};
  memorySupportTickets.unshift(ticket);
  return res.status(201).json({ok:true,ticket_id:ticket.id,message:"SOS Alert दर्ज हो गया है। जरूरत हो तो 112 पर भी कॉल करें।"});
 }catch(error){console.error("SOS alert error:",error);return res.status(500).json({error:"SOS Alert दर्ज नहीं हो पाया। सीधे 112 पर कॉल करें।"});}
});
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

app.get("/api/admin/sos", requireAdmin, async (_req,res)=>{
 try{
  if(pool){
   const q=await pool.query(`SELECT t.id,t.ride_id,t.customer_name,t.message,t.status,t.admin_note,t.created_at,
    r.status AS ride_status,r.pickup,r.dropoff,r.driver_name,r.driver_latitude,r.driver_longitude,r.driver_location_updated_at,d.name AS captain_name
    FROM support_tickets t LEFT JOIN rides r ON r.id=t.ride_id LEFT JOIN drivers d ON d.id=r.driver_id
    WHERE t.category='safety' AND t.message LIKE 'SOS ALERT:%'
    ORDER BY CASE t.status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 ELSE 2 END,t.created_at DESC LIMIT 300`);
   return res.json(q.rows);
  }
  const alerts=memorySupportTickets.filter(t=>t.category==="safety"&&String(t.message||"").startsWith("SOS ALERT:")).map(t=>{
   const ride=memoryRides.find(r=>String(r.id)===String(t.ride_id))||{},driver=memoryDrivers.find(d=>String(d.id)===String(ride.driver_id))||{};
   return {...t,ride_status:ride.status||null,pickup:ride.pickup||null,dropoff:ride.dropoff||null,driver_name:ride.driver_name||driver.name||null,captain_name:driver.name||ride.driver_name||null,driver_latitude:ride.driver_latitude??null,driver_longitude:ride.driver_longitude??null,driver_location_updated_at:ride.driver_location_updated_at??null};
  }).sort((a,b)=>({open:0,in_progress:1,resolved:2}[a.status]??3)-({open:0,in_progress:1,resolved:2}[b.status]??3)||new Date(b.created_at)-new Date(a.created_at)).slice(0,300);
  return res.json(alerts);
 }catch(error){console.error("Admin SOS control room error:",error);res.status(500).json({error:"SOS alerts load नहीं हो सके।"});}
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
// ADMIN APP SETTINGS
// =====================================
async function readAppSettings(){
  if(!pool)return {...memoryAppSettings};
  const result=await pool.query("SELECT settings FROM app_settings WHERE id=1");
  return {...memoryAppSettings,...(result.rows[0]?.settings||{})};
}
app.get("/api/public/firebase-config",(_req,res)=>{
  try {
    const config=JSON.parse(process.env.FIREBASE_WEB_CONFIG||"null");
    if(!config||!config.apiKey||!config.authDomain||!config.projectId||!config.appId)return res.json({enabled:false});
    return res.json({enabled:true,config});
  } catch(_error) { return res.json({enabled:false}); }
});
app.get("/api/public/settings",async(_req,res)=>{
  try{const x=await readAppSettings();return res.json({bike_enabled:x.bike_enabled!==false,auto_enabled:x.auto_enabled!==false,parcel_enabled:x.parcel_enabled!==false,base_fare:0,per_km_fare:Number(x.bike_per_km_fare??10),bike_per_km_fare:Number(x.bike_per_km_fare??x.per_km_fare??10),auto_per_km_fare:Number(x.auto_per_km_fare??12),service_areas:x.service_areas||["Sirsa","Ellenabad"]});}
  catch(error){console.error(error);return res.status(500).json({error:"Service settings unavailable"});}
});
function transliterateHindiToLatin(input){
 const consonants={"क":"k","ख":"kh","ग":"g","घ":"gh","ङ":"n","च":"ch","छ":"chh","ज":"j","झ":"jh","ञ":"n","ट":"t","ठ":"th","ड":"d","ढ":"dh","ण":"n","त":"t","थ":"th","द":"d","ध":"dh","न":"n","प":"p","फ":"ph","ब":"b","भ":"bh","म":"m","य":"y","र":"r","ल":"l","व":"v","श":"sh","ष":"sh","स":"s","ह":"h","क़":"q","ख़":"kh","ग़":"gh","ज़":"z","ड़":"r","ढ़":"rh","फ़":"f"};
 const vowels={"अ":"a","आ":"aa","इ":"i","ई":"ee","उ":"u","ऊ":"oo","ऋ":"ri","ए":"e","ऐ":"ai","ओ":"o","औ":"au"};
 const marks={"ा":"aa","ि":"i","ी":"ee","ु":"u","ू":"oo","ृ":"ri","े":"e","ै":"ai","ो":"o","ौ":"au","ं":"n","ँ":"n","ः":"h"};
 const chars=Array.from(String(input||""));let out="";
 for(let i=0;i<chars.length;i++){const ch=chars[i];if(consonants[ch]){out+=consonants[ch];if(marks[chars[i+1]])out+=marks[chars[++i]];else if(chars[i+1]==="्")i++;else out+="a";}else if(vowels[ch])out+=vowels[ch];else if(marks[ch])out+=marks[ch];else if(ch==="्"||ch==="़"){}else out+=ch;}
 return out.replace(/aa/g,"a").replace(/ee/g,"i").replace(/oo/g,"u").replace(/\s+/g," ").trim();
}
function mapRateLimit(map,ip,max){const now=Date.now(),entry=map.get(ip);if(!entry||now-entry.started>=60000){map.set(ip,{started:now,count:1});return true;}entry.count++;return entry.count<=max;}

// GPS-based local service areas. These are operational search fences, not surveyed municipal polygons.
const SERVICE_AREAS={
 sirsa:{id:"sirsa",name:"Sirsa",center:{lat:29.5349,lon:75.0288},bounds:{south:29.48,north:29.61,west:74.94,east:75.13}},
 ellenabad:{id:"ellenabad",name:"Ellenabad",center:{lat:29.4520,lon:74.6610},bounds:{south:29.39,north:29.52,west:74.59,east:74.74}}
};
function getServiceArea(lat,lon){
 const y=Number(lat),x=Number(lon);if(!Number.isFinite(y)||!Number.isFinite(x))return null;
 for(const area of Object.values(SERVICE_AREAS)){const b=area.bounds;if(y>=b.south&&y<=b.north&&x>=b.west&&x<=b.east)return area;}
 return null;
}
function isSirsaServicePoint(lat,lon,label=""){
 const area=getServiceArea(lat,lon);if(!area)return false;
 const text=String(label||"").toLowerCase();
 if(area.id==="sirsa"&&/\b(ellenabad|ellnabad|dabwali|rori|kalanwali|baragudha|fatehabad|hanumangarh|bathinda|muktsar|ganganagar|churu|hisar|bhiwani)\b/.test(text))return false;
 if(area.id==="ellenabad"&&/\b(dabwali|rori|kalanwali|baragudha|fatehabad|hanumangarh|bathinda|muktsar|ganganagar|churu|hisar|bhiwani)\b/.test(text))return false;
 return true;
}

async function fetchMapSearch(query,lat,lon){
 const text=String(query||"").trim(),latin=transliterateHindiToLatin(text),area=getServiceArea(lat,lon);
 if(!area)return [];
 const b=area.bounds,rect=[b.west,b.south,b.east,b.north].join(",");
 const queries=[...new Set([text,latin].filter(Boolean).map(x=>x.trim()).filter(Boolean))].slice(0,2);
 const normalize=(items,source)=>items.map(p=>({lat:Number(p.lat),lon:Number(p.lon),display_name:String(p.display_name||p.formatted||[p.name,p.address_line1,p.street,p.suburb,p.city||p.town||p.village,p.county||p.district,p.state,p.postcode,p.country].filter(Boolean).join(", ")||"Location"),name:String(p.name||p.address_line1||""),type:String(p.type||p.result_type||p.osm_value||p.osm_key||"place"),place_id:p.place_id||p.osm_id||null,source})).filter(p=>isSirsaServicePoint(p.lat,p.lon,p.display_name));
 const merge=lists=>{const seen=new Set(),out=[];for(const list of lists)for(const p of list){const key=p.lat.toFixed(5)+","+p.lon.toFixed(5);if(!seen.has(key)){seen.add(key);out.push(p);}}return out.slice(0,20);};
 if(process.env.GEOAPIFY_API_KEY){
  const attempts=queries.map(async q=>{
   const url="https://api.geoapify.com/v1/geocode/autocomplete?text="+encodeURIComponent(q)+"&format=json&limit=10&filter=rect:"+rect+"&bias=proximity:"+lon+","+lat+"&lang=en&apiKey="+encodeURIComponent(process.env.GEOAPIFY_API_KEY);
   const response=await fetch(url,{signal:AbortSignal.timeout(5500),headers:{Accept:"application/json"}});
   if(!response.ok)throw new Error("Geoapify search HTTP "+response.status);
   const data=await response.json(),results=normalize(data.results||[],"Geoapify");
   if(!results.length)throw new Error("No Geoapify matches");
   return results;
  });
  try{return await Promise.any(attempts);}
  catch(error){console.warn("Geoapify autocomplete fallback:",error.message||"No matching result");}
 }
 // allSettled preserves original-query results if Hindi transliteration fails.
 const settled=await Promise.allSettled(queries.map(async q=>{
  const url="https://photon.komoot.io/api/?limit=15&lang=en&lat="+lat+"&lon="+lon+"&bbox="+rect+"&q="+encodeURIComponent(q);
  const response=await fetch(url,{signal:AbortSignal.timeout(9000),headers:{Accept:"application/json"}});
  if(!response.ok)throw new Error("Photon search HTTP "+response.status);
  const data=await response.json();
  return (data.features||[]).map(feature=>{
   const p=feature.properties||{},coords=feature.geometry?.coordinates||[],x=Number(coords[0]),y=Number(coords[1]);
   const label=[p.name,p.housenumber,p.street,p.neighbourhood,p.suburb,p.city||p.town||p.village,p.county||p.district,p.state,p.postcode,p.country].filter(Boolean).map(String).filter((v,i,a)=>a.indexOf(v)===i).join(", ");
   return {lat:y,lon:x,display_name:label||p.name||"Location",name:p.name||"",type:p.osm_value||p.type||p.osm_key||"place",place_id:p.osm_id||null};
  });
 }));
 const successful=settled.filter(x=>x.status==="fulfilled").map(x=>normalize(x.value,"Photon"));
 if(successful.length)return merge(successful);
 // Last-resort India-focused Nominatim fallback. Cache results at the API layer;
 // identify this application and keep requests bounded to avoid hammering the public service.
 for(const q of queries){
  try{
   const url="https://nominatim.openstreetmap.org/search?format=jsonv2&addressdetails=1&limit=10&countrycodes=in&q="+encodeURIComponent(q)+"&viewbox="+b.west+","+b.north+","+b.east+","+b.south+"&bounded=1";
   const response=await fetch(url,{signal:AbortSignal.timeout(7500),headers:{Accept:"application/json","User-Agent":"SirsaRide/1.0 location-search"}});
   if(!response.ok)throw new Error("Nominatim search HTTP "+response.status);
   const data=await response.json();
   const items=data.map(p=>({lat:Number(p.lat),lon:Number(p.lon),display_name:p.display_name||"",name:p.name||p.address?.shop||p.address?.amenity||"",type:p.type||"place",place_id:p.place_id}));
   const normalized=normalize(items,"OpenStreetMap Nominatim");
   if(normalized.length)return normalized;
  }catch(error){console.warn("Nominatim search fallback:",error.message);}
 }
 throw new Error("All map search providers failed: "+settled.filter(x=>x.status==="rejected").map(x=>x.reason?.message||"provider error").join("; "));
}

// Local POI autocomplete fallback:
// Search named local businesses (shops, clinics, hospitals, restaurants, etc.) from OSM.
// This runs alongside autocomplete and is cached so repeated keystrokes stay responsive.
const localPoiMemoryCache = new Map();
async function fetchLocalNamedPlaces(query,lat,lon){
 const q=String(query||"").trim().replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
 if(q.length<3)return [];
 const area=getServiceArea(lat,lon);if(!area)return [];
 const key=area.id+"-local-v3|"+q.toLowerCase()+"|"+lat.toFixed(2)+"|"+lon.toFixed(2),cached=localPoiMemoryCache.get(key);
 if(cached&&cached.expires>Date.now())return cached.results;
 const lower=q.toLowerCase();
 const categoryFilters=[];
 if(/med|chemist|pharm|medicine|दवा|मेडिकल|दवाई/.test(lower))categoryFilters.push('[shop="chemist"]','[amenity="pharmacy"]');
 if(/hosp|हॉस्पिटल|अस्पताल/.test(lower))categoryFilters.push('[amenity="hospital"]','[healthcare="hospital"]');
 if(/clin|क्लिनिक/.test(lower))categoryFilters.push('[amenity="clinic"]','[healthcare="clinic"]');
 if(/rest|रेस्टोरेंट|ढाबा|hotel|होटल/.test(lower))categoryFilters.push('[amenity="restaurant"]','[amenity="fast_food"]');
 if(/gen|grocer|किराना|store|दुकान/.test(lower))categoryFilters.push('[shop="convenience"]','[shop="supermarket"]','[shop="general"]');
 const selectors=[
  'nwr(around:8000,'+lat+','+lon+')[name~"'+q+'",i]',
  ...categoryFilters.map(filter=>'nwr(around:8000,'+lat+','+lon+')'+filter+'[name]')
 ];
 const queryText='[out:json][timeout:5];('+selectors.join(';')+';);out center tags 60;';
 const response=await fetch("https://overpass-api.de/api/interpreter",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded","Accept":"application/json"},body:"data="+encodeURIComponent(queryText),signal:AbortSignal.timeout(5500)});
 if(!response.ok)throw new Error("Local places search HTTP "+response.status);
 const data=await response.json(),seen=new Set(),results=[];
 for(const item of data.elements||[]){
  const tags=item.tags||{},center=item.center||{},pLat=Number(item.lat??center.lat),pLon=Number(item.lon??center.lon),name=String(tags.name||"").trim();
  if(!name||getServiceArea(pLat,pLon)?.id!==area.id||!isSirsaServicePoint(pLat,pLon,[tags["addr:district"],tags["addr:state"],tags["addr:city"],tags["is_in"],name].filter(Boolean).join(" ")))continue;
  const id=(item.type||"n")+":"+(item.id||name)+":"+pLat.toFixed(5)+":"+pLon.toFixed(5);if(seen.has(id))continue;seen.add(id);
  const kind=tags.amenity||tags.shop||tags.healthcare||tags.tourism||"place";
  const address=[tags["addr:street"],tags["addr:suburb"],tags["addr:city"]||tags["addr:town"],tags["addr:postcode"]].filter(Boolean).join(", ");
  results.push({lat:pLat,lon:pLon,name,type:kind,display_name:[name,address].filter(Boolean).join(", "),source:"OpenStreetMap Local Places",place_id:item.id});
 }
 results.sort((a,b)=>distanceMeters(lat,lon,a.lat,a.lon)-distanceMeters(lat,lon,b.lat,b.lon));
 const finalResults=results.slice(0,30);localPoiMemoryCache.set(key,{results:finalResults,expires:Date.now()+15*60*1000});
 if(localPoiMemoryCache.size>500){const first=localPoiMemoryCache.keys().next().value;localPoiMemoryCache.delete(first);}
 return finalResults;
}

async function fetchMapReverseUncached(lat,lon){
 if(process.env.GEOAPIFY_API_KEY){
  try{
   const url="https://api.geoapify.com/v1/geocode/reverse?lat="+lat+"&lon="+lon+"&format=json&lang=hi&apiKey="+encodeURIComponent(process.env.GEOAPIFY_API_KEY);
   const r=await fetch(url,{signal:AbortSignal.timeout(6500)});if(!r.ok)throw new Error("Geoapify reverse "+r.status);
   const d=await r.json(),p=d.results?.[0];if(!p)throw new Error("No address found");
   return {lat,lon,place_name:p.name||p.address_line1||"",complete_address:p.formatted||"",source:"Geoapify",accuracy_m:null};
  }catch(error){console.warn("Geoapify reverse fallback to Photon:",error.message);}
 }
 try{
  const url="https://photon.komoot.io/reverse?lat="+lat+"&lon="+lon+"&lang=en";
  const r=await fetch(url,{signal:AbortSignal.timeout(6500)});if(!r.ok)throw new Error("Photon reverse "+r.status);
  const d=await r.json(),p=d.features?.[0]?.properties;if(!p)throw new Error("No address found");
  const address=[p.name,p.housenumber,p.street,p.neighbourhood,p.suburb,p.city||p.town||p.village,p.county||p.state].filter(Boolean).map(String).filter((v,i,a)=>a.indexOf(v)===i).join(", ");
  if(address)return {lat,lon,place_name:p.name||p.street||"",complete_address:address,source:"Photon",accuracy_m:null};
 }catch(error){console.warn("Photon reverse fallback to Nominatim:",error.message);}
 const url="https://nominatim.openstreetmap.org/reverse?format=jsonv2&addressdetails=1&zoom=18&lat="+lat+"&lon="+lon;
 const r=await fetch(url,{signal:AbortSignal.timeout(7500),headers:{Accept:"application/json","User-Agent":"SirsaRide/1.0 reverse-geocoding"}});
 if(!r.ok)throw new Error("Nominatim reverse HTTP "+r.status);
 const d=await r.json(),a=d.address||{},address=d.display_name||[a.amenity,a.shop,a.road,a.neighbourhood,a.suburb,a.city||a.town||a.village,a.county,a.state,a.postcode].filter(Boolean).join(", ");
 if(!address)throw new Error("No address found");
 return {lat,lon,place_name:d.name||a.amenity||a.shop||a.road||"",complete_address:address,source:"OpenStreetMap Nominatim",accuracy_m:null};
}
async function fetchMapReverse(lat,lon){
 const key=Number(lat).toFixed(5)+","+Number(lon).toFixed(5),cached=mapReverseMemoryCache.get(key);
 if(cached&&cached.expires>Date.now())return cached.value;
 const pending=fetchMapReverseUncached(lat,lon).then(value=>{
  mapReverseMemoryCache.set(key,{value,expires:Date.now()+24*60*60*1000});
  if(mapReverseMemoryCache.size>500){const first=mapReverseMemoryCache.keys().next().value;mapReverseMemoryCache.delete(first);}
  return value;
 });
 return pending;
}
async function fetchRoadRouteUncached(fromLat,fromLon,toLat,toLon,mode="motorcycle",routeType="balanced"){
 const travelMode=["motorcycle","scooter","drive"].includes(String(mode))?String(mode):"motorcycle";
 if(process.env.GEOAPIFY_API_KEY){
  try{
   const url="https://api.geoapify.com/v1/routing?waypoints="+fromLat+","+fromLon+"|"+toLat+","+toLon+"&mode="+travelMode+"&type="+(routeType==="short"?"short":"balanced")+"&details=instruction_details&lang=hi&apiKey="+encodeURIComponent(process.env.GEOAPIFY_API_KEY);
   const r=await fetch(url,{signal:AbortSignal.timeout(6500)});if(!r.ok)throw new Error("Geoapify routing "+r.status);
   const d=await r.json(),f=d.features?.[0],distance=Number(f?.properties?.distance);
   if(!f||!Number.isFinite(distance)||distance<=0)throw new Error("No motorcycle route");
   return {distance_m:distance,duration_s:Number(f.properties.time)||null,geometry:f.geometry,source:"Geoapify",mode:travelMode,instructions:f.properties?.legs?.flatMap(leg=>leg.steps||[]).map(step=>({instruction:step.instruction?.text||step.instruction||"",distance_m:Number(step.distance)||0,time_s:Number(step.time)||0})).filter(step=>step.instruction)};
  }catch(error){console.warn("Geoapify motorcycle route fallback to OSRM driving profile:",error.message);}
 }
 const url="https://router.project-osrm.org/route/v1/driving/"+fromLon+","+fromLat+";"+toLon+","+toLat+"?alternatives=true&overview=full&geometries=geojson&steps=false";
 const r=await fetch(url,{signal:AbortSignal.timeout(7500)});if(!r.ok)throw new Error("OSRM routing "+r.status);
 const d=await r.json(),routes=(d.routes||[]).filter(x=>Number.isFinite(Number(x.distance))&&Number(x.distance)>0).sort((a,b)=>a.distance-b.distance);
 if(d.code!=="Ok"||!routes.length)throw new Error("No drivable road route");
 const x=routes[0];return {distance_m:Number(x.distance),duration_s:Number(x.duration)||null,geometry:x.geometry,source:"OSRM",mode:"driving_fallback",instructions:[]};
}
async function fetchRoadRoute(fromLat,fromLon,toLat,toLon,mode="motorcycle",routeType="balanced"){
 const key=[Number(fromLat).toFixed(5),Number(fromLon).toFixed(5),Number(toLat).toFixed(5),Number(toLon).toFixed(5),String(mode),String(routeType)].join("|");
 const cached=mapRouteMemoryCache.get(key);
 if(cached&&cached.expires>Date.now())return cached.value;
 if(cached?.promise)return cached.promise;
 const pending=fetchRoadRouteUncached(fromLat,fromLon,toLat,toLon,mode,routeType).then(value=>{
  mapRouteMemoryCache.set(key,{value,expires:Date.now()+5*60*1000});
  if(mapRouteMemoryCache.size>300){const first=mapRouteMemoryCache.keys().next().value;mapRouteMemoryCache.delete(first);}
  return value;
 }).catch(error=>{mapRouteMemoryCache.delete(key);throw error;});
 mapRouteMemoryCache.set(key,{promise:pending,expires:0});
 return pending;
}
app.get("/api/maps/search",async(req,res)=>{
 const ip=req.ip||req.socket.remoteAddress||"unknown";
 if(!mapRateLimit(mapSearchRateLimits,ip,180))return res.status(429).json({error:"बहुत तेज़ Search हो रही है। कुछ सेकंड बाद कोशिश करें।"});
 const query=String(req.query.q||"").trim().replace(/\s+/g," ");
 if(query.length<2||query.length>100)return res.status(400).json({error:"Search text 2 से 100 characters का होना चाहिए।"});
 const lat=Number(req.query.lat),lon=Number(req.query.lon),valid=Number.isFinite(lat)&&Number.isFinite(lon)&&lat>=-90&&lat<=90&&lon>=-180&&lon<=180;
 const area=valid?getServiceArea(lat,lon):null;if(!area)return res.status(403).json({error:"GPS Location Sirsa या Ellenabad service area में होनी चाहिए।"});
 const key=area.id+"-local-search-v5|"+query.toLowerCase()+"|"+lat.toFixed(3)+"|"+lon.toFixed(3);
 const memoryCached=mapSearchMemoryCache.get(key);
 if(memoryCached&&memoryCached.expires>Date.now())return res.json({results:memoryCached.results,cached:true,source:memoryCached.source});
 // Customer-confirmed places are searched before calling external geocoders.
 if(pool){
  try{
   const b=area.bounds;
   const saved=await pool.query(`SELECT place_name,complete_address,latitude AS lat,longitude AS lon,selection_count
    FROM map_saved_locations
    WHERE NOT EXISTS (
      SELECT 1 FROM regexp_split_to_table(lower($1), E'\\s+') AS token
      WHERE length(token) > 1
        AND NOT (
          COALESCE(place_name,'') ILIKE '%' || token || '%'
          OR COALESCE(complete_address,'') ILIKE '%' || token || '%'
          OR COALESCE(search_keywords,'') ILIKE '%' || token || '%'
        )
    )
      AND latitude BETWEEN $2 AND $3 AND longitude BETWEEN $4 AND $5
    ORDER BY selection_count DESC,last_selected_at DESC LIMIT 12`,
    ["%"+query+"%",b.south,b.north,b.west,b.east]);
   if(saved.rows.length){
    const results=saved.rows.map(p=>({name:p.place_name||p.complete_address.split(",")[0],display_name:p.complete_address,lat:Number(p.lat),lon:Number(p.lon),source:"Sirsa Ride Saved Locations",type:"saved_place"}));
    mapSearchMemoryCache.set(key,{results,source:"Sirsa Ride Saved Locations",expires:Date.now()+5*60*1000});
    return res.json({results,cached:true,source:"Sirsa Ride Saved Locations"});
   }
  }catch(savedError){console.warn("Saved customer locations lookup skipped:",savedError.message);}
 }
  // Reuse shared cache regardless of whether Geoapify is configured.
 if(pool){
  try{
   const cached=await pool.query("SELECT results FROM map_search_cache WHERE query_key=$1 AND fetched_at>NOW()-make_interval(hours => 6)",[key]);
   if(cached.rows[0]){
    const results=cached.rows[0].results||[],source=results[0]?.source||"OpenStreetMap";
    mapSearchMemoryCache.set(key,{results,source,expires:Date.now()+5*60*1000});
    return res.json({results,cached:true,source});
   }
  }catch(cacheError){console.warn("Map search cache read skipped:",cacheError.message);}
 }
 try{
  // Run geocoder and named-local-place lookup together for category/business searches.
  const needsLocal=/med|chemist|pharm|medicine|दवा|मेडिकल|दवाई|hosp|हॉस्पिटल|अस्पताल|clin|क्लिनिक|rest|रेस्टोरेंट|ढाबा|hotel|होटल|gen|grocer|किराना|store|दुकान/i.test(query);
  let base=[],local=[];
  if(needsLocal){
   const [baseResult,localResult]=await Promise.allSettled([
    fetchMapSearch(query,lat,lon),
    fetchLocalNamedPlaces(query,lat,lon)
   ]);
   if(baseResult.status==="fulfilled")base=baseResult.value||[];
   else console.warn("Geocoder lookup skipped:",baseResult.reason?.message||baseResult.reason);
   if(localResult.status==="fulfilled")local=localResult.value||[];
   else console.warn("Local POI lookup skipped; keeping geocoder results:",localResult.reason?.message||localResult.reason);
   if(baseResult.status==="rejected"&&localResult.status==="rejected")throw baseResult.reason||localResult.reason;
  }else{
   base=await fetchMapSearch(query,lat,lon);
   if(base.length<3){
    try{local=await fetchLocalNamedPlaces(query,lat,lon);}
    catch(localError){console.warn("Local POI lookup skipped; keeping geocoder results:",localError.message);}
   }
  }
  const seen=new Set(),results=[];
  for(const place of [...local,...base]){
   const placeKey=Number(place.lat).toFixed(5)+","+Number(place.lon).toFixed(5);
   if(!seen.has(placeKey)){seen.add(placeKey);results.push(place);}
  }
  const source=results[0]?.source||"OpenStreetMap";
  mapSearchMemoryCache.set(key,{results,source,expires:Date.now()+5*60*1000});
  if(mapSearchMemoryCache.size>500){const first=mapSearchMemoryCache.keys().next().value;mapSearchMemoryCache.delete(first);}
  if(pool){
   try{await pool.query("INSERT INTO map_search_cache(query_key,results,fetched_at) VALUES($1,$2::jsonb,NOW()) ON CONFLICT(query_key) DO UPDATE SET results=EXCLUDED.results,fetched_at=NOW()",[key,JSON.stringify(results)]);}
   catch(cacheError){console.warn("Map search cache write skipped:",cacheError.message);}
  }
  return res.json({results,cached:false,source});
 }catch(error){console.error("Map search error:",error);return res.status(502).json({error:"Map Search सेवा से जवाब नहीं मिला। कुछ सेकंड बाद फिर कोशिश करें या Map पर Pin लगाएँ।"});}
});
app.get("/api/maps/nearby",async(req,res)=>{
 const ip=req.ip||req.socket.remoteAddress||"unknown";if(!mapRateLimit(mapSearchRateLimits,ip,35))return res.status(429).json({error:"Nearby search limit पूरी हुई।"});
 const lat=Number(req.query.lat),lon=Number(req.query.lon),radius=Math.min(2000,Math.max(200,Number(req.query.radius)||1200));if(!Number.isFinite(lat)||lat < -90||lat>90||!Number.isFinite(lon)||lon < -180||lon>180)return res.status(400).json({error:"Invalid nearby coordinates"});
 const area=getServiceArea(lat,lon);if(!area)return res.status(403).json({error:"Nearby search केवल Sirsa या Ellenabad local area में उपलब्ध है।"});
 const key=area.id+"-nearby-v3|"+lat.toFixed(3)+"|"+lon.toFixed(3)+"|"+radius;
 try{
  if(pool){const cached=await pool.query("SELECT results FROM map_search_cache WHERE query_key=$1 AND fetched_at>NOW()-make_interval(hours => 6)",[key]);if(cached.rows[0])return res.json({results:cached.rows[0].results||[],cached:true,source:"OpenStreetMap"});}
  const query="[out:json][timeout:12];(nwr(around:"+radius+","+lat+","+lon+")[name][~\"^(amenity|tourism|historic|leisure|shop|public_transport|railway|office|healthcare)$\"~\".\"];);out center tags 35;";
  const response=await fetch("https://overpass-api.de/api/interpreter",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded","Accept":"application/json"},body:"data="+encodeURIComponent(query),signal:AbortSignal.timeout(14000)});if(!response.ok)throw new Error("Overpass "+response.status);
  const data=await response.json(),results=(data.elements||[]).map(item=>{const tags=item.tags||{},center=item.center||{},pLat=Number(item.lat??center.lat),pLon=Number(item.lon??center.lon);return {name:tags.name||"",lat:pLat,lon:pLon,type:tags.amenity||tags.shop||tags.tourism||tags.healthcare||tags.leisure||tags.public_transport||"place",tags,distance_m:Math.round(6371000*2*Math.asin(Math.sqrt(Math.sin((pLat-lat)*Math.PI/360)**2+Math.cos(lat*Math.PI/180)*Math.cos(pLat*Math.PI/180)*Math.sin((pLon-lon)*Math.PI/360)**2))),source:"OpenStreetMap"};}).filter(p=>p.name&&Number.isFinite(p.lat)&&Number.isFinite(p.lon)&&getServiceArea(p.lat,p.lon)?.id===area.id).sort((a,b)=>a.distance_m-b.distance_m).slice(0,35);
  if(pool)await pool.query("INSERT INTO map_search_cache(query_key,results,fetched_at) VALUES($1,$2::jsonb,NOW()) ON CONFLICT(query_key) DO UPDATE SET results=EXCLUDED.results,fetched_at=NOW()",[key,JSON.stringify(results)]);
  return res.json({results,cached:false,source:"OpenStreetMap"});
 }catch(error){console.error("Nearby places error:",error);return res.status(502).json({error:"Nearby places अभी उपलब्ध नहीं हैं।"});}
});
app.get("/api/maps/reverse",async(req,res)=>{
 const ip=req.ip||req.socket.remoteAddress||"unknown";if(!mapRateLimit(mapReverseRateLimits,ip,30))return res.status(429).json({error:"Reverse search limit पूरी हुई। कुछ देर बाद कोशिश करें।"});
 const lat=Number(req.query.lat),lon=Number(req.query.lon);if(!Number.isFinite(lat)||!Number.isFinite(lon)||lat < -90||lat>90||lon < -180||lon>180)return res.status(400).json({error:"Invalid map coordinates"});
 if(!isSirsaServicePoint(lat,lon))return res.status(403).json({error:"Sirsa Ride केवल Sirsa जिले और Ellenabad क्षेत्र में उपलब्ध है।"});
 try{return res.json(await fetchMapReverse(lat,lon));}catch(error){console.error("Reverse geocode error:",error);return res.status(502).json({error:"इस pin का पूरा पता नहीं मिल पाया। Map पर थोड़ा पास का landmark चुनें या पता खोजें।"});}
});
app.post("/api/maps/selections",async(req,res)=>{
 const ip=req.ip||req.socket.remoteAddress||"unknown";if(!mapRateLimit(mapReverseRateLimits,ip,50))return res.status(429).json({error:"बहुत सारी location selections हुई हैं। कुछ देर बाद कोशिश करें।"});
 const body=req.body||{},role=String(body.role||"");if(!["pickup","dropoff"].includes(role))return res.status(400).json({error:"Invalid location role"});
 const lat=Number(body.latitude),lon=Number(body.longitude),address=String(body.complete_address||"").trim().slice(0,500),name=String(body.place_name||"").trim().slice(0,180),source=String(body.source||"customer_pin").slice(0,40);
 if(!Number.isFinite(lat)||lat < -90||lat>90||!Number.isFinite(lon)||lon < -180||lon>180||!address)return res.status(400).json({error:"Confirmed coordinates and address are required"});
  if(!isSirsaServicePoint(lat,lon,address))return res.status(403).json({error:"Pickup और Drop अपने GPS वाले शहर — Sirsa या Ellenabad — की सीमा में चुनें।"});
 let phone=String(body.customer_phone||"").trim().replace(/[\s()-]/g,"");if(/^\d{10}$/.test(phone))phone="+91"+phone;if(phone&&!/^\+91[6-9]\d{9}$/.test(phone))phone=null;
 const accuracy=body.accuracy_m==null?null:Number(body.accuracy_m);if(accuracy!==null&&(!Number.isFinite(accuracy)||accuracy<0||accuracy>100000))return res.status(400).json({error:"Invalid GPS accuracy"});
 try{if(pool){
  const result=await pool.query("INSERT INTO customer_location_selections(customer_phone,location_role,place_name,complete_address,latitude,longitude,source,accuracy_m) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id,selected_at",[phone||null,role,name,address,lat,lon,source,accuracy]);
  const locationKey=address.toLowerCase().normalize("NFKC").replace(/[^\p{L}\p{N}]+/gu," ").trim().slice(0,450)||lat.toFixed(5)+","+lon.toFixed(5);
  await pool.query(`INSERT INTO map_saved_locations(location_key,place_name,complete_address,latitude,longitude,source)
   VALUES($1,$2,$3,$4,$5,$6)
   ON CONFLICT(location_key) DO UPDATE SET
    place_name=CASE WHEN EXCLUDED.place_name<>'' THEN EXCLUDED.place_name ELSE map_saved_locations.place_name END,
    complete_address=EXCLUDED.complete_address,latitude=EXCLUDED.latitude,longitude=EXCLUDED.longitude,
    source=EXCLUDED.source,selection_count=map_saved_locations.selection_count+1,last_selected_at=NOW()`,
   [locationKey,name,address,lat,lon,source]);
  mapSearchMemoryCache.clear();
  return res.status(201).json({ok:true,id:result.rows[0].id,selected_at:result.rows[0].selected_at,saved_for_future_search:true});
 }return res.status(503).json({error:"Location history database unavailable"});}
 catch(error){console.error("Location selection save error:",error);return res.status(500).json({error:"Location history save नहीं हो पाई।"});}
});
app.get("/api/maps/route",async(req,res)=>{
 const ip=req.ip||req.socket.remoteAddress||"unknown";if(!mapRateLimit(mapReverseRateLimits,ip,30))return res.status(429).json({error:"Route search limit पूरी हुई। कुछ देर बाद कोशिश करें।"});
 const a=[Number(req.query.fromLat),Number(req.query.fromLon)],b=[Number(req.query.toLat),Number(req.query.toLon)];
 if(!a.every(Number.isFinite)||!b.every(Number.isFinite)||a[0]<-90||a[0]>90||b[0]<-90||b[0]>90||a[1]<-180||a[1]>180||b[1]<-180||b[1]>180)return res.status(400).json({error:"Invalid route coordinates"});
 const startArea=getServiceArea(a[0],a[1]),endArea=getServiceArea(b[0],b[1]);if(!startArea||!endArea||startArea.id!==endArea.id)return res.status(403).json({error:"Local Ride का Pickup और Drop एक ही शहर — Sirsa या Ellenabad — में होना चाहिए।"});
 try{
  const requestedMode=String(req.query.mode||"motorcycle");const route=await fetchRoadRoute(a[0],a[1],b[0],b[1],requestedMode==="drive"?"drive":"motorcycle");
  return res.json({ok:true,...route,distance_km:route.distance_m/1000,provider:route.source,vehicle_mode:route.mode,traffic_available:false,traffic_message:"Live Traffic अभी उपलब्ध नहीं है। ETA route provider के सामान्य अनुमान पर है।"});
 }catch(error){console.error("Motorcycle route error:",error);return res.status(502).json({error:"इस रास्ते के लिए सड़क का Route नहीं मिल पाया। GPS pin सड़क के पास चुनें।"});}
});
app.get("/api/driver/navigation-route",requireDriver,async(req,res)=>{
 const ip=req.ip||req.socket.remoteAddress||"unknown";if(!mapRateLimit(mapNavigationRateLimits,ip,120))return res.status(429).json({error:"Navigation route limit पूरी हुई।"});
 const a=[Number(req.query.fromLat),Number(req.query.fromLon)],b=[Number(req.query.toLat),Number(req.query.toLon)];
 if(!a.every(Number.isFinite)||!b.every(Number.isFinite)||a[0]<-90||a[0]>90||b[0]<-90||b[0]>90||a[1]<-180||a[1]>180||b[1]<-180||b[1]>180)return res.status(400).json({error:"Invalid route coordinates"});
 if(!getServiceArea(b[0],b[1]))return res.status(403).json({error:"Customer Pickup/Drop Sirsa या Ellenabad service area में होना चाहिए।"});
 if(distanceMeters(a[0],a[1],b[0],b[1])>30000)return res.status(403).json({error:"Captain की मौजूदा GPS location destination से 30 km से अधिक दूर है।"});
 try{
  const types=process.env.GEOAPIFY_API_KEY?["balanced","short"]:["balanced"];
  const settled=await Promise.allSettled(types.map(type=>fetchRoadRoute(a[0],a[1],b[0],b[1],"motorcycle",type)));
  const routes=settled.filter(x=>x.status==="fulfilled").map((x,i)=>({id:i+1,distance_m:x.value.distance_m,distance_km:x.value.distance_m/1000,duration_s:x.value.duration_s,geometry:x.value.geometry,source:x.value.source,mode:x.value.mode,instructions:x.value.instructions||[]}));
  const unique=dedupeRoutes(routes,25);
  if(!unique.length)throw new Error("No motorcycle route options");
  unique.sort((x,y)=>(x.duration_s??Infinity)-(y.duration_s??Infinity)||x.distance_m-y.distance_m);
  const shortestIndex=unique.reduce((best,x,i)=>x.distance_m<unique[best].distance_m?i:best,0);
  unique.forEach((route,i)=>{route.fastest=i===0;route.shortest=i===shortestIndex;});
  return res.json({ok:true,...unique[0],routes:unique,provider:unique[0].source,vehicle_mode:unique[0].mode,traffic_available:false,traffic_message:"Live Traffic अभी उपलब्ध नहीं है। ETA सामान्य route estimate है।"});
 }catch(error){console.error("Captain motorcycle navigation error:",error);return res.status(502).json({error:"Captain के लिए Motorcycle road route अभी नहीं मिल पाया।"});}
});
app.post("/api/admin/map-locations/bulk",requireAdmin,async(req,res)=>{
 const raw=Array.isArray(req.body?.lines)?req.body.lines:[];
 const lines=raw.map(x=>String(x||"").trim()).filter(Boolean);
 if(!lines.length)return res.status(400).json({error:"कम से कम एक Google Maps link paste करें।"});
 if(lines.length>30)return res.status(400).json({error:"एक बार में अधिकतम 30 locations import करें।"});
 if(!pool)return res.status(503).json({error:"Database connected नहीं है; locations import नहीं हुईं।"});
 const allowedHost=h=>["google.com","www.google.com","maps.google.com","maps.app.goo.gl","goo.gl"].includes(String(h||"").toLowerCase());
 const decodePart=s=>{try{return decodeURIComponent(String(s||"").replace(/\+/g," ")).replace(/[_]+/g," ").trim();}catch{return String(s||"").trim();}};
 async function expandGoogleUrl(rawUrl){
  let current;
  try{current=new URL(rawUrl);}catch{throw new Error("Invalid URL");}
  if(current.protocol!=="https:"||!allowedHost(current.hostname))throw new Error("केवल Google Maps का HTTPS link स्वीकार है।");
  for(let hop=0;hop<6;hop++){
   if(!allowedHost(current.hostname))throw new Error("Google Maps redirect सुरक्षित नहीं है।");
   const response=await fetch(current.href,{method:"GET",redirect:"manual",signal:AbortSignal.timeout(8000),headers:{"User-Agent":"Mozilla/5.0 SirsaRideLocationImporter/1.0","Accept":"text/html,*/*"}});
   if([301,302,303,307,308].includes(response.status)){
    const location=response.headers.get("location");if(!location)throw new Error("Google Maps redirect link अधूरा है。");
    current=new URL(location,current);if(current.protocol!=="https:"||!allowedHost(current.hostname))throw new Error("Google Maps redirect सुरक्षित नहीं है。");
    continue;
   }
   if(!response.ok)throw new Error("Google Maps link open नहीं हुआ (HTTP "+response.status+")");
   return current.href;
  }
  throw new Error("Google Maps link बहुत अधिक redirect हुआ।");
 }
 function coordinates(url){
  const patterns=[/@(-?\d{1,2}\.\d+)\s*,\s*(-?\d{1,3}\.\d+)/,/!3d(-?\d{1,2}\.\d+)!4d(-?\d{1,3}\.\d+)/,/[?&](?:q|query|ll|destination)=(-?\d{1,2}\.\d+)(?:%2C|,)(-?\d{1,3}\.\d+)/i];
  for(const re of patterns){const m=url.match(re);if(m){const lat=Number(m[1]),lon=Number(m[2]);if(Number.isFinite(lat)&&Number.isFinite(lon)&&Math.abs(lat)<=90&&Math.abs(lon)<=180)return {lat,lon};}}
  return null;
 }
 function inferredName(url){
  try{const u=new URL(url),m=u.pathname.match(/\/place\/([^/]+)/i);if(m)return decodePart(m[1]);const q=u.searchParams.get("q")||u.searchParams.get("query")||"";if(q&&!/^-?\d+(?:\.\d+)?\s*,/.test(q))return decodePart(q); }catch{}
  return "";
 }
 const results=await Promise.all(lines.map(async(line)=>{
  const parts=line.split("|").map(x=>x.trim());
  const hasMetadata=parts.length>1;
  const nameInput=hasMetadata?parts[0]:"",categoryInput=hasMetadata?parts[1]:"",areaInput=hasMetadata?parts[2]:"",addressInput=hasMetadata?parts[3]:"",urlInput=hasMetadata?parts[4]:parts[0],keywordsInput=hasMetadata?parts.slice(5).join(", "):"";
  try{
   if(!urlInput||!/^https:\/\//i.test(urlInput))throw new Error("Google Maps link missing");
   const expanded=await expandGoogleUrl(urlInput),point=coordinates(expanded);
   if(!point)throw new Error("Link से GPS coordinates नहीं मिले। Google Maps में exact pin खोलकर Share link दोबारा copy करें।");
   const area=getServiceArea(point.lat,point.lon);
   if(!area||!isSirsaServicePoint(point.lat,point.lon,nameInput||addressInput||expanded))throw new Error("GPS pin Sirsa या Ellenabad service area के बाहर है।");
   const name=String(nameInput||inferredName(expanded)||"Google Maps Location").trim().slice(0,180);
   const category=String(categoryInput||"Other").trim().slice(0,60)||"Other";
   const requestedArea=String(areaInput||area.name).trim().toLowerCase();
   if(requestedArea&&!([area.id,area.name.toLowerCase()].includes(requestedArea)))throw new Error("Area और GPS coordinates match नहीं करते। सही Area: "+area.name);
   const address=String(addressInput||name).trim().slice(0,500);
   const keywords=[name,category,area.name,keywordsInput].filter(Boolean).join(", ").slice(0,1200);
   const key=(name.toLowerCase().normalize("NFKC").replace(/[^\p{L}\p{N}]+/gu," ").trim()+" "+point.lat.toFixed(5)+","+point.lon.toFixed(5)).slice(0,450);
   const saved=await pool.query("INSERT INTO map_saved_locations(location_key,place_name,complete_address,latitude,longitude,source,category,area_name,search_keywords) VALUES($1,$2,$3,$4,$5,'admin_google_maps_bulk',$6,$7,$8) ON CONFLICT(location_key) DO UPDATE SET place_name=EXCLUDED.place_name,complete_address=EXCLUDED.complete_address,latitude=EXCLUDED.latitude,longitude=EXCLUDED.longitude,source=EXCLUDED.source,category=EXCLUDED.category,area_name=EXCLUDED.area_name,search_keywords=EXCLUDED.search_keywords,last_selected_at=NOW() RETURNING (xmax=0) AS inserted",[key,name,address,point.lat,point.lon,category,area.name,keywords]);
   return {status:"saved",name,area:area.name,updated:!saved.rows[0].inserted};
  }catch(error){return {status:"skipped",name:nameInput||urlInput.slice(0,90),reason:error.message||"Import failed"};}
 }));
 mapSearchMemoryCache.clear();
 return res.status(200).json({ok:true,saved:results.filter(x=>x.status==="saved").length,skipped:results.filter(x=>x.status==="skipped").length,results});
});
// Admin-only OpenStreetMap bulk import for Ellenabad. Imports named public features only;
// private residential buildings and unnamed houses are deliberately excluded.
app.post("/api/admin/map-locations/import-osm",requireAdmin,async(req,res)=>{
 if(!pool)return res.status(503).json({error:"Database connected नहीं है; import नहीं हुआ।"});
 const area=SERVICE_AREAS.ellenabad,b=area.bounds;
 const bbox=[b.south,b.west,b.north,b.east].join(",");
 const query='[out:json][timeout:45];(nwr["name"]('+bbox+'););out center tags;';
 try{
  const overpassEndpoints=[
   "https://overpass.private.coffee/api/interpreter",
   "https://maps.vk.com/osm/tools/overpass/api/interpreter",
   "https://overpass-api.de/api/interpreter"
  ];
  let payload=null,lastError=null,usedEndpoint="";
  for(const endpoint of overpassEndpoints){
   try{
    const response=await fetch(endpoint,{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded;charset=UTF-8","Accept":"application/json","User-Agent":"SirsaRide/1.0 (Ellenabad public POI import)"},body:"data="+encodeURIComponent(query),signal:AbortSignal.timeout(25000)});
    if(!response.ok)throw new Error("HTTP "+response.status);
    const data=await response.json();
    if(!Array.isArray(data.elements))throw new Error("Invalid Overpass response");
    payload=data;usedEndpoint=endpoint;break;
   }catch(endpointError){
    lastError=endpointError;
    console.warn("Ellenabad OSM endpoint failed:",endpoint,endpointError.message);
   }
  }
  if(!payload)throw new Error("All OpenStreetMap data servers failed: "+(lastError?.message||"unknown error"));
  const elements=payload.elements;
  if(!elements.length)return res.json({ok:true,received:0,saved:0,skipped:0,message:"इस क्षेत्र में named OSM features नहीं मिले।"});
  const classify=t=>{
   if(t.amenity==="hospital"||t.healthcare==="hospital")return "Hospital";
   if(t.amenity==="clinic"||t.healthcare==="clinic"||t.amenity==="doctors")return "Clinic";
   if(t.amenity==="school"||t.amenity==="college"||t.amenity==="university")return "School / College";
   if(t.amenity==="place_of_worship")return "Religious Place";
   if(t.amenity==="bus_station")return "Bus Stand";
   if(t.railway==="station")return "Railway Station";
   if(t.amenity==="pharmacy"||t.shop==="chemist")return "Medical Store";
   if(t.shop)return "Shop";
   if(t.office||t.amenity==="post_office"||t.amenity==="police"||t.amenity==="fire_station")return "Government / Office";
   if(t.amenity==="marketplace")return "Market";
   if(t.leisure==="park"||t.leisure==="sports_centre"||t.leisure==="playground")return "Park / Sports";
   if(t.highway&&t.name)return "Road";
   if(t.building&&t.building!=="yes")return "Building";
   if(t.amenity)return "Public Place";
   return "";
  };
  const client=await pool.connect();let saved=0,skipped=0;
  try{
   await client.query("BEGIN");
   for(const el of elements){
    const t=el.tags||{},name=String(t.name||t["name:en"]||t["name:hi"]||"").trim();
    if(!name||name.length>180||/^(house|home|residential|dwelling)$/i.test(String(t.building||""))) {skipped++;continue;}
    const lat=Number(el.lat??el.center?.lat),lon=Number(el.lon??el.center?.lon);
    if(!Number.isFinite(lat)||!Number.isFinite(lon)||!isSirsaServicePoint(lat,lon,name)) {skipped++;continue;}
    const category=classify(t);if(!category){skipped++;continue;}
    const areaCheck=getServiceArea(lat,lon);if(areaCheck?.id!=="ellenabad"){skipped++;continue;}
    const addr=[t["addr:street"],t["addr:suburb"],t["addr:place"],"Ellenabad","Haryana 125102"].filter(Boolean).join(", ");
    const address=addr||[name,"Ellenabad","Haryana 125102"].join(", ");
    const tags=[t.amenity,t.shop,t.office,t.leisure,t.highway,t.railway,t.building,t.cuisine,t["name:hi"],t["name:pa"]].filter(Boolean).join(", ");
    const keywords=[name,t["name:hi"],t["name:pa"],t.alt_name,t.short_name,category,t["addr:street"],t["addr:suburb"],"Ellenabad ऐलनाबाद Ellnabad"].filter(Boolean).join(", ").slice(0,1200);
    const key=("osm:"+el.type+":"+el.id).slice(0,450);
    const result=await client.query(`INSERT INTO map_saved_locations
      (location_key,place_name,complete_address,latitude,longitude,source,category,area_name,search_keywords)
      VALUES($1,$2,$3,$4,$5,'openstreetmap_import',$6,'Ellenabad',$7)
      ON CONFLICT(location_key) DO NOTHING RETURNING id`,
      [key,name,address,lat,lon,category,[keywords,tags].filter(Boolean).join(", ").slice(0,1200)]);
    if(result.rowCount)saved++;else skipped++;
   }
   await client.query("COMMIT");
  }catch(error){await client.query("ROLLBACK");throw error;}finally{client.release();}
  mapSearchMemoryCache.clear();localPoiMemoryCache.clear();
  return res.json({ok:true,received:elements.length,saved,skipped,area:"Ellenabad",source:"OpenStreetMap",endpoint:usedEndpoint,message:"Named public OSM features imported. Unnamed/private homes are not included."});
 }catch(error){console.error("Ellenabad OSM import failed:",error);return res.status(502).json({error:"OpenStreetMap से bulk data अभी नहीं मिल पाया। "+String(error.message||"")});}
});
app.get("/api/admin/map-locations",requireAdmin,async(_req,res)=>{try{if(!pool)return res.status(503).json({error:"Database connected नहीं है।"});const r=await pool.query("SELECT id,place_name,category,area_name,complete_address,latitude,longitude,search_keywords,source,created_at FROM map_saved_locations ORDER BY created_at DESC LIMIT 1000");return res.json(r.rows);}catch(e){console.error("Admin map locations load error:",e);return res.status(500).json({error:"Saved locations load नहीं हो पाईं।"});}});
app.post("/api/admin/map-locations",requireAdmin,async(req,res)=>{
 const b=req.body||{},name=String(b.place_name||"").trim().slice(0,180),category=String(b.category||"").trim().slice(0,60),areaId=String(b.area||"").trim().toLowerCase(),address=String(b.complete_address||"").trim().slice(0,500),lat=Number(b.latitude),lon=Number(b.longitude),keywords=String(b.search_keywords||"").trim().slice(0,800),mapsUrl=String(b.maps_url||"").trim().slice(0,1000);
 if(!name||!category||!address)return res.status(400).json({error:"नाम, Category और पूरा पता जरूरी है।"});
 if(!Number.isFinite(lat)||lat < -90||lat>90||!Number.isFinite(lon)||lon < -180||lon>180)return res.status(400).json({error:"सही Latitude और Longitude दर्ज करें।"});
 const area=getServiceArea(lat,lon);if(!area||area.id!==areaId||!isSirsaServicePoint(lat,lon,address))return res.status(400).json({error:"GPS pin चुने हुए Sirsa / Ellenabad क्षेत्र के अंदर नहीं है। Coordinates verify करें।"});
 if(mapsUrl&&!/^https?:\/\//i.test(mapsUrl))return res.status(400).json({error:"Google Maps Link valid URL होना चाहिए।"});
 if(!pool)return res.status(503).json({error:"Database connected नहीं है; location save नहीं हुई।"});
 const key=(name.toLowerCase().normalize("NFKC").replace(/[^\p{L}\p{N}]+/gu," ").trim()+" "+lat.toFixed(5)+","+lon.toFixed(5)).slice(0,450),areaName=area.name,allKeywords=[name,category,areaName,keywords].filter(Boolean).join(", ").slice(0,1200);
 try{const r=await pool.query("INSERT INTO map_saved_locations(location_key,place_name,complete_address,latitude,longitude,source,category,area_name,search_keywords) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(location_key) DO UPDATE SET place_name=EXCLUDED.place_name,complete_address=EXCLUDED.complete_address,latitude=EXCLUDED.latitude,longitude=EXCLUDED.longitude,source=EXCLUDED.source,category=EXCLUDED.category,area_name=EXCLUDED.area_name,search_keywords=EXCLUDED.search_keywords,last_selected_at=NOW() RETURNING id,(xmax=0) AS inserted",[key,name,address,lat,lon,mapsUrl?"admin_google_maps":"admin_manual",category,areaName,allKeywords]);mapSearchMemoryCache.clear();return res.status(201).json({ok:true,id:r.rows[0].id,updated:!r.rows[0].inserted,saved_for_customer_search:true});}
 catch(e){console.error("Admin map location save error:",e);return res.status(500).json({error:"Location database में save नहीं हो पाई।"});}
});
app.patch("/api/admin/map-locations/:id",requireAdmin,async(req,res)=>{
 const id=Number(req.params.id),category=String(req.body?.category||"").trim().slice(0,60);
 if(!Number.isInteger(id)||id<=0)return res.status(400).json({error:"Invalid location ID"});
 const allowed=["Bus Stand","Hospital","Clinic","School","College","Coaching","Market","Shop","Railway Station","Mandir","Masjid","Gurudwara","Bank","ATM","Park","Government Office","Petrol Pump","Restaurant","Hotel","Police Station","Post Office","Electricity Office","Workshop","Other"];
 if(!allowed.includes(category))return res.status(400).json({error:"कृपया dropdown से valid Category चुनें।"});
 if(!pool)return res.status(503).json({error:"Database connected नहीं है।"});
 try{const r=await pool.query("UPDATE map_saved_locations SET category=$1,search_keywords=CASE WHEN COALESCE(search_keywords,'')='' THEN $1 ELSE search_keywords||', '||$1 END WHERE id=$2 RETURNING id,category",[category,id]);if(!r.rowCount)return res.status(404).json({error:"Location नहीं मिली।"});mapSearchMemoryCache.clear();return res.json({ok:true,id:r.rows[0].id,category:r.rows[0].category,updated:true});}
 catch(e){console.error("Admin location category update error:",e);return res.status(500).json({error:"Category update नहीं हो पाई।"});}
});
app.get("/api/admin/settings",requireAdmin,async(_req,res)=>{
  try{return res.json(await readAppSettings());}
  catch(error){console.error(error);return res.status(500).json({error:"Settings load नहीं हुईं।"});}
});
app.patch("/api/admin/settings",requireAdmin,async(req,res)=>{
  const body=req.body||{};
  const next={...await readAppSettings()};
  if(body.bike_enabled!==undefined){if(typeof body.bike_enabled!=="boolean")return res.status(400).json({error:"Bike service setting invalid"});next.bike_enabled=body.bike_enabled;}
  if(body.auto_enabled!==undefined){if(typeof body.auto_enabled!=="boolean")return res.status(400).json({error:"Auto service setting invalid"});next.auto_enabled=body.auto_enabled;}
  if(body.parcel_enabled!==undefined){if(typeof body.parcel_enabled!=="boolean")return res.status(400).json({error:"Parcel service setting invalid"});next.parcel_enabled=body.parcel_enabled;}
  for(const key of ["base_fare","per_km_fare","bike_per_km_fare","auto_per_km_fare"]){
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

// Public Captain self-registration. New accounts remain inactive until Admin approval.
app.post("/api/driver/register", async (req, res) => {
  try {
    const name=String(req.body?.name||"").trim();
    const phone=String(req.body?.phone||"").trim();
    const vehicleType=String(req.body?.vehicle_type||"").trim().toLowerCase();
    const vehicleNumber=String(req.body?.vehicle_number||"").trim().toUpperCase();
    const pin=String(req.body?.pin||"");
    if(!name||name.length>80||!/^\+?[0-9]{10,15}$/.test(phone)||!["bike","auto"].includes(vehicleType)||!vehicleNumber||vehicleNumber.length>15||!validPin(pin)){
      return res.status(400).json({error:"सभी जानकारी सही भरें। PIN 4 से 6 अंकों का होना चाहिए।"});
    }
    const pinData=makePinHash(pin);
    let driver;
    if(pool){
      const result=await pool.query(
        `INSERT INTO drivers (name,phone,vehicle_type,vehicle_number,status,pin_hash,pin_salt)
         VALUES ($1,$2,$3,$4,'inactive',$5,$6)
         RETURNING id,name,phone,vehicle_type,vehicle_number,status,created_at`,
        [name,phone,vehicleType,vehicleNumber,pinData.pin_hash,pinData.pin_salt]
      );
      driver=result.rows[0];
    }else{
      if(memoryDrivers.some(item=>item.phone===phone))return res.status(409).json({error:"इस मोबाइल नंबर से Captain पहले से registered है।"});
      driver={id:Date.now(),name,phone,vehicle_type:vehicleType,vehicle_number:vehicleNumber,status:"inactive",...pinData,created_at:new Date().toISOString()};
      memoryDrivers.unshift(driver);
    }
    return res.status(201).json({ok:true,message:"Registration सफल! Admin approval के बाद आपका Captain account चालू होगा।",driver:{id:driver.id,status:driver.status}});
  }catch(error){
    if(error.code==="23505")return res.status(409).json({error:"इस मोबाइल नंबर से Captain पहले से registered है।"});
    console.error("Captain registration failed:",error);
    return res.status(500).json({error:"Registration अभी नहीं हो पाया। कृपया दोबारा कोशिश करें।"});
  }
});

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
        `SELECT id,customer_name,pickup,dropoff,
         pickup_latitude,pickup_longitude,dropoff_latitude,dropoff_longitude,
         driver_name,driver_id,status,fare,ride_vehicle_type,payment_method,payment_status,created_at,offer_expires_at,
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
      memoryRides
        .filter(r => String(r.driver_id) === req.driverId)
        .map(({ customer_phone, ...ride }) => ride)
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
        "SELECT COUNT(*) FILTER (WHERE status='completed')::int AS completed_rides, COALESCE(SUM(ROUND(fare * 0.85)) FILTER (WHERE status='completed' AND payment_status IN ('paid','cash_deposit_verified')),0)::int AS total_earnings, COALESCE(SUM(ROUND(fare * 0.85)) FILTER (WHERE status='completed' AND payment_status IN ('paid','cash_deposit_verified') AND (created_at AT TIME ZONE 'Asia/Kolkata')::date=(NOW() AT TIME ZONE 'Asia/Kolkata')::date),0)::int AS today_earnings, COALESCE(SUM(ROUND(fare * 0.85)) FILTER (WHERE status='completed' AND payment_status IN ('paid','cash_deposit_verified') AND date_trunc('month',created_at AT TIME ZONE 'Asia/Kolkata')=date_trunc('month',NOW() AT TIME ZONE 'Asia/Kolkata')),0)::int AS month_earnings, COALESCE(SUM(fare - ROUND(fare * 0.85)) FILTER (WHERE status='completed' AND payment_status IN ('paid','cash_deposit_verified')),0)::int AS platform_commission, COALESCE((SELECT SUM(amount) FROM captain_withdrawals WHERE driver_id=$1 AND status='pending'),0)::int AS pending_withdrawal, COALESCE((SELECT SUM(amount) FROM captain_withdrawals WHERE driver_id=$1 AND status='paid'),0)::int AS withdrawn FROM rides WHERE driver_id=$1",
        [req.driverId]
      );
      const data=result.rows[0];
      data.available_balance=Math.max(0,Number(data.total_earnings)-Number(data.pending_withdrawal)-Number(data.withdrawn));
      return res.json(data);
    }
    const completed=memoryRides.filter(r=>String(r.driver_id)===req.driverId&&r.status==="completed");
    const settled=completed.filter(r=>["paid","cash_deposit_verified"].includes(r.payment_status));
    const total=settled.reduce((sum,r)=>sum+Math.round(Number(r.fare||0)*0.85),0);
    const todayKey=new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Kolkata",year:"numeric",month:"2-digit",day:"2-digit"}).format(new Date());
    const monthKey=todayKey.slice(0,7);
    const settledForPeriod=settled.filter(r=>r.created_at&&!Number.isNaN(new Date(r.created_at).getTime()));
    const todayEarnings=settledForPeriod.filter(r=>new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Kolkata",year:"numeric",month:"2-digit",day:"2-digit"}).format(new Date(r.created_at))===todayKey).reduce((sum,r)=>sum+Math.round(Number(r.fare||0)*0.85),0);
    const monthEarnings=settledForPeriod.filter(r=>new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Kolkata",year:"numeric",month:"2-digit"}).format(new Date(r.created_at))===monthKey).reduce((sum,r)=>sum+Math.round(Number(r.fare||0)*0.85),0);
    const platform=settled.reduce((sum,r)=>sum+Number(r.fare||0)-Math.round(Number(r.fare||0)*0.85),0);
    const own=memoryWithdrawals.filter(w=>String(w.driver_id)===req.driverId);
    const pending=own.filter(w=>w.status==="pending").reduce((sum,w)=>sum+w.amount,0);
    const withdrawn=own.filter(w=>w.status==="paid").reduce((sum,w)=>sum+w.amount,0);
    res.json({completed_rides:completed.length,total_earnings:total,today_earnings:todayEarnings,month_earnings:monthEarnings,platform_commission:platform,pending_withdrawal:pending,withdrawn,available_balance:Math.max(0,total-pending-withdrawn)});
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
      const earned=await client.query("SELECT COALESCE(SUM(ROUND(fare * 0.85)),0)::int AS amount FROM rides WHERE driver_id=$1 AND status='completed' AND payment_status IN ('paid','cash_deposit_verified')",[req.driverId]);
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
    const completed=memoryRides.filter(r=>String(r.driver_id)===req.driverId&&r.status==="completed"&&["paid","cash_deposit_verified"].includes(r.payment_status));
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
               payment_status=CASE WHEN $3='completed' AND COALESCE(payment_status,'unpaid')='unpaid' AND payment_method IS NULL THEN 'payment_due' ELSE payment_status END,
               offer_expires_at=CASE WHEN $3='accepted' THEN NULL ELSE offer_expires_at END,
               driver_latitude=CASE WHEN $3='completed' THEN NULL ELSE driver_latitude END,
               driver_longitude=CASE WHEN $3='completed' THEN NULL ELSE driver_longitude END,
               driver_location_updated_at=CASE WHEN $3='completed' THEN NULL ELSE driver_location_updated_at END
           WHERE id=$1
             AND driver_id=$2
             AND status=$4
             AND ($3 <> 'accepted' OR offer_expires_at > NOW())
           RETURNING *`,
          [rideId, req.driverId, newStatus, previousStatus]
        );

        ride = result.rows[0];
      } else {
        ride = memoryRides.find(
          r => String(r.id) === rideId &&
               String(r.driver_id) === req.driverId
        );

        const offerStillValid = Boolean(ride?.offer_expires_at) && new Date(ride.offer_expires_at).getTime() > Date.now();
        if (ride && transitions[ride.status] === newStatus && (newStatus !== "accepted" || offerStillValid)) {
          ride.status = newStatus;
          if (newStatus === "accepted") ride.offer_expires_at = null;

          if (newStatus === "completed") {
            if ((!ride.payment_status || ride.payment_status==="unpaid") && !ride.payment_method) ride.payment_status="payment_due";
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

     

      if(newStatus==="completed") await awardReferralForRide(rideId).catch(error=>console.error("Referral reward check failed:",error));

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

      if (pool) {
        const result = await pool.query(
          `UPDATE rides
           SET driver_latitude=$3,
               driver_longitude=$4,
               driver_location_updated_at=NOW()
           WHERE id=$1
             AND driver_id=$2
             AND status='started'
           RETURNING id,driver_latitude,driver_longitude,
                     driver_location_updated_at`,
          [rideId, req.driverId, latitude, longitude]
        );

        location = result.rows[0];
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

          location = {
            id: ride.id,
            driver_latitude: ride.driver_latitude,
            driver_longitude: ride.driver_longitude,
            driver_location_updated_at:
              ride.driver_location_updated_at
          };
        }
      }

      if (!location) {
        return res.status(403).json({
          error: "GPS is allowed only for your started ride"
        });
      }

      res.json({
        ok: true,
        location
      });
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

// TomTom live traffic proxy. Keep the API key on the server; never expose it in browser code.
app.get("/api/maps/traffic/status", (_req, res) => {
  if (!process.env.TOMTOM_API_KEY) {
    return res.status(503).json({ available: false, message: "Live Traffic चालू करने के लिए Railway में TOMTOM_API_KEY जोड़ना होगा।" });
  }
  return res.json({ available: true, provider: "TomTom", refreshSeconds: 180 });
});

app.get("/api/maps/traffic/:z/:x/:y.png", async (req, res) => {
  const key = process.env.TOMTOM_API_KEY;
  if (!key) return res.status(503).json({ error: "TOMTOM_API_KEY is not configured" });
  const z = Number(req.params.z), x = Number(req.params.x), y = Number(req.params.y);
  if (![z,x,y].every(Number.isInteger) || z < 0 || z > 19 || x < 0 || y < 0 || x >= 2 ** z || y >= 2 ** z) {
    return res.status(400).json({ error: "Invalid traffic tile coordinates" });
  }
  try {
    const upstream = await fetch(`https://api.tomtom.com/traffic/map/4/tile/flow/relative0/${z}/${x}/${y}.png?key=${encodeURIComponent(key)}&tileSize=256`);
    if (!upstream.ok) {
      console.error("TomTom traffic tile error:", upstream.status);
      return res.status(upstream.status === 401 || upstream.status === 403 ? 502 : upstream.status).json({ error: "Traffic provider request failed" });
    }
    const image = Buffer.from(await upstream.arrayBuffer());
    res.set("Content-Type", "image/png");
    res.set("Cache-Control", "public, max-age=60");
    return res.send(image);
  } catch (error) {
    console.error("TomTom traffic proxy error:", error);
    return res.status(502).json({ error: "Live traffic is temporarily unavailable" });
  }
});

app.get("/api/health", async (_req, res) => {
  if (!pool) {
    return res.json({ ok: true, database: "demo-memory-mode" });
  }

  try {
    await pool.query("SELECT 1");
    return res.json({ ok: true, database: "connected" });
  } catch (error) {
    console.error("Health check database probe failed:", error);
    return res.status(503).json({ ok: false, database: "unavailable" });
  }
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
    const useReferralWallet = req.body?.use_referral_wallet === true;
    let customerPhone = String(req.body?.customer_phone || "").trim().replace(/[\s()-]/g, "");
    if (/^\d{10}$/.test(customerPhone)) customerPhone = "+91" + customerPhone;
    if (!/^\+91[6-9]\d{9}$/.test(customerPhone)) {
      return res.status(400).json({ error: "कृपया सही 10 अंकों का मोबाइल नंबर डालें।" });
    }
    if (useReferralWallet && String(req.body?.service_type || "ride") !== "ride") return res.status(400).json({error:"Referral wallet credit केवल Bike Taxi booking पर लागू होगा।"});
    if (useReferralWallet) {
      const authHeader = String(req.headers.authorization || "");
      const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
      if (!idToken) return res.status(401).json({ error: "Wallet इस्तेमाल करने के लिए मोबाइल OTP verify करें।" });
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
    const paymentMethod = String(req.body?.payment_method || "cash").toLowerCase();
    if (!["cash", "upi"].includes(paymentMethod)) return res.status(400).json({error:"Cash या UPI payment method चुनें।"});
    const customerName = String(req.body?.customer_name || "").trim();
    const pickup = String(req.body?.pickup || "").trim();
    const dropoff = String(req.body?.dropoff || "").trim();
    const serviceType = String(req.body?.service_type || "ride");
    const rideVehicleType = String(req.body?.ride_vehicle_type || "bike").toLowerCase();
    const intercityTripType = serviceType === "intercity" ? String(req.body?.intercity_trip_type || "one_way") : "one_way";
    const intercityReturnDate = serviceType === "intercity" && intercityTripType === "round_trip" ? String(req.body?.intercity_return_date || "") : null;
    const intercityReturnTime = serviceType === "intercity" && intercityTripType === "round_trip" ? String(req.body?.intercity_return_time || "") : null;
    if (["ride","intercity"].includes(serviceType) && !["bike","auto"].includes(rideVehicleType)) return res.status(400).json({error:"Bike या Auto चुनें।"});
    const packageCategory = req.body?.package_category ? String(req.body.package_category) : null;
    const packageWeight = req.body?.package_weight_kg == null || req.body.package_weight_kg === "" ? null : Number(req.body.package_weight_kg);
    const packageDimensions = String(req.body?.package_dimensions || "").trim().slice(0, 80);
    const receiverName = String(req.body?.receiver_name || "").trim().slice(0, 100);
    const receiverPhone = String(req.body?.receiver_phone || "").trim().slice(0, 15);
    const deliveryInstructions = String(req.body?.delivery_instructions || "").trim().slice(0, 250);
    const isFragile = req.body?.is_fragile === true;
    const deliveryStops = Array.isArray(req.body?.delivery_stops) ? req.body.delivery_stops.map(x => String(x || "").trim()).filter(Boolean).slice(0, 5) : [];
    if (!["ride", "parcel", "intercity"].includes(serviceType)) return res.status(400).json({ error: "Invalid service type" });
    if (serviceType === "intercity" && !["one_way","round_trip"].includes(intercityTripType)) return res.status(400).json({error:"Intercity यात्रा One Way या Round Trip चुनें।"});
    if (serviceType === "intercity" && intercityTripType === "round_trip") {
      const validDate = /^\d{4}-\d{2}-\d{2}$/.test(intercityReturnDate || "") && !Number.isNaN(Date.parse(intercityReturnDate + "T00:00:00"));
      const validTime = /^([01]\d|2[0-3]):[0-5]\d$/.test(intercityReturnTime || "");
      if (!validDate || !validTime || intercityReturnDate < new Date().toISOString().slice(0,10)) return res.status(400).json({error:"Round Trip के लिए वापसी की सही तारीख और समय चुनें।"});
    }
    const activeSettings=await readAppSettings();
    if(["ride","intercity"].includes(serviceType)&&rideVehicleType==="bike"&&activeSettings.bike_enabled===false)return res.status(403).json({error:"Bike Taxi service फिलहाल बंद है।"});
    if(["ride","intercity"].includes(serviceType)&&rideVehicleType==="auto"&&activeSettings.auto_enabled===false)return res.status(403).json({error:"Auto service फिलहाल बंद है।"});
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

    const pickupPlaceName=String(req.body?.pickup_place_name||"").trim().slice(0,180);
    const pickupCompleteAddress=String(req.body?.pickup_complete_address||pickup).trim().slice(0,500);
    const pickupLocationSource=String(req.body?.pickup_location_source||"customer_pin").trim().slice(0,40);
    const dropoffPlaceName=String(req.body?.dropoff_place_name||"").trim().slice(0,180);
    const dropoffCompleteAddress=String(req.body?.dropoff_complete_address||dropoff).trim().slice(0,500);
    const dropoffLocationSource=String(req.body?.dropoff_location_source||"customer_pin").trim().slice(0,40);
    const pickupAccuracyM=req.body?.pickup_accuracy_m==null?null:Number(req.body.pickup_accuracy_m);
    const dropoffAccuracyM=req.body?.dropoff_accuracy_m==null?null:Number(req.body.dropoff_accuracy_m);
    if((pickupAccuracyM!==null&&(!Number.isFinite(pickupAccuracyM)||pickupAccuracyM<0||pickupAccuracyM>100000))||(dropoffAccuracyM!==null&&(!Number.isFinite(dropoffAccuracyM)||dropoffAccuracyM<0||dropoffAccuracyM>100000)))return res.status(400).json({error:"GPS accuracy value invalid"});
    const dropoffLatitude = req.body?.dropoff_latitude == null || req.body.dropoff_latitude === "" ? null : Number(req.body.dropoff_latitude);
    const dropoffLongitude = req.body?.dropoff_longitude == null || req.body.dropoff_longitude === "" ? null : Number(req.body.dropoff_longitude);
    if (pickupLatitude === null || pickupLongitude === null || dropoffLatitude === null || dropoffLongitude === null || !Number.isFinite(dropoffLatitude) || !Number.isFinite(dropoffLongitude) || dropoffLatitude < -90 || dropoffLatitude > 90 || dropoffLongitude < -180 || dropoffLongitude > 180) return res.status(400).json({ error: "Pickup और Drop दोनों Map पर चुनना जरूरी है।" });
    const pickupArea=getServiceArea(pickupLatitude,pickupLongitude),dropoffArea=getServiceArea(dropoffLatitude,dropoffLongitude);
    if(serviceType==="intercity"){
      const endpoints=[{lat:29.44334,lon:74.6678},{lat:29.53413,lon:75.04469}];
      const near=(lat,lon,p)=>Math.abs(lat-p.lat)<=0.0005&&Math.abs(lon-p.lon)<=0.0005;
      const fixedRoute=(near(pickupLatitude,pickupLongitude,endpoints[0])&&near(dropoffLatitude,dropoffLongitude,endpoints[1]))||(near(pickupLatitude,pickupLongitude,endpoints[1])&&near(dropoffLatitude,dropoffLongitude,endpoints[0]));
      if(!fixedRoute)return res.status(403).json({error:"Intercity अभी केवल Ellenabad Bus Stand ↔ Sirsa Bus Stand के बीच उपलब्ध है।"});
    }else if(!pickupArea||!dropoffArea||pickupArea.id!==dropoffArea.id){
      return res.status(403).json({error:"Local Ride का Pickup और Drop एक ही शहर — Sirsa या Ellenabad — में होना चाहिए।"});
    }
    if(req.body?.dropoff_confirmed!==true)return res.status(400).json({error:"Drop Location को Confirm करना जरूरी है।"});
    let selectedRoute;
    try{selectedRoute=await fetchRoadRoute(pickupLatitude,pickupLongitude,dropoffLatitude,dropoffLongitude,rideVehicleType==="auto"?"drive":"motorcycle");}
    catch(routeError){console.error("Booking route unavailable:",routeError);return res.status(400).json({error:"इस Pickup और Drop के बीच सड़क का भरोसेमंद Route नहीं मिल पाया। Pin को सड़क के पास चुनें और दोबारा कोशिश करें।"});}
    const distanceMeters=selectedRoute.distance_m;
    const routeDistanceKm=distanceMeters/1000;
    const fareRate = ["ride","intercity"].includes(serviceType) ? Number(rideVehicleType === "auto" ? (activeSettings.auto_per_km_fare ?? 12) : (activeSettings.bike_per_km_fare ?? 10)) : Number(activeSettings.per_km_fare ?? 10);
    const oneWayFare = Math.max(1, Math.ceil(routeDistanceKm)) * fareRate;
    const calculatedFare = oneWayFare * (serviceType === "intercity" && intercityTripType === "round_trip" ? 2 : 1);
    const customerAccessToken = crypto.randomBytes(32).toString("base64url");
    const customerTokenHash = crypto.createHash("sha256").update(customerAccessToken).digest("hex");
    let walletCreditUsed = 0;
    let customerPayable = calculatedFare;
    if (useReferralWallet && !pool) return res.status(503).json({error:"Referral wallet इस्तेमाल करने के लिए database connection जरूरी है।"});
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
           ride_vehicle_type,
           package_category,
           package_weight_kg,
           package_dimensions,
           receiver_name,
           receiver_phone,
           delivery_stops,
           delivery_instructions,
           is_fragile,
           pickup_place_name,
           pickup_complete_address,
           pickup_location_source,
           dropoff_place_name,
           dropoff_complete_address,
           dropoff_location_source,
           route_geometry,
           payment_method,
           intercity_trip_type,
           intercity_return_date,
           intercity_return_time
         )
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31)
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
          ["ride","intercity"].includes(serviceType) ? rideVehicleType : "bike",
          serviceType === "parcel" ? packageCategory : null,
          serviceType === "parcel" ? packageWeight : null,
          serviceType === "parcel" ? packageDimensions : null,
          serviceType === "parcel" ? receiverName : null,
          serviceType === "parcel" ? receiverPhone : null,
          JSON.stringify(serviceType === "parcel" ? deliveryStops : []),
          serviceType === "parcel" ? deliveryInstructions : null,
          serviceType === "parcel" && isFragile,
          pickupPlaceName,
          pickupCompleteAddress,
          pickupLocationSource,
          dropoffPlaceName,
          dropoffCompleteAddress,
          dropoffLocationSource,
          JSON.stringify(selectedRoute.geometry||null),
          paymentMethod,
          intercityTripType,
          intercityReturnDate,
          intercityReturnTime
        ]
      );

      ride = result.rows[0];
      await pool.query(
        "INSERT INTO ride_customer_tokens (ride_id, token_hash) VALUES ($1,$2)",
        [ride.id, customerTokenHash]
      );
      await pool.query(
        `INSERT INTO customer_location_history(ride_id,customer_phone,location_role,place_name,complete_address,latitude,longitude,source,accuracy_m)
         VALUES($1,$2,'pickup',$3,$4,$5,$6,$7,$8),($1,$2,'dropoff',$9,$10,$11,$12,$13,$14)
         ON CONFLICT(ride_id,location_role) DO UPDATE SET place_name=EXCLUDED.place_name,complete_address=EXCLUDED.complete_address,latitude=EXCLUDED.latitude,longitude=EXCLUDED.longitude,source=EXCLUDED.source,accuracy_m=EXCLUDED.accuracy_m,selected_at=NOW()`,
        [ride.id,customerPhone,pickupPlaceName,pickupCompleteAddress,pickupLatitude,pickupLongitude,pickupLocationSource,pickupAccuracyM,dropoffPlaceName,dropoffCompleteAddress,dropoffLatitude,dropoffLongitude,dropoffLocationSource,dropoffAccuracyM]
      );
      if (useReferralWallet) {
        const walletClient = await pool.connect();
        try {
          await walletClient.query("BEGIN");
          const profileLock = await walletClient.query("SELECT customer_phone FROM customer_referral_profiles WHERE customer_phone=$1 FOR UPDATE",[customerPhone]);
          if (!profileLock.rowCount) throw Object.assign(new Error("आपका Referral Wallet उपलब्ध नहीं है। पहले Profile में Refer & Earn खोलें।"),{status:409});
          const balanceResult = await walletClient.query("SELECT COALESCE(SUM(amount),0)::int AS balance FROM customer_wallet_ledger WHERE customer_phone=$1",[customerPhone]);
          const availableBalance = Math.max(0,Number(balanceResult.rows[0]?.balance||0));
          walletCreditUsed = Math.min(availableBalance,Math.max(0,calculatedFare-1));
          if (walletCreditUsed <= 0) throw Object.assign(new Error("इस Ride पर इस्तेमाल करने के लिए Wallet Balance उपलब्ध नहीं है।"),{status:409});
          customerPayable = calculatedFare-walletCreditUsed;
          await walletClient.query("UPDATE rides SET wallet_credit_used=$2,customer_payable=$3 WHERE id=$1",[ride.id,walletCreditUsed,customerPayable]);
          await walletClient.query(
            "INSERT INTO customer_wallet_ledger(customer_phone,amount,entry_type,ride_id,note) VALUES($1,$2,'ride_redemption',$3,$4)",
            [customerPhone,-walletCreditUsed,ride.id,"Referral wallet applied to Bike Taxi booking"]
          );
          await walletClient.query("COMMIT");
          ride = {...ride,wallet_credit_used:walletCreditUsed,customer_payable:customerPayable};
        } catch (walletError) {
          await walletClient.query("ROLLBACK").catch(()=>{});
          await pool.query("DELETE FROM rides WHERE id=$1",[ride.id]).catch(()=>{});
          throw walletError;
        } finally { walletClient.release(); }
      }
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
        wallet_credit_used: 0,
        customer_payable: calculatedFare,
        pickup_latitude: pickupLatitude,
        pickup_longitude: pickupLongitude,
        dropoff_latitude: dropoffLatitude,
        dropoff_longitude: dropoffLongitude,
        route_distance_km: routeDistanceKm,
        service_type: serviceType,
        ride_vehicle_type: ["ride","intercity"].includes(serviceType) ? rideVehicleType : "bike",
        intercity_trip_type: intercityTripType,
        intercity_return_date: intercityReturnDate,
        intercity_return_time: intercityReturnTime,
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

    res.status(201).json({ ...ride, fare: calculatedFare, one_way_fare: oneWayFare, fare_rate_per_km: fareRate, intercity_trip_type: intercityTripType, intercity_return_date: intercityReturnDate, intercity_return_time: intercityReturnTime, ride_vehicle_type: ["ride","intercity"].includes(serviceType) ? rideVehicleType : "bike", wallet_credit_used: walletCreditUsed, customer_payable: customerPayable, route_distance_km: routeDistanceKm, customer_access_token: customerAccessToken });
  } catch (error) {
    console.error(error);
    res.status(error.status || 500).json({
      error: error.message || "Could not create booking"
    });
  }
});


// =====================================
// CUSTOMER CANCEL BOOKING
// =====================================

app.post("/api/rides/:id/share", async (req,res)=>{
 const id=String(req.params.id||""), token=String(req.headers["x-booking-token"]||"");
 if(!/^\d+$/.test(id)||token.length<40||token.length>100)return res.status(403).json({error:"Booking access token जरूरी है।"});
 try{
  const tokenHash=crypto.createHash("sha256").update(token).digest("hex");
  const shareToken=crypto.randomBytes(32).toString("base64url");
  const shareHash=crypto.createHash("sha256").update(shareToken).digest("hex");
  if(pool){
   const q=await pool.query("UPDATE rides r SET share_token_hash=$3 WHERE r.id=$1 AND EXISTS(SELECT 1 FROM ride_customer_tokens t WHERE t.ride_id=r.id AND t.token_hash=$2) AND r.status IN ('accepted','started') RETURNING id",[id,tokenHash,shareHash]);
   if(!q.rowCount)return res.status(409).json({error:"Live sharing केवल Accepted या Started Ride पर उपलब्ध है।"});
  }else{
   const ride=memoryRides.find(x=>String(x.id)===id);
   if(!ride||!safeEqual(memoryRideTokens.get(id)||"",tokenHash)||!["accepted","started"].includes(ride.status))return res.status(409).json({error:"Live sharing केवल Accepted या Started Ride पर उपलब्ध है।"});
   ride.share_token_hash=shareHash;
  }
  const base=(req.headers.origin||("https://"+req.headers.host)).replace(/\/$/,"");
  return res.json({ok:true,url:base+"/?booking="+encodeURIComponent(id)+"&share="+encodeURIComponent(shareToken)});
 }catch(error){console.error("Ride share error:",error);return res.status(500).json({error:"Live Ride link नहीं बन पाया।"});}
});
app.post("/api/rides/:id/cancel", async (req, res) => {
  try {
    const id = req.params.id;
    const reason = String(req.body?.reason || "").trim().slice(0,120);
    const allowedReasons = ["गलत Pickup / Drop","बहुत देर तक Captain नहीं मिला","अब Ride की जरूरत नहीं","किराया अधिक लग रहा है","दूसरी वजह"];
    if (!allowedReasons.includes(reason)) return res.status(400).json({error:"कृपया Cancellation Reason चुनें।"});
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
         SET status='cancelled', offer_expires_at=NULL, cancellation_reason=$3
         WHERE id=$1
           AND status IN ('requested','accepted')
           AND EXISTS (
             SELECT 1 FROM ride_customer_tokens t
             WHERE t.ride_id=rides.id AND t.token_hash=$2
           )
         RETURNING id,status`,
        [id, suppliedHash, reason]
      );
      cancelled = result.rows[0];
    } else {
      const ride = memoryRides.find(r => String(r.id) === id);
      const storedHash = memoryRideTokens.get(id) || "";
      if (ride && safeEqual(storedHash, suppliedHash) &&
          ["requested","accepted"].includes(ride.status)) {
        ride.status = "cancelled";
        ride.offer_expires_at = null;
        ride.cancellation_reason = reason;
        cancelled = { id: ride.id, status: ride.status };
      }
    }
    if (!cancelled) {
      return res.status(409).json({
        error: "Booking Cancel नहीं हुई। Access Token गलत है या Ride अब Cancel नहीं हो सकती।"
      });
    }
   
    res.json({ ok: true, message: "Booking cancelled", reason, ride: cancelled });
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
    if (method === "upi" || method === "card") return res.status(400).json({ error: "Online payment के लिए Secure Checkout इस्तेमाल करें।" });
    if (accessToken.length < 40 || accessToken.length > 100) return res.status(403).json({ error: "Booking access token जरूरी है।" });
    const tokenHash = crypto.createHash("sha256").update(accessToken).digest("hex");
    if (pool && method === "cash") {
      const walletRide = await pool.query("SELECT wallet_credit_used FROM rides WHERE id=$1",[rideId]);
      if (Number(walletRide.rows[0]?.wallet_credit_used||0)>0) return res.status(400).json({error:"Wallet credit वाली Ride का शेष भुगतान UPI से करना होगा।"});
    }
    if (method === "upi") {
      const reference = String(req.body?.utr || "").trim();
      if (!/^[A-Za-z0-9-]{8,30}$/.test(reference)) return res.status(400).json({error:"UPI भुगतान का सही UTR / Transaction ID दर्ज करें।"});
      if (pool) {
        const client = await pool.connect();
        try {
          await client.query("BEGIN");
          // Serialize submissions sharing the same UTR so one bank transaction
          // cannot be attached to multiple bookings concurrently.
          await client.query("SELECT pg_advisory_xact_lock(hashtext($1))",[reference.toLowerCase()]);
          const duplicate = await client.query(
            "SELECT id FROM rides WHERE payment_method='upi' AND payment_status IN ('upi_verification_pending','paid') AND LOWER(BTRIM(payment_reference))=LOWER(BTRIM($1)) AND id<>$2 LIMIT 1",
            [reference,rideId]
          );
          if (duplicate.rowCount) {
            await client.query("ROLLBACK");
            return res.status(409).json({error:"यह UTR पहले किसी दूसरी Booking पर जमा हो चुका है। कृपया सही Transaction ID जाँचें।"});
          }
          const result = await client.query(`UPDATE rides r SET payment_method='upi',payment_status='upi_verification_pending',payment_reference=$3,payment_submitted_at=NOW(),payment_verified_at=NULL WHERE r.id=$1 AND r.status='completed' AND COALESCE(r.payment_status,'unpaid') IN ('unpaid','payment_due') AND r.payment_method IS NULL AND EXISTS (SELECT 1 FROM ride_customer_tokens t WHERE t.ride_id=r.id AND t.token_hash=$2) RETURNING id,payment_method,payment_status,payment_reference`,[rideId,tokenHash,reference]);
          if(!result.rowCount) {
            await client.query("ROLLBACK");
            return res.status(409).json({error:"Ride पूरी नहीं हुई, पहले payment दर्ज है या Booking Token गलत है।"});
          }
          await client.query("COMMIT");
          return res.json({ok:true,message:"UPI भुगतान की जानकारी Admin verification के लिए भेज दी गई है। भुगतान की पुष्टि होने तक Ride unpaid रहेगी।",payment:result.rows[0]});
        } catch (error) {
          await client.query("ROLLBACK").catch(()=>{});
          throw error;
        } finally {
          client.release();
        }
      }
      const ride=memoryRides.find(r=>String(r.id)===rideId),storedHash=memoryRideTokens.get(rideId)||"";
      if(!ride||ride.status!=="completed"||!safeEqual(storedHash,tokenHash)||ride.payment_method)return res.status(409).json({error:"Ride पूरी नहीं हुई या payment पहले दर्ज है।"});
      const duplicateMemoryRide=memoryRides.find(r=>String(r.id)!==rideId&&r.payment_method==="upi"&&["upi_verification_pending","paid"].includes(r.payment_status)&&String(r.payment_reference||"").trim().toLowerCase()===reference.toLowerCase());
      if(duplicateMemoryRide)return res.status(409).json({error:"यह UTR पहले किसी दूसरी Booking पर जमा हो चुका है। कृपया सही Transaction ID जाँचें।"});
      ride.payment_method="upi";ride.payment_status="upi_verification_pending";ride.payment_reference=reference;ride.payment_submitted_at=new Date().toISOString();
      return res.json({ok:true,message:"UPI भुगतान Admin verification के लिए भेज दिया गया है।"});
    }
    if (method !== "cash") return res.status(400).json({ error: "Card payment फिलहाल उपलब्ध नहीं है।" });
    if (pool) {
      const result = await pool.query(
        `UPDATE rides r
         SET payment_method='cash', payment_status='cash_collected_customer_confirmed'
         WHERE r.id=$1 AND r.status='completed'
           AND COALESCE(r.payment_status,'unpaid') IN ('unpaid','payment_due') AND r.payment_method IS NULL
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
    if (!["unpaid","payment_due",undefined].includes(ride.payment_status)) return res.status(409).json({error:"Payment method पहले से दर्ज है।"});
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
      `SELECT r.id,r.status,r.fare,r.customer_payable,r.wallet_credit_used,r.payment_method,r.payment_status,r.razorpay_order_id,r.razorpay_payment_id,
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
  let paymentOrderSaved = false;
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
        "UPDATE rides SET payment_method=$2,payment_status='pending' WHERE id=$1 AND status='completed' AND COALESCE(payment_status,'unpaid') IN ('unpaid','payment_due') AND payment_method IS NULL RETURNING id,fare,COALESCE(customer_payable,fare) AS customer_payable",
        [rideId, method]
      );
      if (!claim.rowCount) return res.status(409).json({ error: "Payment method पहले से चुना जा चुका है। Booking Refresh करें।" });
      claimedRide = { id: rideId, fare: claim.rows[0].fare, customer_payable: claim.rows[0].customer_payable };
      claimedInDatabase = true;
    } else {
      if (!["unpaid","payment_due",undefined].includes(ride.payment_status)) {
        return res.status(409).json({ error: "Payment method पहले से चुना जा चुका है। Booking Refresh करें।" });
      }
      if (ride.payment_method) return res.status(409).json({ error: "Payment method पहले से चुना जा चुका है। Booking Refresh करें।" });
      ride.payment_method = method;
      ride.payment_status = "pending";
      claimedRide = ride;
    }

    const amount = Math.round(Number(claimedRide.customer_payable ?? claimedRide.fare ?? 0) * 100);
    if (!Number.isSafeInteger(amount) || amount < 100) throw new Error("Ride का किराया सही नहीं है।");
    const order = await razorpayApi("/orders", "POST", {
      amount, currency: "INR", receipt: "ride_" + rideId,
      notes: { ride_id: rideId, payment_method_requested: method, platform: "Sirsa Ride" }
    }, credentials);

    if (pool) {
      const saved = await pool.query(
        "UPDATE rides SET razorpay_order_id=$2 WHERE id=$1 AND payment_status='pending' AND payment_method=$3 AND razorpay_order_id IS NULL RETURNING id",
        [rideId, order.id, method]
      );
      if (!saved.rowCount) throw Object.assign(new Error("Payment state बदल गई है। Booking Refresh करें।"), { status: 409 });
      paymentOrderSaved = true;
    } else {
      claimedRide.razorpay_order_id = order.id;
      paymentOrderSaved = true;
    }

    res.json({ ok: true, key_id: credentials.keyId, order_id: order.id, amount: order.amount, currency: order.currency, name: "Sirsa Ride", description: "Ride #" + rideId + " payment" });
  } catch (error) {
    // Release a reservation whenever no usable order ID was persisted.
    // An order that was created upstream but never saved cannot be paid by the customer.
    try {
      if (claimedInDatabase && !paymentOrderSaved) {
        await pool.query("UPDATE rides SET payment_method=NULL,payment_status='payment_due' WHERE id=$1 AND payment_status='pending' AND payment_method=$2 AND razorpay_order_id IS NULL", [String(req.params.id), method]);
      } else if (claimedRide && !paymentOrderSaved) {
        claimedRide.payment_method = null;
        claimedRide.payment_status = "payment_due";
      }
    } catch (releaseError) {
      console.error("Payment reservation release error:", releaseError.message);
    }
    console.error("Razorpay order error:", error.message);
    res.status(error.status || 500).json({ error: error.message || "Payment order नहीं बन पाया।" });
  }
});

// Razorpay server-to-server confirmation. Never trust a customer screenshot or UTR.
app.post("/api/payments/razorpay/webhook", async (req, res) => {
  try {
    const secret = String(process.env.RAZORPAY_WEBHOOK_SECRET || "").trim();
    if (!secret) return res.status(503).json({ error: "Payment webhook अभी configure नहीं है।" });
    const supplied = String(req.headers["x-razorpay-signature"] || "");
    const expected = crypto.createHmac("sha256", secret).update(req.rawBody || Buffer.alloc(0)).digest("hex");
    if (!supplied || !safeEqual(expected, supplied)) return res.status(400).json({ error: "Invalid webhook signature" });

    const event = req.body?.event;
    if (event !== "payment.captured") return res.json({ ok: true, ignored: true });
    const payment = req.body?.payload?.payment?.entity;
    const orderId = String(payment?.order_id || "");
    const paymentId = String(payment?.id || "");
    const rideId = String(payment?.notes?.ride_id || "");
    if (!orderId || !paymentId) return res.status(400).json({ error: "Payment event incomplete" });

    if (pool) {
      const client = await pool.connect();
      let settledRideId = null;
      try {
        await client.query("BEGIN");
        const rideResult = await client.query(
          "SELECT id, fare, COALESCE(customer_payable,fare) AS customer_payable, payment_status, razorpay_payment_id FROM rides WHERE razorpay_order_id=$1 FOR UPDATE",
          [orderId]
        );
        const ride = rideResult.rows[0];
        if (!ride || (rideId && String(ride.id) !== rideId)) {
          await client.query("ROLLBACK");
          return res.status(404).json({ error: "Booking for payment order not found" });
        }
        const expectedAmount = Math.round(Number(ride.customer_payable ?? ride.fare ?? 0) * 100);
        if (Number(payment.amount) !== expectedAmount || payment.currency !== "INR" || payment.status !== "captured") {
          await client.query("ROLLBACK");
          return res.status(400).json({ error: "Captured payment amount or currency mismatch" });
        }
        if (ride.payment_status === "paid" && ride.razorpay_payment_id === paymentId) {
          await client.query("COMMIT");
          return res.json({ ok: true, already_processed: true });
        }
        const updated = await client.query(
          "UPDATE rides SET payment_status='paid',payment_method='upi',razorpay_payment_id=$2,payment_verified_at=NOW() WHERE id=$1 AND razorpay_order_id=$3 AND payment_status='pending' AND payment_method IN ('upi','card') RETURNING id",
          [ride.id, paymentId, orderId]
        );
        if (!updated.rowCount) {
          await client.query("ROLLBACK");
          return res.status(409).json({ error: "Booking payment state mismatch" });
        }
        settledRideId = String(ride.id);
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        throw error;
      } finally {
        client.release();
      }
      await awardReferralForRide(settledRideId).catch(error => console.error("Referral reward after webhook failed:", error));
      return res.json({ ok: true, payment_status: "paid" });
    }

    const ride = memoryRides.find(item => String(item.razorpay_order_id || "") === orderId);
    if (!ride || (rideId && String(ride.id) !== rideId)) return res.status(404).json({ error: "Booking for payment order not found" });
    const expectedAmount = Math.round(Number(ride.customer_payable ?? ride.fare ?? 0) * 100);
    if (Number(payment.amount) !== expectedAmount || payment.currency !== "INR" || payment.status !== "captured") return res.status(400).json({ error: "Captured payment amount or currency mismatch" });
    if (ride.payment_status === "paid" && ride.razorpay_payment_id === paymentId) return res.json({ ok: true, already_processed: true });
    if (ride.payment_status !== "pending") return res.status(409).json({ error: "Booking payment state mismatch" });
    ride.payment_status = "paid";
    ride.payment_method = "upi";
    ride.razorpay_payment_id = paymentId;
    ride.payment_verified_at = new Date().toISOString();
    return res.json({ ok: true, payment_status: "paid" });
  } catch (error) {
    console.error("Razorpay webhook processing error:", error.message);
    return res.status(500).json({ error: "Webhook processing failed" });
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
    if (payment.order_id !== orderId || Number(payment.amount) !== Math.round(Number(ride.customer_payable ?? ride.fare ?? 0) * 100) || payment.currency !== "INR") return res.status(400).json({ error: "Payment amount, currency या Order ID मेल नहीं खाती।" });
    if (payment.status === "authorized") {
      payment = await razorpayApi("/payments/" + encodeURIComponent(paymentId) + "/capture", "POST", { amount: payment.amount, currency: payment.currency || "INR" }, credentials);
    }
    if (payment.status !== "captured") return res.status(409).json({ error: "Payment capture pending है। Razorpay status: " + payment.status });
    if (pool) {
      const updated = await pool.query(
        "UPDATE rides SET payment_status='paid',razorpay_payment_id=$2,payment_verified_at=NOW() WHERE id=$1 AND razorpay_order_id=$3 AND payment_status='pending' RETURNING id",
        [rideId, paymentId, orderId]
      );
      if (!updated.rowCount) {
        const current = await pool.query("SELECT payment_status,razorpay_payment_id,razorpay_order_id FROM rides WHERE id=$1", [rideId]);
        if (current.rows[0]?.payment_status !== "paid" || current.rows[0]?.razorpay_payment_id !== paymentId || current.rows[0]?.razorpay_order_id !== orderId) {
          return res.status(409).json({ error: "इस Booking पर दूसरी Payment पहले ही verify हो चुकी है या Payment status update नहीं हो पाया।" });
        }
      }
    } else { ride.payment_status = "paid"; ride.razorpay_payment_id = paymentId; }
    await awardReferralForRide(rideId).catch(error => console.error("Referral reward after checkout verification failed:", error));
    res.json({ ok: true, message: "Razorpay payment verify और capture हो गई।", payment_status: "paid" });
  } catch (error) {
    console.error("Razorpay verification error:", error.message);
    res.status(error.status || 500).json({ error: error.message || "Payment verification असफल।" });
  }
});

// =====================================
// CUSTOMER RIDE TRACKING
// =====================================

// Customer feedback: only the customer holding the booking token can rate a completed ride.
app.post("/api/rides/:id/rating", async (req, res) => {
  try {
    const rideId = String(req.params.id || "");
    const rating = Number(req.body?.rating);
    const feedback = String(req.body?.feedback || "").trim().slice(0, 500);
    const token = String(req.headers["x-booking-token"] || "");
    if (!/^\d+$/.test(rideId)) return res.status(400).json({ error: "Invalid Booking ID" });
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) return res.status(400).json({ error: "1 से 5 Star Rating चुनें।" });
    if (!token) return res.status(403).json({ error: "Booking access token required" });
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    if (pool) {
      const result = await pool.query(
        `SELECT r.status, t.token_hash FROM rides r
         LEFT JOIN ride_customer_tokens t ON t.ride_id=r.id WHERE r.id=$1`, [rideId]
      );
      const ride = result.rows[0];
      if (!ride || ride.status !== "completed") return res.status(409).json({ error: "Ride पूरी होने के बाद ही Rating दे सकते हैं।" });
      if (!ride.token_hash || !safeEqual(ride.token_hash, tokenHash)) return res.status(403).json({ error: "Booking token सही नहीं है।" });
      await pool.query(
        `INSERT INTO ride_ratings (ride_id,rating,feedback) VALUES ($1,$2,$3)
         ON CONFLICT (ride_id) DO UPDATE SET rating=EXCLUDED.rating, feedback=EXCLUDED.feedback, updated_at=NOW()`,
        [rideId, rating, feedback || null]
      );
    } else {
      const ride = memoryRides.find(r => String(r.id) === rideId);
      const storedHash = memoryRideTokens.get(rideId) || "";
      if (!ride || ride.status !== "completed") return res.status(409).json({ error: "Ride पूरी होने के बाद ही Rating दे सकते हैं।" });
      if (!storedHash || !safeEqual(storedHash, tokenHash)) return res.status(403).json({ error: "Booking token सही नहीं है।" });
      memoryRideRatings.set(rideId, { rating, feedback, updated_at: new Date().toISOString() });
    }
    return res.json({ success: true, message: "धन्यवाद! आपका Feedback Sirsa Ride को मिल गया।" });
  } catch (error) {
    console.error("Ride rating error:", error);
    return res.status(500).json({ error: "Rating save नहीं हो सकी।" });
  }
});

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
    const shareToken = String(req.headers["x-ride-share-token"] || "");
    const suppliedHash = accessToken ? crypto.createHash("sha256").update(accessToken).digest("hex") : "";
    const suppliedShareHash = shareToken ? crypto.createHash("sha256").update(shareToken).digest("hex") : "";
    let ride;
    let storedTokenHash = "";
    let storedShareHash = "";

    if (pool) {
      const result = await pool.query(
        `SELECT
           r.id,
           r.pickup,
           r.dropoff,
           r.driver_id,
           r.driver_name,
           d.phone AS driver_phone,
           d.vehicle_type AS driver_vehicle_type,
           d.vehicle_number AS driver_vehicle_number,
           r.dropoff_latitude,
           r.dropoff_longitude,
           r.status,
           r.fare,
           r.payment_method,
           r.payment_status,
           r.payment_reference,
           r.payment_verified_at,
           r.payment_submitted_at,
           r.cancellation_reason,
           r.pickup_latitude,
           r.pickup_longitude,
           r.driver_latitude,
           r.driver_longitude,
           r.driver_location_updated_at,
           r.created_at,
           t.token_hash AS customer_token_hash,
           r.share_token_hash
         FROM rides r
         LEFT JOIN drivers d ON d.id=r.driver_id
         LEFT JOIN ride_customer_tokens t ON t.ride_id=r.id
         WHERE r.id=$1`,
        [rideId]
      );

      ride = result.rows[0];
      storedTokenHash = ride?.customer_token_hash || "";
      storedShareHash = ride?.share_token_hash || "";
      if (ride) { delete ride.customer_token_hash; delete ride.share_token_hash; }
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
          driver_vehicle_type: found.driver_id
            ? (memoryDrivers.find(d => String(d.id) === String(found.driver_id))?.vehicle_type || null)
            : null,
          driver_vehicle_number: found.driver_id
            ? (memoryDrivers.find(d => String(d.id) === String(found.driver_id))?.vehicle_number || null)
            : null,
          dropoff_latitude: found.dropoff_latitude ?? null,
          dropoff_longitude: found.dropoff_longitude ?? null,
          status: found.status,
          fare: found.fare,
          payment_method: found.payment_method ?? null,
          payment_status: found.payment_status ?? "unpaid",
          payment_reference: found.payment_reference ?? null,
          payment_verified_at: found.payment_verified_at ?? null,
          payment_submitted_at: found.payment_submitted_at ?? null,
          cancellation_reason: found.cancellation_reason ?? null,
          pickup_latitude: found.pickup_latitude ?? null,
          pickup_longitude: found.pickup_longitude ?? null,
          driver_latitude: found.driver_latitude ?? null,
          driver_longitude: found.driver_longitude ?? null,
          driver_location_updated_at:
            found.driver_location_updated_at ?? null
        };
        storedTokenHash = memoryRideTokens.get(rideId) || "";
        storedShareHash = found.share_token_hash || "";
      }
    }

    if (!ride) {
      return res.status(404).json({
        error: "Booking not found"
      });
    }

    // New bookings require their private access token; older bookings remain trackable.
    if (
  !((storedTokenHash && suppliedHash && safeEqual(storedTokenHash, suppliedHash)) ||
     (storedShareHash && suppliedShareHash && safeEqual(storedShareHash, suppliedShareHash)))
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
