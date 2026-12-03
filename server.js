
require("dotenv").config();

const express = require("express");
const http = require("http");
const crypto = require("crypto");
const { Server } = require("socket.io");
const { Pool } = require("pg");
const path = require("path");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: "*" }
});

const port = process.env.PORT || 3000;

app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));
app.use(express.static(path.join(__dirname, "public")));

const ADMIN_COOKIE = "sirsa_admin_session";
const SESSION_MS = 8 * 60 * 60 * 1000;

const sessionSecret =
  process.env.ADMIN_SESSION_SECRET || process.env.ADMIN_PASSWORD;

let pool = null;
let memoryRides = [];

const loginAttempts = new Map();

// PostgreSQL connection
if (process.env.DATABASE_URL) {
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DB_SSL === "true"
      ? { rejectUnauthorized: false }
      : undefined
  });
}

// Secure string comparison
function safeEqual(a, b) {
  const x = Buffer.from(String(a || ""));
  const y = Buffer.from(String(b || ""));

  if (x.length !== y.length) {
    crypto.timingSafeEqual(
      Buffer.alloc(32),
      Buffer.alloc(32)
    );
    return false;
  }

  return crypto.timingSafeEqual(x, y);
}

// Session signature
function sign(value) {
  return crypto
    .createHmac("sha256", sessionSecret || "missing-secret")
    .update(value)
    .digest("base64url");
}

// Create admin session
function makeSession() {
  const payload = Buffer.from(JSON.stringify({
    role: "admin",
    exp: Date.now() + SESSION_MS
  })).toString("base64url");

  return payload + "." + sign(payload);
}

// Read cookie
function readCookie(req, name) {
  const cookies = (req.headers.cookie || "").split(";");

  const item = cookies.find(c =>
    c.trim().startsWith(name + "=")
  );

  return item
    ? decodeURIComponent(
        item.trim().slice(name.length + 1)
      )
    : "";
}

// Admin authentication
function requireAdmin(req, res, next) {
  if (!process.env.ADMIN_PASSWORD || !sessionSecret) {
    return res.status(503).json({
      error: "Admin login is not configured"
    });
  }

  try {
    const token = readCookie(req, ADMIN_COOKIE);
    const parts = token.split(".");

    if (parts.length !== 2) {
      throw new Error("Invalid session");
    }

    const [payload, signature] = parts;

    if (!safeEqual(signature, sign(payload))) {
      throw new Error("Invalid signature");
    }

    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString()
    );

    if (
      data.role !== "admin" ||
      !data.exp ||
      data.exp < Date.now()
    ) {
      throw new Error("Session expired");
    }

    next();
  } catch {
    return res.status(401).json({
      error: "Admin login required"
    });
  }
}

// Set admin cookie
function setAdminCookie(res, token) {
  res.setHeader(
    "Set-Cookie",
    `${ADMIN_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Strict; Secure; Max-Age=${SESSION_MS / 1000}`
  );
}

// Clear admin cookie
function clearAdminCookie(res) {
  res.setHeader(
    "Set-Cookie",
    `${ADMIN_COOKIE}=; HttpOnly; Path=/; SameSite=Strict; Secure; Max-Age=0`
  );
}

// Login rate limit
function checkLoginLimit(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);

  if (!entry || now - entry.started > 15 * 60 * 1000) {
    loginAttempts.set(ip, {
      started: now,
      count: 1
    });
    return true;
  }

  entry.count++;
  return entry.count <= 10;
}

// Initialize database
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
}

// Get all rides
async function allRides() {
  if (pool) {
    const result = await pool.query(
      "SELECT * FROM rides ORDER BY created_at DESC LIMIT 100"
    );

    return result.rows;
  }

  return memoryRides;
}

// Get one ride
async function getRide(id) {
  if (pool) {
    const result = await pool.query(
      "SELECT * FROM rides WHERE id=$1",
      [id]
    );

    return result.rows[0];
  }

  return memoryRides.find(
    ride => String(ride.id) === String(id)
  );
}

// Update ride
async function updateRide(id, status, driverName) {
  const allowed = [
    "accepted",
    "started",
    "completed",
    "cancelled"
  ];

  if (!allowed.includes(status)) {
    throw new Error("Invalid ride status");
  }

  if (pool) {
    const result = await pool.query(
      `UPDATE rides
       SET status=$2,
           driver_name=COALESCE($3, driver_name)
       WHERE id=$1
       RETURNING *`,
      [id, status, driverName || null]
    );

    return result.rows[0];
  }

  const ride = await getRide(id);

  if (!ride) return null;

  ride.status = status;

  if (driverName) {
    ride.driver_name = driverName;
  }

  return ride;
}

// ADMIN LOGIN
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

  const password = String(
    (req.body || {}).password || ""
  );

  if (!safeEqual(password, process.env.ADMIN_PASSWORD)) {
    return res.status(401).json({
      error: "Incorrect password"
    });
  }

  loginAttempts.delete(ip);

  setAdminCookie(res, makeSession());

  res.json({
    ok: true,
    message: "Admin login successful"
  });
});

// CHECK ADMIN SESSION
app.get("/api/admin/me", requireAdmin, (_req, res) => {
  res.json({
    ok: true,
    role: "admin"
  });
});

// ADMIN LOGOUT
app.post("/api/admin/logout", requireAdmin, (_req, res) => {
  clearAdminCookie(res);

  res.json({
    ok: true
  });
});

// ADMIN RIDE LIST
app.get("/api/admin/rides", requireAdmin, async (_req, res) => {
  try {
    res.json(await allRides());
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: "Could not load rides"
    });
  }
});

// ADMIN DASHBOARD SUMMARY
app.get("/api/admin/summary", requireAdmin, async (_req, res) => {
  try {
    if (pool) {
      const result = await pool.query(`
        SELECT
          COUNT(*)::int AS total,
          COUNT(*) FILTER (
            WHERE status='requested'
          )::int AS requested,
          COUNT(*) FILTER (
            WHERE status='accepted'
          )::int AS accepted,
          COUNT(*) FILTER (
            WHERE status='started'
          )::int AS started,
          COUNT(*) FILTER (
            WHERE status='completed'
          )::int AS completed,
          COUNT(*) FILTER (
            WHERE status='cancelled'
          )::int AS cancelled,
          COALESCE(
            SUM(fare) FILTER (
              WHERE status='completed'
            ), 0
          )::int AS earnings
        FROM rides
      `);

      return res.json(result.rows[0]);
    }

    const result = {
      total: memoryRides.length,
      requested: 0,
      accepted: 0,
      started: 0,
      completed: 0,
      cancelled: 0,
      earnings: 0
    };

    for (const ride of memoryRides) {
      if (
        Object.prototype.hasOwnProperty.call(
          result,
          ride.status
        )
      ) {
        result[ride.status]++;
      }

      if (ride.status === "completed") {
        result.earnings += Number(ride.fare || 0);
      }
    }

    res.json(result);
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: "Could not load dashboard summary"
    });
  }
});

// HEALTH CHECK
app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    database: pool
      ? "postgres-configured"
      : "demo-memory-mode"
  });
});

// GET RIDES
app.get("/api/rides", async (_req, res) => {
  try {
    res.json(await allRides());
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: "Could not load rides"
    });
  }
});

// CREATE RIDE
app.post("/api/rides", async (req, res) => {
  try {
    const {
      customer_name,
      pickup,
      dropoff
    } = req.body || {};

    if (!customer_name || !pickup || !dropoff) {
      return res.status(400).json({
        error: "Name, pickup and drop-off are required"
      });
    }

    let ride;

    if (pool) {
      const result = await pool.query(
        `INSERT INTO rides
         (customer_name, pickup, dropoff, fare)
         VALUES($1, $2, $3, 99)
         RETURNING *`,
        [customer_name, pickup, dropoff]
      );

      ride = result.rows[0];
    } else {
      ride = {
        id: Date.now(),
        customer_name,
        pickup,
        dropoff,
        driver_name: null,
        status: "requested",
        fare: 99,
        created_at: new Date().toISOString()
      };

      memoryRides.unshift(ride);
    }

    io.emit("rides:update", await allRides());

    res.status(201).json(ride);
  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: "Could not create booking"
    });
  }
});

// UPDATE RIDE
app.patch("/api/rides/:id", async (req, res) => {
  try {
    const {
      status,
      driver_name
    } = req.body || {};

    const ride = await updateRide(
      req.params.id,
      status,
      driver_name
    );

    if (!ride) {
      return res.status(404).json({
        error: "Ride not found"
      });
    }

    io.emit("rides:update", await allRides());

    res.json(ride);
  } catch (error) {
    res.status(400).json({
      error: error.message
    });
  }
});

// ADMIN DASHBOARD PAGE
app.get("/admin", (_req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "admin.html")
  );
});

// MAIN APP PAGE
app.get("*", (_req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "index.html")
  );
});

// START SERVER
initDb()
  .then(() => {
    server.listen(port, () => {
      console.log(`Sirsa Ride running on ${port}`);
    });
  })
  .catch(error => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
