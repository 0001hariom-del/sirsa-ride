require("dotenv").config();
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const { Pool } = require("pg");
const path = require("path");

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });
const port = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

let pool = null;
let memoryRides = [];
if (process.env.DATABASE_URL) {
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DB_SSL === "true" ? { rejectUnauthorized: false } : undefined
  });
}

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
async function allRides() {
  if (pool) return (await pool.query("SELECT * FROM rides ORDER BY created_at DESC LIMIT 100")).rows;
  return memoryRides;
}
async function getRide(id) {
  if (pool) return (await pool.query("SELECT * FROM rides WHERE id=$1", [id])).rows[0];
  return memoryRides.find(r => String(r.id) === String(id));
}
async function updateRide(id, status, driverName) {
  const allowed = ["accepted", "started", "completed", "cancelled"];
  if (!allowed.includes(status)) throw new Error("Invalid ride status");
  if (pool) {
    const result = await pool.query(
      "UPDATE rides SET status=$2, driver_name=COALESCE($3, driver_name) WHERE id=$1 RETURNING *",
      [id, status, driverName || null]
    );
    return result.rows[0];
  }
  const ride = await getRide(id);
  if (!ride) return null;
  ride.status = status;
  if (driverName) ride.driver_name = driverName;
  return ride;
}

app.get("/api/health", async (_req, res) => {
  res.json({ ok: true, database: pool ? "postgres-configured" : "demo-memory-mode" });
});
app.get("/api/rides", async (_req, res) => {
  try { res.json(await allRides()); }
  catch (e) { res.status(500).json({ error: e.message }); }
});
app.post("/api/rides", async (req, res) => {
  try {
    const { customer_name, pickup, dropoff } = req.body || {};
    if (!customer_name || !pickup || !dropoff) return res.status(400).json({ error: "Name, pickup and drop-off are required" });
    let ride;
    if (pool) {
      ride = (await pool.query(
        "INSERT INTO rides(customer_name,pickup,dropoff,fare) VALUES($1,$2,$3,99) RETURNING *",
        [customer_name, pickup, dropoff]
      )).rows[0];
    } else {
      ride = { id: Date.now(), customer_name, pickup, dropoff, driver_name: null, status: "requested", fare: 99, created_at: new Date().toISOString() };
      memoryRides.unshift(ride);
    }
    io.emit("rides:update", await allRides());
    res.status(201).json(ride);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.patch("/api/rides/:id", async (req, res) => {
  try {
    const { status, driver_name } = req.body || {};
    const ride = await updateRide(req.params.id, status, driver_name);
    if (!ride) return res.status(404).json({ error: "Ride not found" });
    io.emit("rides:update", await allRides());
    res.json(ride);
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

initDb().then(() => server.listen(port, () => console.log(`Sirsa Ride running on ${port}`)))
  .catch(err => { console.error("Database initialization failed:", err); process.exit(1); });
