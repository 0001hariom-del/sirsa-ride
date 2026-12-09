"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { distanceKm, selectNearestEligibleDriver } = require("../dispatch-utils");

const now = Date.parse("2026-12-08T12:00:00.000Z");
const base = {
  status: "active",
  kyc_status: "approved",
  is_online: true,
  vehicle_type: "Bike",
  location_updated_at: new Date(now - 10000).toISOString()
};
const driver = (id, latitude, longitude, extra = {}) => ({
  ...base, id, name: "Captain " + id, latitude, longitude, ...extra
});

test("distanceKm returns zero for identical coordinates and known city distance", () => {
  assert.equal(distanceKm(29.534, 75.03, 29.534, 75.03), 0);
  const distance = distanceKm(29.534, 75.03, 29.969, 76.878);
  assert.ok(distance > 180 && distance < 190);
});

test("selects the nearest eligible active approved online bike captain", () => {
  const selected = selectNearestEligibleDriver({
    pickupLatitude: 29.534,
    pickupLongitude: 75.03,
    candidates: [driver(2, 29.55, 75.04), driver(1, 29.535, 75.031)],
    nowMs: now
  });
  assert.equal(selected.id, 1);
  assert.ok(selected.distance < 1);
});

test("excludes busy and previously attempted captains", () => {
  const selected = selectNearestEligibleDriver({
    pickupLatitude: 29.534,
    pickupLongitude: 75.03,
    candidates: [driver(1, 29.535, 75.031), driver(2, 29.54, 75.04), driver(3, 29.55, 75.05)],
    busyDriverIds: [1],
    attemptedDriverIds: [2],
    nowMs: now
  });
  assert.equal(selected.id, 3);
});

test("rejects stale, future, offline, unapproved, inactive and non-bike captains", () => {
  const candidates = [
    driver(1, 29.535, 75.031, { location_updated_at: new Date(now - 90001).toISOString() }),
    driver(2, 29.535, 75.031, { location_updated_at: new Date(now + 1000).toISOString() }),
    driver(3, 29.535, 75.031, { is_online: false }),
    driver(4, 29.535, 75.031, { kyc_status: "pending" }),
    driver(5, 29.535, 75.031, { status: "inactive" }),
    driver(6, 29.535, 75.031, { vehicle_type: "Car" }),
    driver(7, null, null)
  ];
  assert.equal(selectNearestEligibleDriver({
    pickupLatitude: 29.534, pickupLongitude: 75.03, candidates, nowMs: now
  }), null);
});

test("enforces the 25 km radius and rejects invalid pickup coordinates", () => {
  assert.equal(selectNearestEligibleDriver({
    pickupLatitude: 29.534, pickupLongitude: 75.03,
    candidates: [driver(1, 30.2, 75.03)], nowMs: now
  }), null);
  assert.equal(selectNearestEligibleDriver({
    pickupLatitude: 100, pickupLongitude: 75.03,
    candidates: [driver(1, 29.535, 75.031)], nowMs: now
  }), null);
});

test("breaks equal-distance ties deterministically by captain ID", () => {
  const selected = selectNearestEligibleDriver({
    pickupLatitude: 29.534, pickupLongitude: 75.03,
    candidates: [driver(9, 29.535, 75.031), driver(2, 29.535, 75.031)],
    nowMs: now
  });
  assert.equal(selected.id, 2);
});

test("Auto booking selects only the nearest eligible Auto captain", () => {
  const selected = selectNearestEligibleDriver({
    pickupLatitude: 29.534,
    pickupLongitude: 75.03,
    requiredVehicleType: "auto",
    candidates: [
      driver(1, 29.535, 75.031, { vehicle_type: "Bike" }),
      driver(2, 29.54, 75.04, { vehicle_type: "Auto" }),
      driver(3, 29.55, 75.05, { vehicle_type: "Auto" })
    ],
    nowMs: now
  });
  assert.equal(selected.id, 2);
  assert.equal(selected.vehicle_type, "Auto");
});
