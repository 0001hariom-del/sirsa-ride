"use strict";

function distanceKm(aLat, aLng, bLat, bLng) {
  const rad = value => value * Math.PI / 180;
  const dLat = rad(bLat - aLat);
  const dLng = rad(bLng - aLng);
  const x = Math.sin(dLat / 2) ** 2 +
    Math.cos(rad(aLat)) * Math.cos(rad(bLat)) * Math.sin(dLng / 2) ** 2;
  return 6371 * 2 * Math.atan2(Math.sqrt(x), Math.sqrt(1 - x));
}

function selectNearestEligibleDriver({
  pickupLatitude,
  pickupLongitude,
  candidates,
  busyDriverIds = [],
  attemptedDriverIds = [],
  requiredVehicleType = "bike",
  maxDistanceKm = 25,
  locationMaxAgeMs = 90000,
  nowMs = Date.now()
}) {
  const lat = Number(pickupLatitude);
  const lng = Number(pickupLongitude);
  if (!Number.isFinite(lat) || lat < -90 || lat > 90 ||
      !Number.isFinite(lng) || lng < -180 || lng > 180) return null;

  const busy = new Set(busyDriverIds.map(String));
  const attempted = new Set(attemptedDriverIds.map(String));
  return candidates
    .filter(driver => {
      if (driver.latitude == null || driver.longitude == null) return false;
      const driverLat = Number(driver.latitude);
      const driverLng = Number(driver.longitude);
      const updatedAt = new Date(driver.location_updated_at || 0).getTime();
      const age = nowMs - updatedAt;
      return driver.status === "active" &&
        driver.kyc_status === "approved" &&
        driver.is_online === true &&
        String(driver.vehicle_type || "").toLowerCase() === String(requiredVehicleType || "bike").toLowerCase() &&
        Number.isFinite(driverLat) && driverLat >= -90 && driverLat <= 90 &&
        Number.isFinite(driverLng) && driverLng >= -180 && driverLng <= 180 &&
        Number.isFinite(age) && age >= 0 && age <= locationMaxAgeMs &&
        !busy.has(String(driver.id)) &&
        !attempted.has(String(driver.id));
    })
    .map(driver => ({
      ...driver,
      distance: distanceKm(lat, lng, Number(driver.latitude), Number(driver.longitude))
    }))
    .filter(driver => Number.isFinite(driver.distance) && driver.distance <= maxDistanceKm)
    .sort((a, b) => a.distance - b.distance || String(a.id).localeCompare(String(b.id)))[0] || null;
}

module.exports = { distanceKm, selectNearestEligibleDriver };
