"use strict";

// Keep the first route for each distance cluster. A single valid route must
// remain selectable; routes within tolerance metres are treated as duplicates.
function dedupeRoutes(routes, toleranceMeters = 25) {
  const items = Array.isArray(routes) ? routes : [];
  const tolerance = Number.isFinite(Number(toleranceMeters)) && Number(toleranceMeters) >= 0
    ? Number(toleranceMeters)
    : 25;
  return items.filter((route, index) => {
    const distance = Number(route?.distance_m);
    if (!Number.isFinite(distance) || distance <= 0) return false;
    return items.findIndex(other => {
      const otherDistance = Number(other?.distance_m);
      return Number.isFinite(otherDistance) && otherDistance > 0 &&
        Math.abs(otherDistance - distance) <= tolerance;
    }) === index;
  });
}

module.exports = { dedupeRoutes };
