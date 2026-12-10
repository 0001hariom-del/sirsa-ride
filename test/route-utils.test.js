"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { dedupeRoutes } = require("../route-utils");

const route = distance_m => ({ distance_m });

test("keeps a single valid route", () => {
  assert.deepEqual(dedupeRoutes([route(1200)]), [route(1200)]);
});

test("keeps distinct route distances", () => {
  assert.deepEqual(dedupeRoutes([route(1200), route(2400)]), [route(1200), route(2400)]);
});

test("removes near-identical routes and keeps the first", () => {
  assert.deepEqual(dedupeRoutes([route(1200), route(1218), route(1800)]), [route(1200), route(1800)]);
});

test("ignores invalid route distances", () => {
  assert.deepEqual(dedupeRoutes([route(0), route(NaN), route(950)]), [route(950)]);
});
