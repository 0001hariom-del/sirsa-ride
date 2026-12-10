# Sirsa Ride — Feature Audit & Delivery Plan

Audit target: `approved-screen-implementation`
Audit date: 2026-12-10
Scope: customer app, captain app, admin, dispatch, safety/support, payments and platform operations.
This is an implementation backlog, not a claim that every listed feature is already live.

## Existing capabilities verified in source

| Area | Existing implementation |
|---|---|
| Customer booking | Bike ride and parcel flows, pickup/drop map selection, current location, voice input, customer booking history/tracking |
| Customer identity | Name/mobile capture; Firebase ID-token verification can be enforced with `CUSTOMER_OTP_REQUIRED=true`. OTP is not currently enforced by default. |
| Captain account | PIN login, profile, online/offline, GPS location updates, KYC document submission and admin KYC approval |
| Dispatch | Nearby online/active/KYC-approved Bike captain selection, location freshness check, 25 km candidate radius, 30-second offer expiry, reject/reassign flow |
| Ride lifecycle | Captain ride list, accept/start/complete/cancel status flow; ride and driver GPS data |
| Earnings | Captain earnings summary, 85% captain / 15% platform calculation, UPI withdrawal requests and admin withdrawal processing |
| Parcel | Package category/weight, receiver details, extra delivery stops and delivery instructions |
| Admin | Dashboard summary, ride list, captain performance, captain management, KYC review, app settings, support tickets and withdrawals |
| Support | Ride-linked support tickets with open/in-progress/resolved status and admin note |
| Push | Web Push subscription endpoints and service worker for customer/captain notifications; actual end-to-end device delivery still requires testing |
| Payment | Payment status fields and Razorpay order/verification routes exist; real credentials/provider configuration and end-to-end payment need verification |

## Gaps against the requested full platform architecture

### P0 — Safety, correctness and launch readiness
- Enforce verified customer OTP by default before booking; provide a working OTP provider and rate limits.
- Confirm server-side ride state transitions, authorization and duplicate-request/idempotency protection.
- Enforce fresh captain GPS and the agreed destination geofence before ride completion.
- SOS workflow, trusted contacts, trip-share link, safety incident/accident reports and route/long-stop alerts.
- Test push delivery on real Android devices; validate service-worker lifecycle and permission UX.
- Verify payment provider configuration, webhook/signature validation, refund and reconciliation paths.
- Audit privacy: hide customer phone from captain ride history; restrict KYC documents and location data to authorized roles.

### P1 — Core customer experience
- Customer profile editing, email/language preferences, account deletion and session/device management.
- Saved Home/Work/favourite/recent locations.
- Schedule ride, return/round trip, book for another person and passenger multi-stop support.
- Fare estimate breakdown, coupons/promos, transparent cancellation/waiting/toll policies.
- Payment method selection, receipts/invoices, failed-payment retry and refund tracking.
- Ratings/reviews, fare dispute, lost-item reporting, rebooking and notification preferences.

### P1 — Captain experience
- Better request card with countdown, pickup distance, estimated earning and clear accept/reject.
- Navigation handoff, reached-pickup action, customer OTP start, destination guidance and waiting-time handling.
- Captain rating, acceptance/cancellation metrics, weekly/monthly statements and ride-wise settlement ledger.
- Incentives/campaigns, captain referral, document expiry alerts and re-KYC.
- Safety tools, support history, customer reporting and account suspension explanation.

### P1 — Admin operations
- Live city map and live captain/ride filters.
- Customer management and verified customer support lookup.
- Full KYC document viewer, expiry tracking and audit trail of approvals/rejections.
- Pricing/coupon/surge/service-area configuration with effective dates and change history.
- Financial reconciliation: gross fares, captain share, platform commission, cash/UPI collection, refunds and payouts.
- Dispute, lost-item, SOS and incident management queues.
- Role-based admin accounts, audit logs, exportable reports and configurable alerts.

### P2 — Growth and scale
- Loyalty/membership, promo campaigns, referral analytics.
- Scheduled dispatch and capacity planning.
- Fraud/risk signals, device/session monitoring and anomaly alerts.
- Operational analytics, cohort/retention reports and service-area demand heatmaps.
- Localization and accessibility improvements.

## Delivery sequence

1. P0 security/safety and ride-lifecycle correctness.
2. P1 customer booking, profile, payments and post-ride experience.
3. P1 captain workflow, earnings and incentives.
4. P1 admin operations, finance and support.
5. P2 growth and analytics.

## Guardrails
- Keep all work on `approved-screen-implementation`.
- Do not merge to `main` or deploy Render without explicit user approval after real testing.
- Do not label a feature complete until its backend, UI, authorization, persistence and end-to-end test are verified.
- Preserve Bike Taxi + Parcel scope unless the owner explicitly changes it.
- Preserve the agreed nearest-captain dispatch model; admin must not manually assign ordinary rides.
