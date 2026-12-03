// Emails that tried /claim but weren't on the buyers list or in Stripe.
//
// A real buyer can land here when the Stan -> Zapier connection missed their
// purchase. Instead of locking them out, /claim gives them a short trial pass
// (GRACE_DAYS) and writes the email here so it shows up at /admin, where the
// owner can approve everyone with one click. Stored in Netlify Blobs, one entry
// per lowercased email.

import { getStore } from "@netlify/blobs";
import { cleanEmail, looksLikeEmail } from "./buyers.js";

let pendingStore = () => getStore({ name: "pending-claims", consistency: "strong" });
export const setPendingStoreForTests = (store) => {
  pendingStore = () => store;
};

// Notes another attempt from this email. The trial pass starts on the first
// attempt and is never restarted, so one email can't keep renewing it.
export async function recordMiss(email) {
  const key = cleanEmail(email);
  if (!looksLikeEmail(key)) return null;
  const store = pendingStore();
  const now = new Date().toISOString();
  const existing = await store.get(key, { type: "json" });
  const entry = { email: key, first: existing?.first ?? now, last: now, attempts: (existing?.attempts ?? 0) + 1 };
  await store.setJSON(key, entry);
  return entry;
}

// Newest first. Capped so the admin page stays small.
export async function listMisses(limit = 200) {
  const store = pendingStore();
  const { blobs } = await store.list();
  const entries = [];
  for (const { key } of blobs.slice(0, limit)) {
    const entry = await store.get(key, { type: "json" });
    if (entry) entries.push(entry);
  }
  return entries.sort((a, b) => b.last.localeCompare(a.last));
}

export async function clearMiss(email) {
  await pendingStore().delete(cleanEmail(email));
}
