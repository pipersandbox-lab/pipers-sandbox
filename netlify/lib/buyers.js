// The list of emails allowed in without Stripe: Stan Store buyers sent by
// Zapier to /stan-purchase, and free access added by hand at /admin.
// Stored in Netlify Blobs, one entry per lowercased email.

import { getStore } from "@netlify/blobs";

let buyerStore = () => getStore({ name: "buyers", consistency: "strong" });
export const setBuyerStoreForTests = (store) => {
  buyerStore = () => store;
};

export const cleanEmail = (raw) => String(raw ?? "").trim().toLowerCase();

export const looksLikeEmail = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

// Returns the saved entry for this email, or null.
export async function findBuyer(email) {
  const key = cleanEmail(email);
  if (!looksLikeEmail(key)) return null;
  return (await buyerStore().get(key, { type: "json" })) ?? null;
}

// Saves an email. Keeps the first "added" date if the email is already there.
export async function addBuyer(email, details = {}) {
  const key = cleanEmail(email);
  if (!looksLikeEmail(key)) return null;
  const store = buyerStore();
  const existing = await store.get(key, { type: "json" });
  const entry = { ...existing, ...details, email: key, added: existing?.added ?? new Date().toISOString() };
  await store.setJSON(key, entry);
  return entry;
}

export async function removeBuyer(email) {
  const key = cleanEmail(email);
  if (!looksLikeEmail(key)) return false;
  await buyerStore().delete(key);
  return true;
}
