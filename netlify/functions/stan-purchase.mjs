// Receives Stan Store purchases from Zapier and saves the buyer's email, so the
// buyer can open the simulator by typing that email at /claim.
//
// Stan takes payments itself, so they never show up in our Stripe account.
// Instead, a Zap ("Stan: New Customer Purchase" -> "Webhooks by Zapier: POST")
// sends each purchase here.
//
// Zapier setup:
//   URL:          https://<your-site>/stan-purchase?key=<STAN_WEBHOOK_SECRET>
//   Payload type: json or form
//   Data:         email   -> the customer's email from the Stan step
//                 product -> the product name from the Stan step (optional)
//
// Environment variables (Netlify > Site configuration > Environment variables):
//   STAN_WEBHOOK_SECRET   long random string; must match ?key= in the Zap URL (required)
//   STAN_PRODUCT_MATCH    when the Zap sends a product, only save purchases whose
//                         product contains this text, e.g. "Simulator" (optional)

import { addBuyer, cleanEmail, looksLikeEmail } from "../lib/buyers.js";
import { safeEqual } from "../lib/codes.js";

const env = (key) => (process.env[key] ?? "").trim();

// Zapier can send JSON or a form, and field names vary, so accept the common ones.
async function readFields(request) {
  const type = request.headers.get("content-type") ?? "";
  const text = await request.text();
  let data = {};
  if (type.includes("json")) {
    try {
      data = JSON.parse(text);
    } catch {
      data = {};
    }
  } else {
    data = Object.fromEntries(new URLSearchParams(text));
  }
  const pick = (...names) => {
    for (const n of names) {
      const hit = Object.keys(data).find((k) => k.toLowerCase().replace(/[\s_-]/g, "") === n);
      if (hit && data[hit]) return String(data[hit]);
    }
    return "";
  };
  return {
    email: cleanEmail(pick("email", "customeremail", "buyeremail")),
    product: pick("product", "productname", "producttitle", "title"),
    amount: pick("amount", "price", "total"),
  };
}

export default async (request) => {
  if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });

  const secret = env("STAN_WEBHOOK_SECRET");
  if (!secret) {
    console.error("stan-purchase: STAN_WEBHOOK_SECRET is not set");
    return new Response("Not configured", { status: 500 });
  }
  const given = new URL(request.url).searchParams.get("key") ?? request.headers.get("x-stan-secret") ?? "";
  if (!safeEqual(given, secret)) return new Response("Forbidden", { status: 403 });

  const { email, product, amount } = await readFields(request);
  if (!looksLikeEmail(email)) {
    console.error("stan-purchase: no valid email in the request; check the Zap's Data fields");
    return new Response("No email", { status: 400 });
  }

  const match = env("STAN_PRODUCT_MATCH").toLowerCase();
  // Stan's "New Customer" trigger doesn't include the product, so only filter
  // when one was sent. Otherwise filter with the trigger's Product option in Zapier.
  if (match && product && !product.toLowerCase().includes(match)) {
    console.log(`stan-purchase: skipped a purchase of "${product || "(no product)"}"`);
    return new Response("Skipped", { status: 200 });
  }

  await addBuyer(email, { source: "stan", product, amount });
  console.log(`stan-purchase: saved a buyer for "${product || "(no product)"}"`);
  return new Response("Saved", { status: 200 });
};

export const config = { path: "/stan-purchase" };
