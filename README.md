# Piper's Sandbox

Meta Ads simulator. Pages live in `public/`; every page is locked behind a personal access code by `netlify/edge-functions/access-gate.js`. Buyers get their code by email after paying, via `netlify/functions/stripe-webhook.mjs`.

## Open or locked

The simulator is **open to everyone by default**, so early users can try it and leave reviews. To lock it behind purchase access again, add the Netlify environment variable `REQUIRE_ACCESS` with the value `true` and redeploy. Everything below only applies while it is locked.

## One-time setup on Netlify

The access check runs on Netlify's servers, which drag-and-drop deploys can't do, so the site must deploy from this GitHub repo.

1. In Netlify, open the site, then **Site configuration > Build & deploy > Link repository**, and pick `pipersandbox-lab/pipers-sandbox`. Leave the build command empty. The publish directory comes from `netlify.toml`.
2. In **Site configuration > Environment variables**, add:
   - `ACCESS_SECRET`: a long random string, such as 40 random letters and numbers. Keep it private. Changing it switches off every existing code.
   - `ADMIN_PASSWORD`: the password for the code generator page.
   - `MAX_DEVICES` (optional): how many browsers each code works in. Defaults to 2.
   - `REVOKED_CODES` (optional): names or full codes to switch off, separated by commas, such as `MARIA, JO-0-6AAB8B7261B7`.
3. Go to **Deploys > Trigger deploy**. After changing an environment variable, deploy again so the change takes effect.

## Buyers claim access with their purchase email

Buyers go to `https://<your-site>/claim` and type the email they paid with. The site checks Stripe for a successful, unrefunded payment from that email and signs them in. The same email always gets the same code, so the two-browser limit still applies.

1. In Stripe, go to **Developers > API keys > Create restricted key**. Give it **Charges: Read** and **Customers: Read** only, and copy the key (`rk_live_...`).
2. Add it in Netlify as `STRIPE_SECRET_KEY`, then redeploy. `PRODUCT_MATCH` and `ACCESS_DAYS` (below) also apply here.
3. In Stan Store, add the claim link to the product's purchase confirmation.

## Stan Store purchases (through Zapier)

Stan takes payments itself, so Stan sales never show up in Stripe. A Zap sends each Stan purchase to the site instead, and the buyer then gets in by typing that email at `/claim`.

1. In Netlify, add `STAN_WEBHOOK_SECRET`: a long random string (letters and numbers only). Optionally add `STAN_PRODUCT_MATCH` (for example `Simulator`) so purchases of other Stan products don't count. Then redeploy.
2. In Zapier, make a Zap:
   - Trigger: **Stan** > **New Customer Purchase**.
   - Action: **Webhooks by Zapier** > **POST**.
     - URL: `https://<your-site>/stan-purchase?key=<your STAN_WEBHOOK_SECRET>`
     - Payload type: `json`
     - Data: `email` = the customer's email from the Stan step, `product` = the product name from the Stan step.
3. Test the Zap. Netlify's function logs (**Logs > Functions > stan-purchase**) should say `saved a buyer`.
4. Buyers who paid before the Zap existed: add them at `/admin` under **Give access by email**.

## Optional: email codes automatically (Stripe webhook + Resend)

1. Sign up at resend.com, add and verify your domain, and create an API key.
2. In Stripe (live mode), go to **Developers > Webhooks** and add an endpoint: `https://<your-site>/stripe-webhook`, event `charge.succeeded`. Copy its signing secret (`whsec_...`).
3. Add these Netlify environment variables, then redeploy:
   - `STRIPE_WEBHOOK_SECRET`: the `whsec_...` signing secret.
   - `RESEND_API_KEY`: the Resend API key.
   - `EMAIL_FROM`: the sender, such as `Piper's Sandbox <access@yourdomain.com>` (must use your verified domain).
   - `PRODUCT_MATCH` (optional): text found in the simulator payment's description in Stripe, so other products don't get codes.
   - `ACCESS_DAYS` (optional): how many days a code works. Leave it out for lifetime access.
4. Make a real purchase, then refund it. Netlify's function logs (**Logs > Functions > stripe-webhook**) show each payment's description and whether an email was sent.

## Nobody gets stranded: trial pass and the waiting list

If a buyer types an email at `/claim` that we can't match (the Zap missed their purchase, a typo, they paid with another email), they are **not refused**. They get a `GRACE_DAYS` trial pass (default 3 days; set `GRACE_DAYS` to `0` to refuse instead) and their email is saved to a list. One email gets one pass, which is never renewed.

Every day, open `/admin`, enter the password under **People who couldn't get in**, and press **Show who is waiting**. If they are real buyers, press **Approve everyone on the list**. They then get in with their email, with no trial limit.

If the Zap works, this list stays empty. People appearing on it right after purchases means the Zap is broken: check the Zap's history in Zapier and **Logs > Functions > stan-purchase** in Netlify.

## Giving someone access by hand

Easiest: at `/admin`, use **Give access by email**. They then enter that email at `/claim`, the same way buyers do. **Remove access** takes an email off the list.

Or make a personal code:

1. Go to `https://<your-site>/admin`, enter the admin password, the customer's name, and an optional expiry date.
2. Send them the link it gives you, such as `https://<your-site>/?code=MARIA-20271231-XXXXXXXXXXXX`. Opening the link signs them in on that browser. They can also type the code on the lock screen.

Each code works in 2 browsers (or `MAX_DEVICES`). A buyer on a new phone or computer, or who cleared their browser data, needs their devices reset: go to `/admin`, enter their full code under **Reset devices**.

If a code gets shared, add the customer's name to `REVOKED_CODES` and redeploy. Then give them a new code with a different name, such as `MARIA2`.
