# Lodges: how the platform works

A **lodge** is one location with its own MikroTik router. Everything that differs between locations belongs to the lodge, so the admin can run many lodges from one dashboard.

| Belongs to a lodge | Where the admin sets it |
|---|---|
| Plans (price, speed, validity) | Plans tab, choose the lodge |
| Code stock | Code stock tab (codes belong to a plan, so they belong to that plan's lodge) |
| Support phone, WhatsApp, bank details | Lodges tab |
| Router and its install command | Lodges tab, "Copy router install command" |
| Customers (name, phone, email, lodge, optional room) | Sign-up page; listed under Customers |

The **main** lodge is the router that already exists. It keeps using the `ROUTER_TOKEN` secret and the original data, so nothing changes for it. Every extra lodge gets its own token, created automatically.

## Automatic code delivery

1. Admin uploads codes (paste or CSV) under **Code stock**, choosing the plan. They are stored in the cloud only.
2. The customer signs up, picks their lodge, chooses a plan and pays with Paystack.
3. Paystack confirms the payment (the page does it, and the webhook does it again if the customer closes the page).
4. The Worker takes exactly one code from that plan's stock (safe against double sales) and shows it to the customer.
5. That one code is queued for the lodge's router. The router's next sync (about 25 seconds) creates it, so the customer can log in. Unsold codes are never sent to any router.

If a payment arrives and the stock is empty, the admin gets a Telegram alert and the customer can re-check with the same reference after a restock.

## Adding a lodge

1. Admin, **Lodges**, fill in the new lodge and save.
2. Press **Copy router install command** on that lodge and paste it into the new router (Winbox, New Terminal).
3. Create its plans (Plans tab, choose the lodge) and upload its codes (Code stock).
4. Share the lodge's customer link (**Copy customer link**), for example `https://your-site/plans.html?lodge=sunrise`.

The login page served to a lodge's router asks for that lodge's plans automatically.

## Why the MAC address, not the IP

Phones get a private IP from the router that changes, and every customer shares one public IP, so an IP cannot identify a person. The device MAC address is what the hotspot sees, and the account (phone and email) is the real identity.
