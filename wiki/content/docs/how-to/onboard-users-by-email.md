---
title: Onboard Users by Email
weight: 2
---

The admin panel can email a VPN user what they need to connect, through the mail server set for email alerts. With the user portal on, it sends a one-time link where the user chooses their own password and sets up their authenticator app. With the portal off, an owner can allow emailing the onboarding kit instead. Both need the panel, `PANEL_ENABLED=true`, and a mail server, set on the **Alerts** page or by `PANEL_SMTP_HOST`; see [Get Alerts](../get-alerts/#3-set-the-mail-server-for-email).

## 1. Send a setup link

With the user portal on, `PANEL_PORTAL_ENABLED=true`:

- **Add a user** offers **Email a setup link** beside the two password choices. The user is added with a password no one is told.
- A user's **New password** dialog offers **Or email a setup link**. Their current password stops working at once.

![The Add a user card with Email a setup link chosen and the new user's email typed in](/images/panel/onboard-add-user.png)

The link goes to the user's email, or to an address typed in. A typed address becomes their email when they have none, and otherwise one of their other emails, which their settings page lists and the next send offers. Sending a new link cancels the one before, and **VPN users** shows until when each user's link works. Owners and operators send links, and every send, use and refusal is audited.

The link leads to the portal at the host of `VPN_ADDRESS` and the portal's port, `PANEL_PORTAL_PORT`, so publish the portal on the same port outside the container as inside it.

## 2. What the user does

The link opens a page that names the user and asks them to continue. Opening it uses nothing, so a mail scanner that follows links leaves it working. Continuing uses the link: the user chooses a password and then, while the VPN asks for codes and they have no key, sets up their authenticator app. Where the portal offers [passkeys](../use-the-admin-panel/#let-vpn-users-help-themselves), the visit ends by pointing them to **Account** to add one, which signs them in to the portal next time.

![The page a setup link opens on the user portal: it names the user and asks them to continue](/images/panel/portal-setup.png)

A link works once, for 72 hours unless the **Onboarding** tab of **Settings** or `ONBOARDING_LINK_HOURS` says otherwise, from 1 to 168. See [Environment variables](../../reference/environment-variables/#onboarding).

## 3. Email the kit with the portal off

With the portal off, an owner can allow emailing the kit on the **Onboarding** tab, or with `ONBOARDING_EMAIL_KIT=true`. The page that shows a user's onboarding kit, after adding them or setting a new password or authenticator key, then has an **Email the kit** button beside **Print**.

The email contains the user name, the server, its key pin and how to connect. **Include the password** and **Include the authenticator key** start unchecked: anyone with access to the mailbox can read what you include. Hand over what is left out another way.
