---
title: Set Data Allowances and Last Days
weight: 2
---

The admin panel limits how much data each VPN user moves in a day or a month, and sets the last day each user may sign in. A user who uses all of an allowance is cut off, and their sign-ins are refused until the allowance starts again; a user past their last day is refused until an admin moves or clears it. Both need the panel, `PANEL_ENABLED=true`.

## 1. Set an allowance or a last day

On a VPN user's or a group's settings page, the **Data allowance and last day** card takes a **Data allowance** in GB, to one decimal from 0.1 GB, per **Day** or per **Month**, and a **Last day**. Owners and operators set them, and each change is audited.

| On the user | Allowance that applies | Last day that applies |
|---|---|---|
| Set | Their own | Their own |
| Empty | Each allowance of their groups, each on its own | The earliest of their groups' |

A group's allowance applies to each member on their own, never to the group's total. A user's settings page lists what is in force for them, where it comes from, and how much of each they used. With more than one allowance, the first one used up cuts them off.

![The Data allowance and last day card on sam's settings page: the allowances in force from sam's groups, with how much of each is used, above the fields for sam's own allowance and last day](/images/panel/data-allowance.png)

## 2. Choose how usage counts

Owners choose on the **Quotas** tab of **Settings**, or from the environment:

```text
QUOTA_PERIODS=calendar
QUOTA_COUNTS=both
QUOTA_WARN_PERCENT=80
TZ=America/New_York
```

`calendar` days and months begin at midnight and on the 1st in the container's time zone, `TZ`; `rolling` ones count the last 24 hours and the last 30 days. `QUOTA_COUNTS` counts what the user downloads, uploads, or both. See [Environment variables](../../reference/environment-variables/#quotas).

## 3. What happens at the limits

- **At the warning share**, 80 percent unless you change it, admins get an alert, once a period.
- **When an allowance is used up**, the user's VPN sessions end, and their sign-ins are refused until the allowance starts again.
- **After the last day**, their sessions end and their sign-ins are refused, and **VPN users** shows them **Expired**, until an admin moves or clears the date. They keep their password and authenticator key.

The server's log names the reason for each refused sign-in:

```text
[warn] refused user alex from 203.0.113.9: alex has used all of 50 GB a month, from their own settings
```

Usage counts while any user or group has an allowance, and setting the first one starts every user's count from zero. ocserv reports each session's traffic every 60 seconds meanwhile, so a session can run slightly past an allowance before it ends.

## 4. See and reset usage

**VPN users** shows each user's usage against their allowances under **Data**. The reset icon on a user's row zeroes what they used this period, after a confirmation; if an allowance cut them off, they can sign in again at once. Raising the allowance works too. Each reset is audited.

The [user portal](../../reference/environment-variables/#user-portal) shows each user their own allowances, usage and last day.

## 5. Get alerts

On **Alerts**, the **Data allowances and last days** topic covers the warnings, the cut-offs and the passed last days. Owners with a channel get it until they choose; other admins choose it. See [Get Alerts](../get-alerts/).

## In a failover cluster

The servers share the allowances and the usage. Each server counts its own sessions and sends what they moved to the primary, whose count of every server's sessions comes back to each server, and each server cuts off and refuses by the count it knows. A replica that loses its primary counts on alone and sends what it counted when it reconnects. The alerts come from the primary, once per crossing. Set allowances and reset usage on the primary's panel. See [Set Up Failover](../set-up-failover/).
