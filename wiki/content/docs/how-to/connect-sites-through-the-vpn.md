---
title: Connect Sites Through The VPN
weight: 4
---

A site is a network behind a router that connects to the VPN as one of its users: a branch office, a home lab, a cloud network. The server routes the site's networks through that router's session, and the firewall policy's rules decide who reaches them: every VPN client, a user, a group, or another site. While VPN clients are kept from each other, nothing passes from one tunnel to another without a rule above that, and a site's networks reach past the VPN only when you turn that on.

## 1. Give the site a user and list its networks

Add a VPN user for the site's router, as in [Manage users](../manage-users/), and list the networks behind the router in that user's settings.

### In the admin panel

On **VPN users**, open the site's user by its name. On the **Addresses and routes** tab, list the networks in **Site-to-site networks behind this user**, one per line, and save. ocserv routes them through the user's session from its next connection.

![The Addresses and routes tab of the site user branch-office's settings, with two networks in Site-to-site networks behind this user](/images/panel/site-networks.png)

### From the command line

```text
# /config/config-per-user/branch-office
iroute = 10.10.0.0/24
iroute = 10.10.1.0/24
```

### Either way

- The panel refuses a network that overlaps the VPN's address pools, a group's pool, the container's own networks or another site's networks; keep a hand-written file to the same.
- Each site needs its own user, and only one router can connect as that user: while one session routes the site's networks, ocserv refuses a second.

## 2. Connect the site's router

Run an OpenConnect client on the router as the site's user; the user's onboarding kit has the command and the server's key pin. Then:

- Turn on IP forwarding on the router, so it passes packets between the site and the tunnel.
- The site's hosts send their traffic for the VPN to the router. When the router is their default gateway, they already do.
- While the server tunnels every network, the router sends all of its traffic into the tunnel, so the site's hosts reach the internet only through the server, once **Beyond the VPN** is on for the site (step 4).

## 3. Open the way with rules

Allow rules in the firewall policy open the way, as [Control what VPN clients reach](../control-what-vpn-clients-reach/) describes, on the Firewall page or in `/config/panel/firewall-policy.json`. Add one from every VPN client, a user or a group to the site's network, and one from the site's network to whom it may reach, above the rule keeping VPN clients from each other, then apply them.

![The Sites page: two sites with their networks, whether each is connected and whether its networks reach beyond the VPN](/images/panel/sites.png)

- A rule lets new connections go one way and their replies come back. For connections both ways, add a rule each way.
- A rule for a user or a group follows their sessions as they connect and disconnect.
- Removing a rule stops the new connections it let through. Open ones last until they end.

## 4. Let a site's networks out of the VPN

A site's networks reach VPN clients and other sites only as the rules allow, and nothing past the VPN until **Beyond the VPN** is on for the site.

### In the admin panel

On **Sites**, **Turn on** under **Beyond the VPN** for the site. It is off for every site until you turn it on.

### From the command line

List the site's user under `egress` in `/config/panel/site-rules.json` while the container is stopped:

```json
{
  "rules": [],
  "egress": ["branch-office"]
}
```

### Either way

With `NAT` on, the default, the site's traffic leaves with the server's address, as clients' traffic does. With `NAT` off it keeps the site's addresses, so your network must route them back to the container.

## In split-tunnel mode

In split-tunnel mode a client sends only the networks it routes into the tunnel, so the rules give routes as well. ocserv adds up the routes in a session's group file and user file, and uses the server's only when neither sets any. A rule that lets a group reach a site puts the site's networks into the group's settings file when that sets routes of its own, and otherwise into each member's file. A rule from every VPN client adds them to the server's routes and to every file that sets routes of its own. A rule from a site's network gives its router routes to where it may go, and a rule to a group that has its own address pool gives a route to that pool. No router is given a route to a network it publishes itself.

The routes go at the end of each file, under a comment saying the panel rewrites them. They follow every Apply of the firewall policy, every change to a user's or group's settings and to a user's groups, and again at each start, so with the panel off a policy written by hand takes effect at the next start. A file that sets routes of its own keeps them and gains the site's, and so does a user whose first group's file sets routes. A user's file that otherwise sets none also gets the server's routes, since a route written into it would stand instead of them. Clients take new routes at their next connection.

## When the rules cannot work

- The firewall checks that every packet from a tunnel comes from an address that tunnel owns, so a client cannot send as another client or as a site. On a kernel that cannot make this check, the container warns at start and a rule that allows only some sources opens nothing; the Firewall page says so too.
- With `CLIENT_TO_CLIENT: "true"` the rule keeping VPN clients from each other is off, so the starting rule letting every VPN client reach anywhere lets every tunnel reach every other and every site. Narrow that rule, or add deny rules above it, to keep them apart.
