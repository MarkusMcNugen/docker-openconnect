---
title: How-to Guides
weight: 2
---

{{< cards >}}
  {{< card link="manage-users/" title="Manage Users" subtitle="Add, change, lock and remove users, and see who is connected." >}}
  {{< card link="onboard-users-by-email/" title="Onboard Users by Email" subtitle="Email a user a one-time link to choose a password, or their onboarding kit." >}}
  {{< card link="set-data-allowances-and-last-days/" title="Set Data Allowances and Last Days" subtitle="Cut a user off after a day's or a month's data, and refuse sign-ins after a last day." >}}
  {{< card link="use-your-own-certificate/" title="Use Your Own Certificate" subtitle="Serve a Let's Encrypt or other public certificate." >}}
  {{< card link="tunnel-only-some-networks/" title="Tunnel Only Some Networks" subtitle="Send only your home network through the VPN." >}}
  {{< card link="hand-clients-a-proxy-auto-config-file/" title="Hand Clients A Proxy Auto-config File" subtitle="Give each client a PAC file's address, per user or group if you like." >}}
  {{< card link="connect-sites-through-the-vpn/" title="Connect Sites Through The VPN" subtitle="Reach networks behind a site's router, with rules for who gets in." >}}
  {{< card link="control-what-vpn-clients-reach/" title="Control What VPN Clients Reach" subtitle="One ordered list of rules for where VPN clients' traffic may go." >}}
  {{< card link="block-countries/" title="Block Or Allow Countries" subtitle="Drop connections by the country they come from, with DB-IP Lite or MaxMind GeoLite2." >}}
  {{< card link="block-attackers-with-crowdsec/" title="Block Attackers With CrowdSec" subtitle="Pull a CrowdSec LAPI's bans into the firewall, and report the panel's own blocks back to it." >}}
  {{< card link="detect-intrusions-with-suricata/" title="Detect Intrusions With Suricata" subtitle="Watch the tunnels' traffic with Suricata and the free ET Open rules, and get its alerts." >}}
  {{< card link="get-alerts/" title="Get Alerts" subtitle="Hear of blocks, sign-ins from outside and country drops through ntfy, Telegram, a webhook or email." >}}
  {{< card link="read-the-metrics-with-prometheus/" title="Read The Metrics With Prometheus" subtitle="Scrape sessions, sign-ins, bans and drops with a token an owner makes." >}}
  {{< card link="back-up-and-restore-the-server/" title="Back Up And Restore The Server" subtitle="Download /config as one encrypted file, and put a backup back at the next start." >}}
  {{< card link="check-where-sign-ins-come-from/" title="Check Where Sign-ins Come From" subtitle="Score each sign-in by place, network and habits, alert on an unusual one and refuse an implausible one." >}}
  {{< card link="hide-the-server-with-camouflage/" title="Hide The Server With Camouflage" subtitle="Reply like an empty web server unless the URL contains a secret." >}}
  {{< card link="add-two-factor-login/" title="Add Two-Factor Login" subtitle="Require a one-time code with each password." >}}
  {{< card link="sign-in-with-certificates/" title="Sign In With Certificates" subtitle="Sign users in with a client certificate, alone or with the password." >}}
  {{< card link="sign-in-with-radius-or-oidc/" title="Sign In With RADIUS Or OIDC" subtitle="Check passwords with a RADIUS server, or log in at an OpenID Connect provider." >}}
  {{< card link="offer-groups-at-sign-in/" title="Offer Groups At Sign-in" subtitle="Let a user in several groups pick one, under a name they recognize." >}}
  {{< card link="run-behind-a-reverse-proxy/" title="Run Behind A Reverse Proxy" subtitle="Share port 443 with a web server and keep client addresses." >}}
  {{< card link="run-several-servers-behind-a-load-balancer/" title="Run Several Servers Behind A Load Balancer" subtitle="Spread clients across containers, and let one drain before it stops." >}}
  {{< card link="set-up-failover/" title="Set Up Failover With A Second Server" subtitle="Keep a replica in step and move the VPN's address to it when the primary is lost." >}}
  {{< card link="give-clients-backup-servers/" title="Give Clients Backup Servers" subtitle="Hand Cisco clients a list of servers to try when one does not respond." >}}
  {{< card link="upgrade-without-downtime/" title="Upgrade Without Downtime" subtitle="Start a second container on the old one's image, move it to the new one, promote it, and move the clients over." >}}
  {{< card link="use-a-dynamic-dns-name/" title="Use A Dynamic DNS Name" subtitle="Have clients look the server's name up again on every reconnect when its address changes." >}}
  {{< card link="run-on-unraid/" title="Run On unRAID" subtitle="Template settings and file ownership on unRAID." >}}
  {{< card link="customize-ocserv/" title="Customize ocserv" subtitle="Set any ocserv option, per-user settings and connection hooks." >}}
  {{< card link="upgrade-from-1x/" title="Upgrade From 1.x" subtitle="What happens to an existing /config on the first start." >}}
  {{< card link="troubleshoot/" title="Troubleshoot" subtitle="Start-up messages, the server's live state, bans and the audit log." >}}
  {{< card link="use-the-admin-panel/" title="Use The Admin Panel" subtitle="Run the VPN from a browser: turn the panel on, sign in, and give admins their roles." >}}
{{< /cards >}}
