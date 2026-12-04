---
title: Detect Intrusions With Suricata
weight: 4
---

[Suricata](https://suricata.io) reads the traffic going into and out of the tunnels, decrypted, and raises an alert when one of the free [ET Open](https://rules.emergingthreats.net/) rules matches it: a client's malware calling home, an exploit sent to a client, a scan. It only alerts; it never blocks. It is off unless you turn it on.

## 1. Turn it on

### In the admin panel

On **Settings**, the **Intrusion detection** tab's first field turns Suricata on. It starts with the next container start; the tab's other fields apply at once.

![The Intrusion detection tab of Settings: Suricata on, alerts of priority 1 sent, the rule families of ET Open as checkboxes with their counts of rules, a 10-minute window for repeats, the rules in force and one muted signature](/images/panel/settings-intrusion-detection.png)

### From the environment

```text
IDS_ENABLED=true
```

See [Environment variables](../../reference/environment-variables/#intrusion-detection).

### What it needs

- NFLOG in the host's kernel (`nfnetlink_log`) and, on hosts that fall back to legacy iptables, the `xt_NFLOG`, `xt_mark` and `iptable_raw` modules.
- About 0.5 GB of memory with ET Open's rules loaded, up to 0.75 GB while the daily update loads new rules, up to 0.3 GB more for the connections it follows under heavy traffic, and about 35 MB of the `/run` tmpfs for the unpacked rules.
- https access to `rules.emergingthreats.net`.
- CPU for every packet of every tunnel, which the firewall copies to Suricata.

## 2. The rules

At every start and once a day, the container asks ET Open for the newest rules made for its Suricata version. It downloads them only when they are newer than the ones it keeps, checks them against the MD5 sum ET Open publishes, keeps the archive in `/config/ids`, and unpacks the active rules into the tmpfs, where Suricata loads them without stopping. A failed download is tried again every hour until one works; until then Suricata keeps the rules it has, or, at a first start, runs without rules. Backups leave `/config/ids` out.

## 3. Where alerts go

- **Live events** shows every alert, under **Intrusions**: the VPN user, both addresses and ports, the protocol, the rule's class and priority, its signature ID and its message.
- The admins' **alert channels** get the alerts that pass the filters below, under the **Intrusion detection** topic on the **Alerts** page; owners with a channel get it until they choose. A message names the priority, the user, the signature and the addresses, and links to Live events.
- **Without the panel**, each alert is one line in the container log, starting `ids: alert,`.

![Live events showing three intrusion alerts: a trojan's check-in of priority 1, a muted DNS query of priority 2, and a reply reading uid=0(root) of priority 2, each with its VPN user, addresses, class and signature](/images/panel/ids-alerts.png)

## 4. Quiet the noise

On the **Intrusion detection** tab:

- **Priorities sent to the alert channels**: the least severe priority sent, 1 unless set. ET Open's rules take their priority from their class: 1 for trojans and command and control, 2 for potentially bad traffic, 3 for other activity.
- **Rule families kept off the alert channels**: a checkbox for each family of the rules in force, the first two words of its rules' messages, such as ET INFO or GPL ATTACK_RESPONSE, with its count of rules.
- **Count an alert's repeats for**: an alert goes out at once, repeats of its signature from the same source in the next 10 minutes are counted, and one message gives the count when the window ends. 0 sends each alert alone.

On **Live events**, an owner's bell button on an alert mutes its signature: its alerts stay off the alert channels, and Live events hides them until the eye button shows them. The tab lists the muted signatures, each unmuted with its own bell button.

Alerts of skipped families and of muted signatures still reach Live events.

## 5. How it works

The firewall, nftables or legacy iptables alike, copies to NFLOG group 8 each packet from a tunnel, before any rule can drop it, and each packet to a tunnel that did not come from another tunnel. Suricata 8 reads that group as its own account, `suricata`, keeping only NET_ADMIN, which NFLOG needs; its home network is the VPN pools. It inspects each connection and HTTP body whole, within 64 MiB of memory for the connections it follows and 256 MiB for reassembling them; while either is full, traffic it cannot fit goes uninspected. It sends each alert as one eve JSON record over a datagram socket to the panel's helper, which names the VPN user from the session holding either address. Alerts sent while the helper restarts are lost.

## 6. Check it

The container log shows each check of ET Open:

```text
ids: ET Open 11345 downloaded and checked: 51,837 rules; Suricata loads them now
```

and Suricata's `rule reload complete` once it has loaded them. For a harmless test, fetch from a VPN client a page whose text is `uid=0(root)`: ET Open's signature 2100498, of priority 2, matches it.
