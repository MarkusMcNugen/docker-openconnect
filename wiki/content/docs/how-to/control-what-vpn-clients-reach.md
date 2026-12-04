---
title: Control What VPN Clients Reach
weight: 4
---

The firewall policy is one ordered list of rules for every packet a VPN client sends: to your networks, to the internet, to another client or to a site. The first rule that matches decides, and a packet no rule allows is dropped. The container's own ports, for the admin panel, the user portal, the metrics and the VPN, keep the networks the Settings page admits, so no rule can lock an admin out of the panel.

## How the policy starts

Five protected rules come first, and no one can change them:

1. Replies to allowed connections pass.
2. Invalid packets drop.
3. A client sending from an address that is not its own drops.
4. Clients reach the container itself only for ICMP, and for the panel or portal where their networks are admitted.
5. The cloud metadata addresses 169.254.169.254 and fd00:ec2::254 drop.

Your rules follow, and a deny that no one can remove ends the list. At the first start with the policy, it takes in the rules the Sites page had, then a rule keeping VPN clients from each other unless `CLIENT_TO_CLIENT` is `"true"`, then **Allow every VPN client to anywhere**. A new server is open until you narrow or remove that last rule.

## Change the rules

### In the admin panel

On **Firewall**, the **Rules** section lists the rules in order, each with its number, the packets it matched since the last Apply or start, and whether it is on. The add button in the card's header adds a rule; each rule's buttons move it up or down, change it, turn it off or on, and remove it.

![The Firewall page: the protected rules, then five rules with their hits and buttons, and the deny that ends the list](/images/panel/firewall.png)

A rule names:

- **Action**: allow or deny.
- **From** and **To**: every VPN client, a user, a group, a network, a named network, device or group, or anywhere.
- **Service**: any, TCP and UDP ports and ICMP, or a named service or service group.
- **When**: always, or on days between two times of the server's day. An end before the start runs past midnight.
- **Remark**, and whether each match goes on Live events.

![The dialog that changes rule 5: deny the address group Lab and staff to 10.40.0.0/16 for the service group Web, Monday to Friday from 22:00 until 06:00, logged, with the remark Night freeze](/images/panel/firewall-rule.png)

Changes collect in a draft until **Apply**, which lists each one and loads the whole policy at once; **Discard** drops the draft. When the firewall refuses a new policy, the one before stays and the draft keeps the changes. A rule keeps its number when it moves, and the preview and the audit log name rules by the same numbers.

### From the command line

The policy lives in `/config/panel/firewall-policy.json`, which the firewall loads at every start. Without the admin panel, change the `applied` policy while the container is stopped:

```json
{
  "version": 1,
  "applied": {
    "rules": [
      {
        "id": 3,
        "action": "allow",
        "from": { "group": "staff" },
        "to": { "network": "10.10.0.0/24" },
        "service": { "entries": [{ "tcp": "443" }, { "tcp": "8000-8080" }, "icmp"] },
        "enabled": true,
        "log": false,
        "by": "admin",
        "created": 0
      }
    ]
  },
  "applied_by": "admin",
  "applied_at": 0
}
```

An end is `"anywhere"`, `"clients"`, `{ "user": "alex" }`, `{ "group": "staff" }`, `{ "network": "10.10.0.0/24" }` or `{ "object": "Lab" }`, and a service is `"any"`, `{ "named": "Web" }` or `{ "entries": [...] }`. A rule may add `"schedule": { "days": ["monday", "friday"], "start": "22:00", "end": "06:00" }` and a `"remark"`. With the panel on, change the policy on the Firewall page instead, since the panel rewrites the file with each change.

## Name networks, devices and services

The **Addresses** section holds networks, devices with one address each, and address groups, whose members are networks, devices, other groups, users and groups of VPN users. The **Services** section holds services, each a set of TCP and UDP ports and ICMP, and service groups. Renaming one carries the new name into every rule and group that names it, and one still in use cannot be removed; its row says what uses it.

![The Addresses section: the network Lab networks, the device Lab printer and the address group Lab and staff, each with what uses it](/images/panel/firewall-addresses.png)

The **Devices** section lists the addresses on the server's own networks that answered it, from the kernel's neighbor table, with their hardware addresses and the device that already has each address. **Add as device** opens the device dialog with the address and hardware address filled in, and the device goes into the draft. On a Docker bridge network the server sees little beyond the host; on macvlan it sees its LAN segment. The section also lists the VPN clients connected now, for reference: rules match VPN clients by user or group, since their addresses change each session.

An owner or operator can scan a network from the same section. Each address gets a ping and a TCP connection to each of the scan's ports; one that answers either, or refuses a connection, counts as found, and gets a reverse DNS lookup and, over IPv4, a NetBIOS name query. The scan settings hold the probes a second, empty for as fast as the server can, the ports, 21, 22, 23, 53, 80, 139, 443, 445, 3389, 8080 and 8443 to start with, and how long each probe waits for its answer, 2 s to start with; a host answering later is not listed. A scan of any size runs until it ends or is stopped. **Add to the draft** puts the checked hosts in as devices, named from their NetBIOS or DNS names, and an address group named after the network holding them all.

## Log matches on Live events

A rule with logging on puts each match on Live events: the user whose session sent it, or the address when no session held it, whether it was allowed or denied, where it went, and the rule's number. An allowed connection logs once, since its replies pass before the policy; a denied packet logs each time. The **Firewall** filter shows these alone.

## Keep VPN clients from each other

While `CLIENT_TO_CLIENT` is set in the environment, the rule keeping VPN clients from each other follows it: on when it is `"false"`, off when it is `"true"`. The Firewall page marks the rule as set by the environment, and only its place can change. Unset, it is an ordinary rule you can change or remove.

## When rules cannot work

- The firewall checks that every packet from a tunnel comes from an address that tunnel owns. On a kernel that cannot make the check, a client could pose as another, so a rule that allows only some sources opens nothing; the container warns at start and the Firewall page says so.
- With legacy iptables, hit counts start over as sessions connect and disconnect.
