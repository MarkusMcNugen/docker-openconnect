---
title: Give Clients Backup Servers
weight: 7
---

Cisco AnyConnect and Secure Client take a profile from the server that lists the servers a user may connect to, each with backups the client tries when it does not respond. List the servers in **Backup servers** or `BACKUP_SERVERS` and the image writes that profile: every server listed, under the name users see, with all the others as its backups. ocserv sends it to each client as it signs in, and the client keeps it for its next connection.

Other clients, the OpenConnect client and NetworkManager among them, read no profile. For them, give every server one DNS name and move it, as [the last section](#clients-that-read-no-profile) describes.

## From the admin panel

On the **Cisco clients** tab of **Settings**, list the servers in **Backup servers**, separated by commas, each an address with an optional port, followed by the name users see in brackets when it should differ, and save. ocserv applies it with a reload, so connected users stay connected; each client takes the new list at its next sign-in.

![The Cisco clients tab of the Settings page with two servers listed in Backup servers, each with the name users see in brackets](/images/panel/settings-backup-servers.png)

## From the command line

```yaml
    environment:
      BACKUP_SERVERS: "vpn1.example.com[Main office], vpn2.example.com[Second office]"
```

Set in the environment, it overrides the panel, which shows the setting grayed out. ocserv receives the profile's path as `user-profile`.

## Either way

- This server belongs in the list at the address clients reach it at: `VPN_ADDRESS`, else `SRV_CN` with `LISTEN_PORT`. When the list leaves it out, the image adds it first, under its address.
- The servers of a [failover cluster](../set-up-failover/) share the list from the Settings page, so list every one of them: each finds itself in the list by its own address, and the Settings page names the cluster's servers under the field.
- ocserv sends one profile to every client, never one per user or group, and only to a signed-in client. The profile contains the servers' addresses and names and nothing else.
- ocserv's sample configuration advises against `user-profile` because it lets ocserv's workers open files. ocserv 1.6.0's workers may open files whether it is set or not, so the profile adds nothing there.

## Clients that read no profile

Give every server the same DNS name with a short time to live, such as 60 seconds, and turn on **Look up the server's name on every reconnect (dynamic DNS)**, `DYNAMIC_DNS`, so the OpenConnect client looks the name up again when it reconnects (see [Use A Dynamic DNS Name](../use-a-dynamic-dns-name/)). When a server is lost, point the name at another one. With a [floating address](../set-up-failover/#4-put-keepalived-beside-each-server) the name never has to move: keepalived moves the address instead.

Every server needs a certificate for the name, which `SRV_CN` gives it. Sessions do not move between servers: a client that lands on another server signs in again.
