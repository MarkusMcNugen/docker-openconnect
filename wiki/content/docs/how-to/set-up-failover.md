---
title: Set Up Failover With A Second Server
weight: 7
---

A second server can stand ready to take over from the first. One server, the primary, takes every change; the other, a replica, keeps the VPN users, their codes, the certificates and the panel's settings in step with it, and signs VPN users in itself. keepalived beside each server keeps a floating address, the one VPN clients connect to, on the primary, and moves it to the replica within seconds when the primary is lost. A small third container, the witness, then makes the replica the primary, and gives the role back once the first server returns and has caught up.

## 1. Start the first server with failover on

Each server needs the admin panel, whose helper keeps the servers in step, and an address of its own on your network that the other servers and the floating address share. A Docker macvlan network gives it one, as unRAID's `br0` does; for servers behind published ports, see [keepalived on the hosts](#keepalived-on-the-hosts).

```yaml
services:
  vpn1:
    image: markusmcnugen/openconnect:latest
    hostname: vpn1
    networks:
      lan:
        ipv4_address: 192.168.1.11
    environment:
      SRV_CN: vpn.example.com
      PANEL_ENABLED: "true"
      PANEL_HOSTNAME: vpn1.example.com
      FAILOVER_ENABLED: "true"
      FAILOVER_ADDRESS: 192.168.1.11
    volumes:
      - ./vpn1:/config
    # devices, cap_drop, cap_add, security_opt, read_only, tmpfs and
    # sysctls as in docker-compose.yml

networks:
  lan:
    driver: macvlan
    driver_opts:
      parent: eth0
    ipam:
      config:
        - subnet: 192.168.1.0/24
          gateway: 192.168.1.1
```

- `SRV_CN` is the floating address's name, which clients connect to. Give every server the same `SRV_CN` and `SRV_SAN`: the servers share one certificate, and a server whose names differ from it issues itself another at every start.
- `PANEL_HOSTNAME` names this server's own panel, which you reach at its own address.
- `FAILOVER_NAME` defaults to the container's host name, `vpn1` here, the name the server goes by in the cluster.
- `FAILOVER_ADDRESS` is where the other members reach it, on TCP port 8445.

## 2. Add the second server

On vpn1's panel, open **Failover** and choose **Add a server**. The first token founds the cluster, with vpn1 as its primary. The page shows the token once, with the settings that start the new server: it works once, within an hour unless `FAILOVER_TOKEN_MINUTES` says otherwise.

```yaml
  vpn2:
    image: markusmcnugen/openconnect:latest
    hostname: vpn2
    networks:
      lan:
        ipv4_address: 192.168.1.12
    environment:
      SRV_CN: vpn.example.com
      PANEL_ENABLED: "true"
      PANEL_HOSTNAME: vpn2.example.com
      FAILOVER_ENABLED: "true"
      FAILOVER_ADDRESS: 192.168.1.12
      FAILOVER_PRIMARY: 192.168.1.11:8445
      FAILOVER_JOIN_TOKEN: ocj1.…
    volumes:
      - ./vpn2:/config
    # the rest as for vpn1
```

At its first start vpn2 joins the cluster and takes vpn1's shared files before anything else starts, so it serves vpn1's certificate, users and settings from the first moment. Give it the rest of vpn1's settings, as for the VPN and the panel. The two then speak only over mutual TLS, each with a certificate from the cluster's own CA, which vpn1 made when it founded the cluster.

![The Failover page on the primary: the cluster, its members and the join token waiting for a server](/images/panel/failover-primary.png)

## 3. Add the witness

On vpn1's **Failover** page choose **Add the witness**, and start it on a third host that both servers reach on port 8445. It needs little: a Raspberry Pi will do.

```yaml
services:
  witness:
    image: markusmcnugen/openconnect:latest
    hostname: witness
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs: [/run, /tmp]
    ports:
      - "8445:8445/tcp"
    environment:
      FAILOVER_ROLE: witness
      FAILOVER_PRIMARY: 192.168.1.11:8445
      FAILOVER_JOIN_TOKEN: ocj1.…
    volumes:
      - ./witness:/config
```

The witness runs nothing but its own small server: no VPN, no firewall, no panel, and no capability. With a witness in the cluster, the primary accepts changes only while it has heard from the witness or the replica in the last 15 seconds, so a primary cut off from both accepts no change that the others would never see.

## 4. Put keepalived beside each server

keepalived keeps the floating address, 192.168.1.10 here, on one server at a time. Its check reads the server's status port, `127.0.0.1:8446`, and raises the server's priority by 50 while it replies `primary`. The port replies `primary` only while the server is the primary and accepts changes, `paused` while it is the primary and accepts none, and otherwise `replica`. The primary keeps the address while it is up, and when its keepalived falls silent the other server takes the address within seconds, whatever its role.

Build a small image for it:

```dockerfile
FROM alpine:3.24
RUN apk add --no-cache keepalived
COPY primary.sh /etc/keepalived/primary.sh
CMD ["keepalived", "--dont-fork", "--log-console", "--vrrp"]
```

with `primary.sh`, made executable with `chmod 0755 primary.sh` before the build:

```sh
#!/bin/sh
[ "$(nc -w 1 127.0.0.1 8446)" = primary ]
```

and a `keepalived.conf` for each server, here vpn1's; vpn2's swaps the two addresses:

```text
global_defs {
    enable_script_security
    script_user root
}
vrrp_script failover_primary {
    script "/etc/keepalived/primary.sh"
    interval 1
    timeout 2
    weight 50
}
vrrp_instance vpn {
    state BACKUP
    interface eth0
    virtual_router_id 51
    priority 100
    advert_int 1
    unicast_src_ip 192.168.1.11
    unicast_peer {
        192.168.1.12
    }
    virtual_ipaddress {
        192.168.1.10/24
    }
    track_script {
        failover_primary
    }
}
```

Run it in the server's network:

```yaml
  keepalived1:
    build: ./keepalived
    network_mode: "service:vpn1"
    cap_add: [NET_ADMIN, NET_RAW]
    volumes:
      - ./keepalived1.conf:/etc/keepalived/keepalived.conf:ro
    restart: unless-stopped
```

Point `vpn.example.com` at 192.168.1.10. A macvlan container cannot reach its own host, so test from another machine on the network.

### keepalived on the hosts

With the servers on Docker's own network behind published ports, run keepalived on each host instead, from the host's package, with the floating address on the host's network interface. The status port is then out of reach, inside the container, so check the role with `ocpanel role`, which prints the status port's reply and exits with 0 only on a primary that accepts changes:

```text
vrrp_script failover_primary {
    script "/usr/bin/docker exec vpn1 ocpanel role"
    interval 2
    timeout 5
    weight 50
}
```

Publish `8445/tcp` on each host for the other members, and set `FAILOVER_ADDRESS` to the host's address.

## When the primary is lost

1. Within seconds, keepalived moves the floating address to vpn2. VPN sessions live in each server's memory, so clients sign in again, on vpn2, with the same users, codes and key pin. vpn2's panel shows everything, changes nothing, and names vpn1 above every page; its user portal asks VPN users to try account changes again later.
2. Once neither vpn2 nor the witness has heard from vpn1 for 30 seconds, the witness makes vpn2 the primary, if vpn2 has every change vpn1 had made. vpn2's panel then accepts changes.
3. When vpn1 returns, it finds that vpn2 is now the primary and becomes its replica. It keeps its own copies of the files vpn2 replaced under `/config/panel/failover/kept/`, in case a change it made never reached vpn2, and its **Failover** page lists them. Once vpn1 has been in step for 5 minutes, it takes the primary's role back, and the floating address follows it.

## Change the timings

`FAILOVER_PROMOTE_SECONDS` sets how long the replica and the witness wait before they promote, 30 seconds by default. The members exchange news every tenth of it, and a primary that hears from neither the witness nor a replica for half of it stops accepting changes. Give every member the same value, the witness included. `FAILOVER_FAILBACK_MINUTES` sets how long a returned server is in step before it takes its role back, 5 minutes by default and at once with `0`. See [Environment Variables](../../reference/environment-variables/#failover) for these, the join token's lifetime and the failover port's connection limit.

Without a witness, vpn2 never becomes the primary by itself: two servers that cannot reach each other cannot tell a lost primary from a broken link between them, so an owner decides.

## Promote a server by hand

On the replica's **Failover** page, choose **Promote this server**. While the primary responds and runs the replica's version, it hands its role over once the replica has every change it made. Otherwise the witness grants the role, and in a cluster without a witness the replica takes it at once; changes made on a primary on another version after syncing paused stay on it. A promotion an owner makes stays until an owner promotes another server.

## Upgrade the servers

The servers sync only while they run the same version of ocpanel, the admin panel the image includes. When they differ, syncing waits, and both **Failover** pages name each server's image and ocpanel versions and say which server to upgrade. To upgrade without a gap in sign-ins, upgrade the replica, promote it at once, then upgrade the other server, and the witness after them. [Upgrade Without Downtime](../upgrade-without-downtime/) does the same with a new container beside the old one.

## Remove a member

On the primary's **Failover** page, choose **Remove** beside the member. Its certificate stops reaching the cluster at once. To join it again, delete its `/config/panel/failover` folder and start it with a new join token.

## What the servers share

- The VPN users, their passwords and their codes; a code used on either server stays used on both.
- `certs/`: the CA, the VPN server's certificate and key, and the client CA.
- `config-per-user/` and `config-per-group/`.
- The panel's admins, the settings changed on its Settings page, the blocklist, the country rules and the MaxMind key, the site-to-site rules, the VPN users' certificates, the alerts, the metrics tokens, and the location checks with the places they recorded.
- The audit log: each server's lines reach the primary's, which the replica copies.

## What each server keeps to itself

- VPN sessions and their cookies: a client that lands on the other server signs in again.
- ocserv's bans. A replica's bans still count toward the primary's automatic blocks, which the replica then takes.
- The panel's sessions, its dashboard history and its live events.
- The panel's own certificate, which each server issues itself from the shared CA for its own `PANEL_HOSTNAME`.

Leave the members' addresses out of the blocklist: it drops everything from an address, the failover port included, and a blocked member stops receiving changes. Its **Failover** page then shows what failed.
