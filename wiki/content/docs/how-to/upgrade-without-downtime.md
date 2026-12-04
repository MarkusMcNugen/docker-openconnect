---
title: Upgrade Without Downtime
weight: 7
---

To move to a new image on one host without a gap in sign-ins, start a second container beside the old one as the second server of a [failover cluster](../set-up-failover/), move it to the new image, promote it, and let the old one go. Call the old container blue and the new one green. Servers sync only while they run the same version, so green joins on the image blue runs and takes everything blue has before it moves to the new one.

VPN sessions do not move between containers: ocserv keeps each session's cookie in memory, so a client on blue signs in again on green. What the two shapes below change is when. With a floating address, blue's sessions end at the promotion; with HAProxy in front, they end when blue's drain time does.

## 1. Start green on blue's image

Blue runs with `FAILOVER_ENABLED=true`, as in [step 1 of Set Up Failover](../set-up-failover/#1-start-the-first-server-with-failover-on). On blue's panel, on **Failover**, **Add a server** shows a one-time join token with the settings green starts with. Green starts from the image blue runs, which this prints:

```bash
docker image inspect --format '{{index .RepoDigests 0}}' "$(docker inspect --format '{{.Image}}' blue)"
```

Give green that image, its own `/config` volume, the same `SRV_CN` and a `PANEL_HOSTNAME` of its own:

```yaml
  green:
    image: the image the command printed
    environment:
      FAILOVER_ENABLED: "true"
      FAILOVER_NAME: green
      FAILOVER_PRIMARY: 192.0.2.31:8445
      FAILOVER_JOIN_TOKEN: the token blue's Failover page shows
      SRV_CN: vpn.example.com
      PANEL_HOSTNAME: green.example.com
    volumes:
      - green-config:/config
```

Green joins as a replica and takes blue's VPN users, their codes, the certificates and the panel's data. Its panel shows everything and changes nothing until it is promoted.

## 2. Move green to the new image

Once green's **Failover** page shows it in step, change its image to `markusmcnugen/openconnect:latest` and recreate it on the same volume:

```bash
docker compose pull green
docker compose up -d green
```

Green keeps what it took. Syncing then waits, and green's **Failover** page says that blue runs an older image:

![The Failover page on a replica whose primary, vpn1, runs an older image: under vpn1, syncing waits, with this server's image and ocpanel versions and the advice to upgrade vpn1 or promote this server first](/images/panel/failover-paused.png)

Promote green right away: changes made on blue from here on, and the VPN usage it counts, stay on blue.

## 3. Promote green

Sign in to green's panel with blue's admin password and, on **Failover**, choose **Promote this server**, then **Promote**. Blue cannot hand its role to a server on another version, so the witness grants it, or in a cluster without a witness green takes it at once. Within seconds blue becomes green's replica, and its **Failover** page says to upgrade it. A promotion made by hand stays: blue does not take the role back.

## 4. Move the clients

### With a floating address

Put keepalived beside each container on a macvlan network, as in [step 4 of Set Up Failover](../set-up-failover/#4-put-keepalived-beside-each-server). The floating address follows the primary's role, so within seconds of the promotion it moves to green. Blue's sessions end when it moves, and their clients sign in again on green. Then stop blue. UDP keeps working, since nothing stands between the clients and the servers.

### With HAProxy in front

Put both containers behind HAProxy with the PROXY protocol, as in [Run Several Servers Behind A Load Balancer](../run-several-servers-behind-a-load-balancer/), with green as the backup, so every connection reaches blue while it is up:

```text
backend ocserv
    option redispatch
    retries 3
    server blue 192.0.2.31:4443 send-proxy-v2 check check-send-proxy inter 1s
    server green 192.0.2.32:4443 send-proxy-v2 check check-send-proxy inter 1s backup
```

Give both servers `PROXY_PROTOCOL=true`, `DTLS=false`, since HAProxy carries TCP only, and a `SERVER_DRAIN_MS` above the time HAProxy takes to mark a server down: with `inter 1s` and HAProxy's default of 3 failed checks, 3 s. Set the drain time on the **Load balancer** tab of **Settings**, and it reaches both servers.

After the promotion, stop blue, with a `stop_grace_period` at least 10 s above the drain time. Blue closes its port at once and keeps its sessions for the drain time, HAProxy sends every new connection to green, and when the drain ends blue's sessions end and their clients sign in again on green.

## 5. Remove the old container

On green's **Failover** page, **Remove** blue from the cluster's members. Its volume is left as it was; to use it again, remove its failover state and join with a new token.
