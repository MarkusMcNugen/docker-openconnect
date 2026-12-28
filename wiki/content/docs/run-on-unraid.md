---
title: Run The Image On Unraid
weight: 1
aliases: [/docs/how-to/run-on-unraid/]
---

[Unraid](https://unraid.net) is an operating system for home servers. It installs and runs Docker containers from its web page. For this image, there is a template that already contains the correct settings.

## 1. Install the container

1. Open the web page of your Unraid server, and select the tab **Apps**. If it asks you to install **Community Applications**, do this first.
2. Search for `openconnect`, and select **Install** at the app from MarkusMcNugen's repository.
3. Fill in these fields. You can keep the values of the other fields:

   | Field | What you enter |
   |---|---|
   | **VPN name** | The name at which your users connect to the VPN, such as `vpn.example.com`. In your DNS, this name must point to the public address of your router. |
   | **Admin panel** | Enter `true` to manage the server in your browser. The next steps on this page use the panel. |
   | **Panel address** | The address of your Unraid server in your network, such as `192.168.1.10`. The panel opens only at this address. If the field is empty, the panel opens only at the name of the VPN. |
   | **Panel networks** | Your own network, such as `192.168.1.0/24`. Only computers in this network and connected VPN clients can open the panel. |
   | **User portal** | Enter `true` if your users should have their own page, on which they can open web apps and remote desktops, for example. You can also turn it on later. |

4. Select **Apply**. Unraid downloads the image and starts the container.

## 2. Open the port in your router

VPN clients connect to port 4443, with TCP and with UDP. In your router, forward port 4443 for both protocols to port 4443 of your Unraid server. Use the same number everywhere, because the server tells the clients the number of its UDP port.

If your users should open the user portal from the internet, also forward TCP ports 8444 and 8448. Do not forward port 8443 of the admin panel.

## 3. Sign in to the admin panel

1. On the tab **Docker** of the Unraid page, select the icon of the container, and then **Logs**.
2. Look for the line with `one-time password`. It contains the first password of the user `admin`.
3. Open the panel in your browser at `https://192.168.1.10:8443/`, with the address of your own Unraid server. The browser shows a warning, because the server has created its certificate itself. Continue to the page.
4. Sign in as `admin`. The panel asks you to choose a new password.

Continue with [First Steps](https://docs.ocpanel.app/docs/get-started/first-steps/) in the manual. There you add a user and connect a device.

## Add a user without the admin panel

If you do not use the panel, add users with a command:

1. On the tab **Docker**, select the icon of the container, and then **Console**.
2. Run this command. It adds the user `alice` and asks for the password twice:

   ```bash
   ocpasswd -c /config/ocpasswd alice
   ```

## Use your home network through the VPN

Devices that are connected to the VPN can also open the computers in your home network, and the Unraid server itself. They use the same addresses as at home, such as `192.168.1.10`.

By default, the devices send all their internet traffic through the VPN too. If only the traffic to your home network should go through the VPN, edit the container and select **Show more settings**. Then enter `split-include` in the field **Tunnel mode**, and your network in the field **Tunnel routes**, such as `192.168.1.0/24`. [Tunnel Only Some Networks](https://docs.ocpanel.app/docs/network-and-firewall/tunnel-only-some-networks/) explains this setting.

## Connect your network with another network

A router in the other network can connect to your server as a VPN client. All computers behind the router can then use the connection. [Connect Sites Through The VPN](https://docs.ocpanel.app/docs/network-and-firewall/connect-sites-through-the-vpn/) explains how you set this up.

IPsec tunnels to other gateways do not work on Unraid. They need XFRM interfaces, a function of the Linux kernel that is missing in the kernel of Unraid. We checked this with Unraid's kernel 6.18.60.

## Add the container without the template

You can also add the container yourself, with **Add Container** on the tab **Docker**. Use these settings:

| Setting | Value |
|---|---|
| **Repository** | `markusmcnugen/openconnect` |
| **Network Type** | Bridge |
| **Privileged** | Off. The container does not need these rights. |
| **Port, TCP and UDP** | `4443` for the container and for the host |
| **Ports of the admin panel, the portal and its web apps, TCP** | `8443`, `8444` and `8448`, each with the same number for the host |
| **Path** `/config` | `/mnt/user/appdata/openconnect` |
| **Variable** `SRV_CN` | The name at which your users connect |
| **Variable** `PUID` | `99` |
| **Variable** `PGID` | `100` |

With the values for `PUID` and `PGID`, the files in the appdata folder belong to the user `nobody` and the group `users` of Unraid. You can then open the folder over the network. The files with keys and passwords stay closed for other users.

Turn on **Advanced View**, and enter this text in the field **Extra Parameters**. It gives the container the rights that it needs, and takes all others away:

```text
--device=/dev/net/tun --cap-drop=ALL --cap-add=CHOWN --cap-add=DAC_OVERRIDE --cap-add=FOWNER --cap-add=KILL --cap-add=NET_ADMIN --cap-add=NET_BIND_SERVICE --cap-add=NET_RAW --cap-add=SETGID --cap-add=SETUID --security-opt=no-new-privileges:true --read-only --tmpfs=/run --tmpfs=/tmp --sysctl=net.ipv4.ip_forward=1 --sysctl=net.ipv6.conf.all.forwarding=1 --sysctl=net.ipv6.conf.all.disable_ipv6=0 --sysctl=net.ipv6.conf.default.disable_ipv6=0
```
