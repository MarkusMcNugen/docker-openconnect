---
title: Upgrade From Version 1
weight: 3
aliases: [/docs/how-to/upgrade-from-1x/]
---

This page is for servers that still run version 1 of this image. If your server runs version 2 or 3, follow the page [Update And Remove](https://docs.ocpanel.app/docs/get-started/update-and-remove/) in the manual instead.

Version 1 stored the configuration of ocserv in the file `ocserv.conf` in the data folder. Newer versions create this file again at each start, from the variables in your compose file and the settings in the admin panel. This page explains what happens to your old file, and what you may have to change.

## Install the new version

1. Make a copy of the data folder. This is the folder on your computer that the container uses as `/config`.
2. Compare your compose file with the one in [Install With Docker](https://docs.ocpanel.app/docs/get-started/install-with-docker/), and take over the rights of the container from there. Keep your own data folder, ports and variables.
3. Download the new image, and start the container again:

   ```bash
   docker compose pull
   docker compose up -d
   ```

Your users, certificates and keys stay the same. Your users connect with the same password as before, and their VPN clients do not show a new warning.

## What happens to your old files

| Your old files | What the new version does |
|---|---|
| You have never changed `ocserv.conf`. | The container renames the file to `ocserv.conf.legacy`. It creates a new configuration from your variables and uses the new default settings. |
| You have changed `ocserv.conf`. | The container uses your file as the complete configuration. Your variables have no effect on it. At each start, the container writes a warning about this into its log. |
| You have set `POWER_USER` to `true`. | The container uses your `ocserv.conf`, as before. |
| You have never changed `connect.sh` and `disconnect.sh`. | The container renames both files, for example to `connect.sh.legacy`. It does not need them any more, because it writes all connections into its log itself. |
| You have changed `connect.sh` or `disconnect.sh`. | The container runs your script each time a user connects or disconnects, and writes a warning into its log. To stop the warning, move the script into the folder `hooks` in the data folder. |

To find out whether you have changed a file, the container compares it with the files that version 1 contained. It ignores the lines that version 1 changed itself: the ports, `dns`, `route` and `split-dns`.

## Use the new default settings

If you have changed `ocserv.conf`, your server still uses the settings of version 1, such as its older encryption. Follow these steps to use the new default settings:

1. Write down what you have changed in `ocserv.conf`.
2. Enter each change again as a variable or in the file `ocserv-extra.conf`. [Customize ocserv](https://docs.ocpanel.app/docs/server/customize-ocserv/) explains both ways.
3. Rename `ocserv.conf` in the data folder, for example to `ocserv.conf.old`.
4. Restart the container with `docker restart openconnect`.

## What else is different

- **Rights of the container**: The container does not need `--privileged` any more. [Requirements](https://docs.ocpanel.app/docs/get-started/requirements/) lists the rights that it needs.
- **Memory**: The image now contains [Suricata](https://docs.ocpanel.app/docs/protection/detect-intrusions-with-suricata/), which looks for attacks in the traffic of the VPN clients. Suricata needs about 0.5 GB of memory. If your computer has little memory, you can turn Suricata off.
- **Variables**: The variables of version 1 work as before. These are `LISTEN_PORT`, `DNS_SERVERS`, `TUNNEL_MODE`, `TUNNEL_ROUTES`, `SPLIT_DNS_DOMAINS`, `POWER_USER`, and the variables for certificates, whose names begin with `CA_` and `SRV_`.
- **DNS servers**: If you have not set `DNS_SERVERS`, VPN clients now use the DNS servers of Quad9 and Cloudflare, `9.9.9.9` and `1.1.1.1`.
- **Devices per user**: Each user can connect up to 4 devices at the same time. If your users need more, set the variable `MAX_SAME_CLIENTS` to a higher number.
- **Connections between VPN clients**: The devices of your users cannot connect to each other any more. To allow this again, set the variable `CLIENT_TO_CLIENT` to `true`.
