---
title: Offer Groups At Sign-in
weight: 5
---

A user in several groups gets the settings of the first group the password file lists for them. Offer groups at sign-in and the sign-in form lists them, so such a user picks one and gets that group's routes, DNS servers and limits for the session. A user who picks a group they are not in is refused, and ocserv's log names the group they asked for.

## From the admin panel

On **Groups**, an owner opens **Sign-in choice** on a group's card, sets **Offer this group** to **Yes** and, when the group's own name would mean little to users, types the **Name users see**, such as Staff network for the group staff. Each card shows under **At sign-in** whether the group is offered and under what name.

![The sign-in choice for the group staff, offered as Staff network](/images/panel/groups-sign-in.png)

The whole list is also on the **Groups at sign-in** tab of **Settings**. Changes apply with a reload, so connected users stay connected, and users see them the next time they sign in.

## From the command line

```yaml
    environment:
      SIGN_IN_GROUPS: "staff[Staff network], guests"
```

`SIGN_IN_GROUPS` lists the groups, separated by commas, each followed straight away by the name users see in brackets when it should differ from the group's own. Set in the environment, it overrides the panel, which then shows the list grayed out and leaves **Sign-in choice** off the Groups page. ocserv receives it as `select-group`.

A group's name and the name users see may take 100 bytes together, and a group shown by its own name counts it twice. ocserv writes each choice, with its markup, into a 128-byte buffer and would cut a longer one off, which would break the sign-in form for every user, so the container refuses to start with one and the panel refuses to save it.

## Reach a group at its own address

With `GROUP_BY_URL=true`, or **Reach a group at the server's address plus its name** on the Settings page, a client that opens the server's address plus a group's name, such as `https://vpn.example.com:4443/staff`, gets a sign-in form that offers that group alone. That suits a bookmark or a client profile per group. While Cisco client compatibility (`CISCO_COMPAT`) is on, as it is by default, ocserv keeps this on whatever the setting says, and the Settings page shows it on and grayed out.

## Pick a group with OpenConnect

```bash
sudo openconnect --authgroup=staff --user=alice --servercert=pin-sha256:... https://vpn.example.com:4443/
```

`--authgroup` names the group to pick. Without it, openconnect asks which one when the form offers more than one. Cisco Secure Client and AnyConnect show the list as a drop-down on their sign-in window.
