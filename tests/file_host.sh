#!/bin/sh
# Makes the Alpine container it runs in a file host for the checks of the
# portal's file pages, with openssh-server, openssh-keygen, samba-server and
# samba-common-tools installed: the account filer and its folder /srv/team, over
# SFTP on port 22 and over SMB as the share team on port 445. The folder has
# what file_share.py needs: links to /srv/outside, whose file the account may
# write too, a web page, a picture and a text with scripts in them, and a file
# whose name has a line break and a header in it.
#
# file_host.sh PASSWORD
set -eu

password=$1
team=/srv/team
outside=/srv/outside

adduser -D -s /bin/sh filer
echo "filer:$password" | chpasswd 2>/dev/null

mkdir -p "$team/plans/2026" "$outside"
echo 'The plan for 2026.' >"$team/plans/2026/plan.txt"
echo 'kept' >"$team/kept.txt"
echo 'outside the share' >"$outside/secret.txt"
ln -s "$outside" "$team/to-outside"
ln -s "$outside/secret.txt" "$team/to-secret"
script='<script>document.title = "ran"</script>'
echo "$script" >"$team/page.html"
echo "$script" >"$team/markup.txt"
echo "<svg xmlns=\"http://www.w3.org/2000/svg\">$script</svg>" >"$team/picture.svg"
echo 'named' >"$team/$(printf 'header"\r\nSet-Cookie: planted=1\r\n\r\n.txt')"
chown -R filer:filer "$team" "$outside"

cat >/etc/samba/smb.conf <<'EOF'
[global]
  server role = standalone server
  server min protocol = SMB3
  disable netbios = yes
  load printers = no
  printing = bsd

[team]
  path = /srv/team
  valid users = filer
  read only = no
EOF
printf '%s\n%s\n' "$password" "$password" | smbpasswd -s -a filer >/dev/null
smbd -D

ssh-keygen -A >/dev/null
netstat -ltn | grep -q ':22 ' || /usr/sbin/sshd

for _ in $(seq 1 100); do
    [ "$(netstat -ltn | grep -cE '^tcp +[0-9]+ +[0-9]+ [0-9.]+:(22|445) ')" = 2 ] && exit 0
    sleep 0.2
done
echo 'the SFTP or the SMB server does not listen' >&2
netstat -ltn >&2
exit 1
