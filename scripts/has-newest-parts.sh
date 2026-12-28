#!/bin/sh
# Whether a published image has the strongSwan and the Suricata that a build
# takes today: strongSwan's newest release, and the Suricata that the
# Dockerfile's suricata stage picks from Alpine's packages, which is built
# here for that. Prints both pairs. Exits 0 when they are the same, and 1
# when they differ or one of them cannot be read. Used by the daily check of
# the publish workflow.
#
#   has-newest-parts.sh <image> [<container engine>]
set -eu

image=${1:?usage: has-newest-parts.sh <image> [<container engine>]}
engine=${2:-docker}
repository=${REPOSITORY:-$(cd "$(dirname "$0")/.." && pwd)}

# strongSwan prints its version only with a configuration file it can read.
published=$("$engine" run --rm --network none --entrypoint sh "$image" -c '
    : >/tmp/empty
    STRONGSWAN_CONF=/tmp/empty /usr/lib/strongswan/charon --version
    suricata -V')
newest=$(sh "$repository/scripts/latest-version.sh" strongswan)
"$engine" build --quiet --target suricata --tag openconnect-suricata-today "$repository" >/dev/null
suricata=$("$engine" run --rm --network none openconnect-suricata-today /out/usr/bin/suricata -V)
today=$(printf 'strongSwan %s\n%s' "$newest" "$suricata")

printf 'published:\n%s\na build today:\n%s\n' "$published" "$today"
[ "$published" = "$today" ]
