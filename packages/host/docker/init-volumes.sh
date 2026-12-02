#!/bin/sh
# One-shot root setup for the hardened volumes. The long-running services are
# not this process. Each secret directory is mode 0700 and owned by the service
# that is allowed to read it.
set -eu
install_private() {
  owner="$1"
  dir="$2"
  mkdir -p "$dir"
  chown "$owner:2770" "$dir"
  chmod 700 "$dir"
}
install_private 2005 /var/lib/vvp
chmod 2770 /var/lib/vvp
install_private 2006 /var/lib/vvp-signer
install_private 2007 /var/lib/vvp-trustee
install_private 2002 /var/lib/vvp-witness
install_private 2001 /var/lib/vvp-board
# The election directory is group-writable so each role can create its own
# files. Secret files are still created mode 0600 by the process that owns them.
chmod 2770 /var/lib/vvp
