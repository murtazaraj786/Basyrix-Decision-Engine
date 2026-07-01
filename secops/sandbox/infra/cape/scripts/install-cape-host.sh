#!/usr/bin/env bash
set -euo pipefail

CAPE_USER="${CAPE_USER:-cape}"
TOOLS_DIR="${TOOLS_DIR:-/opt/cape-tools}"
CAPE_SCRIPT_URL="${CAPE_SCRIPT_URL:-https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/installer/cape2.sh}"
INSTALL_VBOX_EXT_PACK="${INSTALL_VBOX_EXT_PACK:-0}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script with sudo."
  exit 1
fi

apt-get update
apt-get install -y curl wget git python3 python3-pip virtualbox tcpdump

if [ "$INSTALL_VBOX_EXT_PACK" = "1" ]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y virtualbox-ext-pack
fi

mkdir -p "$TOOLS_DIR"
cd "$TOOLS_DIR"

if [ ! -f cape2.sh ]; then
  curl -fsSL "$CAPE_SCRIPT_URL" -o cape2.sh
fi

chmod a+x cape2.sh

echo "Installing CAPE. This can take a while."
./cape2.sh base "$CAPE_USER" | tee cape.log

echo ""
echo "CAPE install requested. Reboot this Ubuntu host before configuring guests."
echo "After reboot, use: sudo su - $CAPE_USER -c /bin/bash"
