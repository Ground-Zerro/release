#!/bin/sh

if [ "$LOGNAME" != "root" ]; then
  echo ""
  echo "    Вы вошли как \"$LOGNAME\""
  echo ""
  echo "    Не используйте вход через CLI для установки HydraRoute,"
  echo "    подключитесь напрямую к Entware."
  echo ""
  echo "    Установка прервана..."
  echo ""
  exit 1
fi

FEED_CONF="/opt/etc/opkg/customfeeds.conf"
NEW_BASE="https://git.zerrolabs.org/Ground-Zerro/release/pages/keenetic/"
OLD_BASE="https://ground-zerro.github.io/release/keenetic/"

smartdns_cleanup() {
  [ -e /opt/sbin/hrweb-dns ] || [ -e /opt/etc/init.d/S09hrweb-dns ] || [ -f /opt/lib/opkg/info/smartdns-webui.control ] \
    || pidof hrweb-dns smartdns-webui > /dev/null 2>&1 || return 0
  echo "Removing smartdns-based DNS resolver (hrweb-dns, smartdns-webui)..."
  /opt/etc/init.d/S99hrweb stop > /dev/null 2>&1
  for signal in TERM KILL; do
    killall -$signal hrweb-dns smartdns-webui > /dev/null 2>&1
    i=0
    while pidof hrweb-dns smartdns-webui > /dev/null 2>&1 && [ $i -lt 50 ]; do
      usleep 100000
      i=$((i + 1))
    done
  done
  if ndmc -c "show running-config" 2>/dev/null | grep -q '^opkg dns-override' \
    && ! grep -qE '^ *[0-9]+: [0-9A-F]+:0035 [0-9A-F]+:[0-9A-F]+ 07 ' /proc/net/udp /proc/net/udp6 2>/dev/null; then
    echo "Returning DNS to Keenetic..."
    ndmc -c "no opkg dns-override" > /dev/null 2>&1
    ndmc -c "system configuration save" > /dev/null 2>&1
  fi
  [ -f /opt/lib/opkg/info/smartdns-webui.control ] && opkg remove smartdns-webui
  rm -rf \
    /opt/sbin/hrweb-dns* /opt/etc/init.d/S09hrweb-dns /opt/etc/init.d/S10smartdns-webui /opt/bin/smartdns-webui \
    /opt/etc/smartdns-webui /opt/var/lib/smartdns-webui \
    /opt/etc/HydraRoute/dns/smartdns.conf /opt/etc/HydraRoute/dns/lists \
    /var/run/hrweb-dns.pid /var/run/hrweb-dns.sock /var/run/smartdns-webui* /tmp/hrweb-dns.log* \
    /tmp/smartdns* /var/log/smartdns /var/cache/smartdns /var/lib/smartdns
}

if [ ! -d "/opt/etc/opkg" ]; then
  mkdir -p /opt/etc/opkg
fi

if [ -f "$FEED_CONF" ] && grep -q "$OLD_BASE" "$FEED_CONF" 2>/dev/null; then
  echo "Old repository found. Replacing with new source..."
  sed -i "s|$OLD_BASE|$NEW_BASE|g" "$FEED_CONF"
  echo "Updating package list after repository replacement..."
  opkg update
fi

echo "Installing wget with HTTPS support..."
opkg update
opkg install wget-ssl

echo "Detecting system architecture (via opkg)..."
ARCH=$(opkg print-architecture | awk '
  /^arch/ && $2 !~ /_kn$/ && $2 ~ /-[0-9]+\.[0-9]+$/ {
    print $2; exit
  }'
)

if [ -z "$ARCH" ]; then
  echo "Failed to detect architecture."
  exit 1
fi

case "$ARCH" in
  aarch64-3.10)
    FEED_URL="${NEW_BASE}aarch64-k3.10"
    ;;
  mipsel-3.4)
    FEED_URL="${NEW_BASE}mipselsf-k3.4"
    ;;
  mips-3.4)
    FEED_URL="${NEW_BASE}mipssf-k3.4"
    ;;
  *)
    echo "Unsupported architecture: $ARCH"
    exit 1
    ;;
esac

echo "Architecture: $ARCH"
echo "Selected feed: $FEED_URL"

FEED_LINE="src/gz ground-zerro $FEED_URL"

if grep -qxF "$FEED_LINE" "$FEED_CONF" 2>/dev/null; then
  echo "Repository already present in $FEED_CONF. Skipping."
else
  if [ -f "$FEED_CONF" ] && grep -q "^src/gz ground-zerro " "$FEED_CONF" 2>/dev/null; then
    echo "Replacing existing ground-zerro entry with correct architecture..."
    sed -i "/^src\/gz ground-zerro /d" "$FEED_CONF"
  fi
  echo "Adding repository to $FEED_CONF..."
  echo "$FEED_LINE" >> "$FEED_CONF"
fi

echo "Updating package list with custom feed..."
opkg update

echo "Downloading HydraRoute packages..."
CACHE=/opt/tmp/hydraroute-install
rm -rf "$CACHE"
mkdir -p "$CACHE/copy"
trap 'rm -rf "$CACHE"' EXIT
(cd "$CACHE/copy" && opkg --cache "$CACHE" download hrneo hrweb hrdns) || {
  echo "Пакеты не скачаны: репозиторий недоступен или установлена более новая версия."
  echo "Ничего не изменено."
  exit 1
}
rm -rf "$CACHE/copy"

trap '' HUP
smartdns_cleanup

echo "Installing HydraRoute package..."
LOG=/tmp/hydraroute-install.log
echo "Если соединение оборвётся, установка продолжится, журнал – $LOG"
opkg --cache "$CACHE" install hrneo hrweb hrdns > "$LOG" 2>&1
RC=$?
cat "$LOG"
[ $RC -eq 0 ] || { echo "Installation failed."; exit 1; }

SCRIPT="$0"
if [ -f "$SCRIPT" ]; then
  echo "- Cleaning up installer script..."
  rm "$SCRIPT"
fi

echo "Setup complete."
