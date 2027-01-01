#!/bin/sh

if [ "$LOGNAME" != "root" ]; then
  echo "Вы вошли как \"$LOGNAME\". Установка через CLI роутера не поддерживается,"
  echo "подключитесь напрямую к Entware. Установка прервана."
  exit 1
fi

FEED_BASE="https://git.zerrolabs.org/Ground-Zerro/release/pages/keenetic"
FEED_CONF="/opt/etc/opkg/customfeeds.conf"

case "$(opkg print-architecture)" in
  *aarch64-3.10*) FEED_DIR="aarch64-k3.10" ;;
  *mipsel-3.4*) FEED_DIR="mipselsf-k3.4" ;;
  *mips-3.4*) FEED_DIR="mipssf-k3.4" ;;
  *) echo "Архитектура роутера не поддерживается."; exit 1 ;;
esac

FEED_LINE="src/gz ground-zerro $FEED_BASE/$FEED_DIR"

if ! grep -qxF "$FEED_LINE" "$FEED_CONF" 2>/dev/null; then
  mkdir -p "${FEED_CONF%/*}"
  OTHER_FEEDS="$(grep -v '^src/gz ground-zerro ' "$FEED_CONF" 2>/dev/null)"
  printf '%s\n' "$OTHER_FEEDS" "$FEED_LINE" > "$FEED_CONF"
fi

trap '' HUP
if opkg install wget-ssl && opkg update && opkg install hrneo hrweb hrdns; then
  echo "Hydra Route установлен."
else
  echo "Установка не удалась."
  exit 1
fi
