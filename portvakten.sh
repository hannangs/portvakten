#!/bin/bash
#
# Portvakten - enkel brute-force-detektor för SSH (MVP)
# Läser en loggfil, räknar misslyckade SSH-inloggningar per IP
# och flaggar de IP-adresser som överskrider ett tröskelvärde.
#
# Användning: ./portvakten.sh [LOGGFIL] [TRÖSKEL]
#   LOGGFIL  sökväg till loggfil                 (standard: /var/log/auth.log)
#   TRÖSKEL  antal misslyckade försök innan larm (standard: 5)
#
# Author: <hannangs>

# --- Indata med standardvärden ---
LOGFIL="${1:-/var/log/auth.log}"
TROSKEL="${2:-5}"

# --- Validering: finns filen? ---
if [ ! -f "$LOGFIL" ]; then
    echo "[FEL] Loggfilen hittades inte: $LOGFIL"
    exit 1
fi

# --- Banner ---
echo "=================================================="
echo " PORTVAKTEN - SSH Brute-Force Detektor"
echo " Loggfil: $LOGFIL | Tröskel: $TROSKEL försök"
echo "=================================================="
echo ""

# --- Analys ---
# 1. Filtrera misslyckade inloggningar
# 2. Plocka ut IP efter "from" (skydd mot log injection)
# 3. Räkna försök per IP, flest först
# 4. Flagga de som är över tröskelvärdet
grep "Failed password" "$LOGFIL" \
  | grep -oP 'from \K[0-9.]+' \
  | sort | uniq -c | sort -rn \
  | while read -r antal ip; do
        if [ "$antal" -gt "$TROSKEL" ]; then
            echo "[!] Misstänkt angripare: $ip  ($antal misslyckade försök)"
        fi
    done

echo ""
echo "[*] Analys klar."
