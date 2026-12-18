#!/bin/bash
#
# Portvakten - SSH brute-force-detektor
# Laser en loggfil, raknar misslyckade SSH-inloggningar per IP
# och flaggar de IP-adresser som overskrider ett troskelvarde.
#
# Author: Hannangs

VERSION="1.0.0"

# --- Standardvarden ---
LOGFIL="/var/log/auth.log"
TROSKEL=5

# --- Hjalptext ---
visa_hjalp() {
    cat <<HJALP
Portvakten $VERSION - SSH brute-force-detektor

Anvandning: ./portvakten.sh [FLAGGOR]

Flaggor:
  -f, --fil <sokvag>      Loggfil att analysera (standard: /var/log/auth.log)
  -t, --troskel <antal>   Antal misslyckade forsok innan larm (standard: 5)
  -v, --version           Visa version och avsluta
  -h, --help              Visa denna hjalptext och avsluta

Exempel:
  ./portvakten.sh -f test-auth.log -t 5
HJALP
}

# --- Tolka flaggor ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--fil)       LOGFIL="$2"; shift 2 ;;
        -t|--troskel)   TROSKEL="$2"; shift 2 ;;
        -v|--version)   echo "Portvakten $VERSION"; exit 0 ;;
        -h|--help)      visa_hjalp; exit 0 ;;
        *)
            echo "[FEL] Okand flagga: $1" >&2
            echo "Kor ./portvakten.sh --help for anvandning." >&2
            exit 1
            ;;
    esac
done

# --- Validering av indata ---
if [ ! -f "$LOGFIL" ]; then
    echo "[FEL] Loggfilen hittades inte: $LOGFIL" >&2
    exit 1
fi

if ! [[ "$TROSKEL" =~ ^[0-9]+$ ]]; then
    echo "[FEL] Troskelvardet maste vara ett positivt heltal: $TROSKEL" >&2
    exit 1
fi

# --- Banner ---
echo "=================================================="
echo " PORTVAKTEN $VERSION - SSH Brute-Force Detektor"
echo " Loggfil: $LOGFIL | Troskel: $TROSKEL forsok"
echo "=================================================="
echo ""

# --- Analys ---
grep "Failed password" "$LOGFIL" \
  | grep -oP 'from \K[0-9.]+' \
  | sort | uniq -c | sort -rn \
  | while read -r antal ip; do
        if [ "$antal" -gt "$TROSKEL" ]; then
            echo "[!] Misstankt angripare: $ip  ($antal misslyckade forsok)"
        fi
    done

echo ""
echo "[*] Analys klar."
