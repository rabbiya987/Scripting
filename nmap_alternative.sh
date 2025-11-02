#!/usr/bin/env bash
set -euo pipefail

# auto_manual_check.sh
# Usage: ./auto_manual_check.sh <target> 
# Example: ./auto_manual_check.sh acm-sigsac.vercel.app

TARGET="$1"
if [ -z "${TARGET:-}" ]; then
  echo "Usage: $0 <target-ip-or-hostname>"
  exit 1
fi

# Tools required: nmap, zgrab2, jq
for cmd in nmap zgrab2 jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: $cmd is not installed or not in PATH. Install it and retry."
    exit 2
  fi
done

# Create workdir
SAFE_NAME=$(echo "$TARGET" | tr '/:' '_' )
OUTDIR="scan_results_${SAFE_NAME}_$(date +%Y%m%d%H%M%S)"
mkdir -p "$OUTDIR"
echo "[*] Output directory: $OUTDIR"

# Resolve IP (if hostname)
RESOLVED_IP="$TARGET"
if [[ "$TARGET" =~ [a-zA-Z] ]]; then
  # attempt DNS resolution (first A record)
  IP=$(getent hosts "$TARGET" | awk '{print $1}' | head -n1 || true)
  if [ -n "$IP" ]; then
    RESOLVED_IP="$IP"
    echo "[*] Resolved $TARGET -> $RESOLVED_IP"
  else
    echo "[!] Warning: could not resolve '$TARGET' via getent. Zgrab2 will accept hostname input but some modules expect IP."
    RESOLVED_IP="$TARGET"
  fi
fi

# Nmap params - adjust if you want SYN scans (-sS) or more aggressive timing - requires sudo for -sS
NMAP_SCAN="nmap -Pn -p 0-1023 -T4 --open -oG - $TARGET"
echo "[*] Running nmap to find open ports (0-1023)..."
echo "[*] Command: $NMAP_SCAN"
PORTS_RAW=$(eval $NMAP_SCAN | grep -E '^Host:' || true)

if [ -z "$PORTS_RAW" ]; then
  echo "[*] No hosts found in nmap output. Exiting."
  exit 0
fi

# Parse open ports
OPEN_PORTS=$(eval $NMAP_SCAN | awk '/Ports:/{print $0}' | sed -E 's/.*Ports: //' | tr ',' '\n' | awk -F'/' '{print $1}' | sort -n -u)
if [ -z "$OPEN_PORTS" ]; then
  echo "[*] No open ports found in 0-1023 for $TARGET"
  exit 0
fi

echo "[*] Open ports detected:"
echo "$OPEN_PORTS" | tr '\n' ' '
echo

# helper: decide zgrab2 module by port (expand mapping as needed)
choose_module() {
  local port=$1
  case "$port" in
    20|21) echo "ftp" ;;
    22) echo "ssh" ;;
    23) echo "banner" ;;        # telnet - simple banner
    25) echo "smtp" ;;
    53) echo "banner" ;;        # DNS - banner can be used but limited
    67|68) echo "banner" ;;     # DHCP - usually not reachable
    69) echo "banner" ;;        # TFTP
    80) echo "http" ;;
    110) echo "pop3" ;;
    143) echo "imap" ;;
    161|162) echo "banner" ;;
    389) echo "ldap" ;;
    443) echo "tls" ;;          # TLS/HTTPS
    465|587|25) echo "smtp" ;;
    993) echo "imap" ;;
    995) echo "pop3" ;;
    3306) echo "mysql" ;;
    3389) echo "banner" ;;      # RDP - banner grab rarely useful
    5900) echo "banner" ;;      # VNC
    6379) echo "redis" ;;
    8080) echo "http" ;;
    *) echo "banner" ;;         # generic fallback for unknown ports
  esac
}

# For each open port, run the zgrab2 module chosen
RESULT_FILES=()
INPUT_TMP="$OUTDIR/zg_input.csv"
> "$INPUT_TMP"

# prepare input lines: zgrab2 accepts "IP" or "IP,DOMAIN". Prefer using TARGET as domain if provided.
if [[ "$RESOLVED_IP" =~ [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ]] && [[ "$TARGET" =~ [a-zA-Z] ]]; then
  # we have both an IP and a hostname -> use "IP,HOSTNAME" so SNI/Host header is correct
  USE_DOMAIN=1
else
  USE_DOMAIN=0
fi

for port in $OPEN_PORTS; do
  echo "[*] Preparing scan for port: $port"
  # create input for zgrab2
  if [ "$USE_DOMAIN" -eq 1 ]; then
    echo "${RESOLVED_IP},${TARGET}" >> "$INPUT_TMP"
  else
    echo "${RESOLVED_IP}" >> "$INPUT_TMP"
  fi
done

# Remove duplicate lines
sort -u -o "$INPUT_TMP" "$INPUT_TMP"

# Now run zgrab2 per-port using the chosen module, saving outputs per port
for port in $OPEN_PORTS; do
  module=$(choose_module "$port")
  outfile="$OUTDIR/zgrab_${port}_${module}.json"
  echo "[*] Running zgrab2 module='$module' on ${RESOLVED_IP}:$port -> $outfile"

  # Build module command - pass the input file and port; many modules auto-use domain if given in input CSV
  case "$module" in
    http)
      zgrab2 http --input-file="$INPUT_TMP" --port "$port" --allow-redirects --output-file="$outfile" || true
      ;;
    tls)
      zgrab2 tls --input-file="$INPUT_TMP" --port "$port" --output-file="$outfile" || true
      ;;
    ssh)
      zgrab2 ssh --input-file="$INPUT_TMP" --port "$port" --output-file="$outfile" || true
      ;;
    ftp)
      zgrab2 ftp --input-file="$INPUT_TMP" --port "$port" --output-file="$outfile" || true
      ;;
    smtp)
      zgrab2 smtp --input-file="$INPUT_TMP" --port "$port" --output-file="$outfile" || true
      ;;
    pop3)
      zgrab2 pop3 --input-file="$INPUT_TMP" --port "$port" --output-file="$outfile" || true
      ;;
    imap)
      zgrab2 imap --input-file="$INPUT_TMP" --port "$port" --output-file="$outfile" || true
      ;;
    mysql)
      zgrab2 mysql --input-file="$INPUT_TMP" --port "$port" --output-file="$outfile" || true
      ;;
    redis)
      zgrab2 redis --input-file="$INPUT_TMP" --port "$port" --output-file="$outfile" || true
      ;;
    banner)
      # generic banner probe (grabs raw response)
      zgrab2 banner --input-file="$INPUT_TMP" --port "$port" --output-file="$outfile" || true
      ;;
    *)
      # fallback to banner for unknown modules
      zgrab2 banner --input-file="$INPUT_TMP" --port "$port" --output-file="$outfile" || true
      ;;
  esac

  RESULT_FILES+=("$outfile")
done

# Combine all zgrab2 JSONs into one array
echo "[*] Combining results into $OUTDIR/final_results.json"
jq -s '.' "${RESULT_FILES[@]}" > "$OUTDIR/final_results.json"

# Produce a compact CSV summary (port, module, important fields)
CSV_SUMMARY="$OUTDIR/summary.csv"
echo "port,module,ip,service_info,extra" > "$CSV_SUMMARY"

for f in "${RESULT_FILES[@]}"; do
  # extract port and module from filename zgrab_<port>_<module>.json
  base=$(basename "$f")
  port=$(echo "$base" | awk -F'[_]' '{print $2}')
  module=$(echo "$base" | awk -F'[_]' '{print $3}' | sed 's/\.json$//')

  # attempt to extract a meaningful one-line summary depending on module
  case "$module" in
    http)
      # HTTP: status and Server header and title (if present)
      jq -r --arg p "$port" --arg m "$module" '
        .[]? |
        (.ip // "") as $ip |
        ( (.data.http.result.response.status_code // "") | tostring ) as $status |
        ( (.data.http.result.response.headers.Server // "") ) as $server |
        ( (.data.http.result.response.body? | tostring) // "" ) as $body |
        [$status,$server,$ip,$body] | @csv
      ' "$f" | while IFS= read -r line; do
        # map to CSV columns: port,module,ip,service_info,extra
        status=$(echo "$line" | awk -F',' '{print $1}' | tr -d '"')
        server=$(echo "$line" | awk -F',' '{print $2}' | tr -d '"')
        ip=$(echo "$line" | awk -F',' '{print $3}' | tr -d '"')
        extra=$(echo "$line" | cut -d, -f4- | sed 's/^"//' | sed 's/"$//')
        echo "${port},${module},${ip},\"status=${status}; server=${server}\",\"${extra}\"" >> "$CSV_SUMMARY"
      done
      ;;
    tls)
      # TLS: cert CN and expiry
      jq -r --arg p "$port" --arg m "$module" '
        .[]? |
        (.ip // "") as $ip |
        (.data.tls.result.server_certificates.certificate.parsed.subject.common_name // "") as $cn |
        (.data.tls.result.server_certificates.certificate.parsed.validity.end // "") as $expiry |
        [$ip,$cn,$expiry] | @csv
      ' "$f" | while IFS= read -r line; do
        ip=$(echo "$line" | awk -F',' '{print $1}' | tr -d '"')
        cn=$(echo "$line" | awk -F',' '{print $2}' | tr -d '"')
        expiry=$(echo "$line" | awk -F',' '{print $3}' | tr -d '"')
        echo "${port},${module},${ip},\"cert_cn=${cn}\",\"expiry=${expiry}\"" >> "$CSV_SUMMARY"
      done
      ;;
    ssh)
      jq -r --arg p "$port" --arg m "$module" '
        .[]? |
        (.ip // "") as $ip |
        (.data.ssh.banner // "") as $banner |
        [$ip,$banner] | @csv
      ' "$f" | while IFS= read -r line; do
        ip=$(echo "$line" | awk -F',' '{print $1}' | tr -d '"')
        banner=$(echo "$line" | awk -F',' '{print $2}' | sed 's/^"//' | sed 's/"$//')
        echo "${port},${module},${ip},\"banner=${banner}\",\"\"" >> "$CSV_SUMMARY"
      done
      ;;
    *)
      # generic fallback: try to pick banner or raw data
      jq -r --arg p "$port" --arg m "$module" '
        .[]? |
        (.ip // "") as $ip |
        ( .data? // . ) as $d |
        ( ($d | .. | objects | .banner? // empty) // "" ) as $banner |
        [$ip,$banner] | @csv
      ' "$f" | while IFS= read -r line; do
        ip=$(echo "$line" | awk -F',' '{print $1}' | tr -d '"')
        info=$(echo "$line" | awk -F',' '{print $2}' | sed 's/^"//' | sed 's/"$//')
        echo "${port},${module},${ip},\"info=${info}\",\"\"" >> "$CSV_SUMMARY"
      done
      ;;
  esac
done

echo "[*] Done."
echo "[*] Results directory: $OUTDIR"
echo "[*] Combined JSON: $OUTDIR/final_results.json"
echo "[*] Summary CSV: $CSV_SUMMARY"
