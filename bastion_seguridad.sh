#!/usr/bin/env bash
# =====================================================================
#  BASTIÓN DIGITAL - Fase 4: Seguridad perimetral, IDS y monitoreo
#  Responsable: Guillermo (Integrante 4)
#  Curso: Desarrollo de Soluciones de Software Libre - UNAMAD
#
#  Configura en un solo paso:
#    1. Firewall UFW (deny incoming / allow outgoing + reglas por servicio)
#    2. Suricata IDS (HOME_NET, interfaz y 4 reglas locales)
#    3. Script de monitoreo + Cron cada 5 minutos
#    4. Monitor en vivo de alertas con colores (ids_monitor)
#
#  Uso:   sudo bash bastion_seguridad.sh
# =====================================================================
set -euo pipefail

# ------------------- PARÁMETROS (ajustar si cambia la red) -----------
IFACE="enp0s8"                 # interfaz de la red interna
SERVER_IP="192.168.50.10"      # IP del servidor (HOME_NET)
LAN="192.168.50.0/24"          # red interna de la empresa
NAT_ADMIN="10.0.2.2"           # host NAT de VirtualBox para SSH admin
HOST_BLOQUEADO="192.168.50.99" # host sospechoso de prueba
SAMBA_DIR="/srv/samba"         # carpeta compartida (para medir disco)
# ---------------------------------------------------------------------

VERDE='\e[32m'; AMARILLO='\e[33m'; ROJO='\e[31m'; CIAN='\e[36m'; NC='\e[0m'
paso() { echo -e "\n${CIAN}==> $1${NC}"; }
ok()   { echo -e "${VERDE}[OK]${NC} $1"; }
warn() { echo -e "${AMARILLO}[AVISO]${NC} $1"; }
fail() { echo -e "${ROJO}[ERROR]${NC} $1"; exit 1; }

[[ $EUID -eq 0 ]] || fail "Ejecuta con sudo:  sudo bash $0"
ip link show "$IFACE" &>/dev/null || fail "No existe la interfaz $IFACE. Revisa con: ip -br a"

# ---------------------------------------------------------------------
paso "1/5 Instalando paquetes (ufw, suricata, jq)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ufw suricata jq >/dev/null
ok "Paquetes instalados"

# ---------------------------------------------------------------------
paso "2/5 Configurando firewall UFW"
ufw --force reset >/dev/null
ufw default deny incoming  >/dev/null
ufw default allow outgoing >/dev/null
ufw default deny routed    >/dev/null

# Primero SSH, para no perder la conexión remota al activar
ufw allow from "$NAT_ADMIN" to any port 22 proto tcp comment 'SSH NAT admin' >/dev/null
ufw allow from "$LAN"       to any port 22 proto tcp comment 'SSH LAN'       >/dev/null
ufw allow 80/tcp  comment 'HTTP redireccion' >/dev/null
ufw allow 443/tcp comment 'HTTPS WordPress'  >/dev/null
ufw allow from "$LAN" to any port 389 proto tcp comment 'OpenLDAP LAN'  >/dev/null
ufw allow from "$LAN" to any port 139 proto tcp comment 'Samba NetBIOS' >/dev/null
ufw allow from "$LAN" to any port 445 proto tcp comment 'Samba SMB'     >/dev/null
# MySQL (3306) NO se abre: solo lo usa WordPress dentro del servidor

ufw logging low >/dev/null
ufw --force enable >/dev/null
# El bloqueo va en la posición 1: UFW evalúa las reglas en orden
ufw insert 1 deny from "$HOST_BLOQUEADO" comment 'Host sospechoso prueba' >/dev/null
ok "UFW activo (deny incoming / allow outgoing)"

# ---------------------------------------------------------------------
paso "3/5 Configurando Suricata IDS"
YAML="/etc/suricata/suricata.yaml"
[[ -f "$YAML.bak" ]] || cp "$YAML" "$YAML.bak"   # respaldo del original

# HOME_NET = solo el servidor
sed -i -E "s|^(\s*)HOME_NET:.*|\1HOME_NET: \"[${SERVER_IP}/32]\"|" "$YAML"
# Interfaz de captura (af-packet, pcap, pfring)
sed -i -E "s#^(\s*)- interface: (eth0|enp[0-9a-z]+)\$#\1- interface: ${IFACE}#" "$YAML"
# Reglas locales
sed -i -E "s|^default-rule-path:.*|default-rule-path: /etc/suricata/rules|" "$YAML"
sed -i -E "s|^(\s*)- suricata\.rules$|\1- local.rules|" "$YAML"
grep -qE '^\s*- local\.rules' "$YAML" || \
  sed -i -E "/^rule-files:/a\  - local.rules" "$YAML"

# Archivo de interfaz del servicio (Ubuntu/Debian)
[[ -f /etc/default/suricata ]] && sed -i -E "s|^IFACE=.*|IFACE=${IFACE}|" /etc/default/suricata

mkdir -p /etc/suricata/rules
cat > /etc/suricata/rules/local.rules <<'EOF'
alert icmp any any -> $HOME_NET any (msg:"PING ICMP detectado"; itype:8; sid:1000001; rev:1; priority:3;)
alert tcp any any -> $HOME_NET 80 (msg:"Acceso HTTP detectado hacia portal"; flags:S; sid:1000002; rev:1; priority:2;)
alert tcp any any -> $HOME_NET 22 (msg:"Intento de conexion SSH detectado"; flags:S; sid:1000003; rev:1; priority:1;)
alert tcp any any -> $HOME_NET any (msg:"Posible escaneo de puertos SYN"; flags:S; threshold: type both, track by_src, count 10, seconds 5; sid:1000004; rev:1; priority:1;)
EOF

if suricata -T -c "$YAML" -q >/tmp/suricata_test.log 2>&1; then
  ok "Prueba de sintaxis de Suricata correcta (código 0)"
else
  cat /tmp/suricata_test.log
  fail "La configuración de Suricata tiene errores (respaldo en $YAML.bak)"
fi
systemctl enable suricata >/dev/null 2>&1
systemctl restart suricata
sleep 3
systemctl is-active --quiet suricata && ok "Suricata activo en $IFACE protegiendo $SERVER_IP" \
                                     || warn "Suricata no quedó activo: revisa 'journalctl -u suricata'"

# ---------------------------------------------------------------------
paso "4/5 Instalando monitor del servidor + Cron"
cat > /usr/local/bin/monitor_bastion.sh <<EOF
#!/usr/bin/env bash
# Monitor de Bastión Digital: recursos, servicios, alertas IDS y SSH
LOG="/var/log/bastion_monitor.log"
SAMBA_DIR="${SAMBA_DIR}"
EOF
cat >> /usr/local/bin/monitor_bastion.sh <<'EOF'
{
  echo "=== REPORTE BASTION DIGITAL | $(date '+%F %T') ==="
  CPU=$(cut -d' ' -f1 /proc/loadavg)
  RAM=$(free | awk '/Mem:/ {printf "%.0f", $3/$2*100}')
  DISCO=$(df / --output=pcent | tail -1 | tr -d ' ')
  if [[ -d "$SAMBA_DIR" ]]; then SMB=$(df "$SAMBA_DIR" --output=pcent | tail -1 | tr -d ' '); else SMB="n/d"; fi
  echo "CPU Load(1m): $CPU | RAM: ${RAM}% | Disco /: $DISCO | Samba: $SMB"

  for svc in slapd apache2 mysql smbd suricata; do
    if systemctl list-unit-files "${svc}.service" &>/dev/null && \
       systemctl list-unit-files "${svc}.service" | grep -q "$svc"; then
      if systemctl is-active --quiet "$svc"; then
        echo "[OK] Servicio $svc activo"
      else
        echo "[CRITICO] Servicio $svc caido"
      fi
    else
      echo "[INFO] Servicio $svc no instalado"
    fi
  done

  ALERTAS=$(grep -c '"event_type":"alert"' /var/log/suricata/eve.json 2>/dev/null || true)
  echo "Alertas acumuladas Suricata: ${ALERTAS:-0}"
  SSHF=$(grep -c 'Failed password' /var/log/auth.log 2>/dev/null || true)
  echo "Intentos SSH fallidos: ${SSHF:-0}"
} >> "$LOG"
EOF
chmod 755 /usr/local/bin/monitor_bastion.sh
touch /var/log/bastion_monitor.log

# Cron cada 5 minutos (sin duplicar si se ejecuta varias veces)
( crontab -l 2>/dev/null | grep -v monitor_bastion.sh || true
  echo "*/5 * * * * /usr/local/bin/monitor_bastion.sh" ) | crontab -
systemctl enable --now cron >/dev/null 2>&1 || true
/usr/local/bin/monitor_bastion.sh
ok "Monitor instalado y Cron programado cada 5 minutos"

# ---------------------------------------------------------------------
paso "5/5 Instalando monitor en vivo de alertas (ids_monitor)"
cat > /usr/local/bin/ids_monitor <<EOF
#!/usr/bin/env bash
IFACE="${IFACE}"; SERVER_IP="${SERVER_IP}"
EOF
cat >> /usr/local/bin/ids_monitor <<'EOF'
EVE="/var/log/suricata/eve.json"
echo -e "\e[1;32mMONITOR IDS SURICATA - BASTION DIGITAL (${IFACE})\e[0m"
echo -e "\e[90mServidor: ${SERVER_IP} | Ctrl+C para detener\e[0m\n"
n=0
tail -F -n0 "$EVE" 2>/dev/null | jq --unbuffered -r '
  select(.event_type=="alert") |
  [.timestamp, (.alert.severity|tostring), .alert.signature,
   .src_ip, ((.src_port // 0)|tostring), .dest_ip, ((.dest_port // 0)|tostring), .proto] | @tsv' |
while IFS=$'\t' read -r ts sev msg sip sport dip dport proto; do
  n=$((n+1)); ts="${ts:0:19}"; ts="${ts/T/ }"
  case "$sev" in
    1) c='\e[31m'; b='\e[41;30m'; t=' ALTA  ';;
    2) c='\e[33m'; b='\e[43;30m'; t=' MEDIA ';;
    *) c='\e[36m'; b='\e[46;30m'; t=' BAJA  ';;
  esac
  printf "${c}ALERTA #%03d\e[0m ${b}%s\e[0m \e[90m%s\e[0m  %s  %s:%s -> %s:%s [%s]\n" \
         "$n" "$t" "$ts" "$msg" "$sip" "$sport" "$dip" "$dport" "$proto"
done
EOF
chmod 755 /usr/local/bin/ids_monitor
ok "Comando 'sudo ids_monitor' disponible"

# ---------------------------------------------------------------------
echo -e "\n${VERDE}=============================================================${NC}"
echo -e "${VERDE}  FASE 4 ACTIVADA - Bastión Digital${NC}"
echo -e "${VERDE}=============================================================${NC}"
ufw status numbered
echo -e "\nSuricata: $(systemctl is-active suricata)  |  Cron: $(systemctl is-active cron)"
echo -e "\nÚltimo reporte del monitor:"
tail -n 9 /var/log/bastion_monitor.log
cat <<EOF

Comandos útiles para la exposición:
  sudo ids_monitor                          -> alertas en vivo con colores
  sudo tail -n 12 /var/log/bastion_monitor.log
  sudo crontab -l
  sudo systemctl stop smbd && sudo monitor_bastion.sh   -> prueba [CRITICO]
  jq -c 'select(.event_type=="alert") | {src:.src_ip, puerto:.dest_port, nivel:.alert.severity, regla:.alert.signature}' /var/log/suricata/eve.json

Pruebas desde Windows (otra terminal):
  ping ${SERVER_IP}
  curl http://${SERVER_IP}
  ssh usuario@${SERVER_IP}
  nmap -sS ${SERVER_IP}      (dispara la regla de escaneo)
EOF
