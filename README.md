# Bastión Digital – Fase 4: Seguridad perimetral, IDS y monitoreo

Script que configura en **un solo comando** la parte de seguridad del proyecto final
(Desarrollo de Soluciones de Software Libre – UNAMAD):

| Capa | Qué configura |
|---|---|
| Firewall | UFW: deny incoming / allow outgoing, SSH solo LAN y NAT, 80/443 abiertos, LDAP y Samba solo LAN, MySQL (3306) cerrado, host 192.168.50.99 bloqueado |
| IDS | Suricata en `enp0s8`, HOME_NET `192.168.50.10/32`, 4 reglas propias (ping, HTTP, SSH, escaneo) |
| Monitoreo | `monitor_bastion.sh` (CPU, RAM, disco, servicios, alertas, SSH fallidos) + Cron cada 5 min |
| Demo | `sudo ids_monitor`: alertas en vivo con colores BAJA / MEDIA / ALTA |

---

## Requisitos

- VM con **Ubuntu Server / Desktop** (probado para Ubuntu 22.04/24.04).
- Conexión a internet en la VM (instala `ufw`, `suricata` y `jq`).
- Una interfaz en la red interna `192.168.50.0/24` con la IP `192.168.50.10`
  (en VirtualBox: Adaptador 2 → *Red interna* o *Solo anfitrión*).

Verifica tu interfaz e IP antes de empezar:

```bash
ip -br a
```

Si tu interfaz **no** se llama `enp0s8` o tu IP no es `192.168.50.10`,
edita la sección **PARÁMETROS** al inicio de `bastion_seguridad.sh`.

---

## Instalación

### Opción A – Un solo comando (recomendada)

```bash
curl -fsSL https://raw.githubusercontent.com/JuanGuillermo1236/bastion-fase4/main/bastion_seguridad.sh | sudo bash
```

### Opción B – Clonar el repositorio

```bash
sudo apt install -y git
git clone https://github.com/JuanGuillermo1236/bastion-fase4.git
cd bastion-fase4
sudo bash bastion_seguridad.sh
```

Al terminar verás el estado de UFW, Suricata y Cron, y el último reporte del monitor.

> ⚠️ El script ejecuta `ufw --force reset`: **borra las reglas UFW previas** y deja solo las del proyecto.
> El `suricata.yaml` original se respalda en `/etc/suricata/suricata.yaml.bak`.

---

## Comprobar que todo funciona

```bash
sudo ufw status numbered                       # reglas del firewall
systemctl is-active suricata cron              # ambos deben decir "active"
sudo crontab -l                                # */5 * * * * /usr/local/bin/monitor_bastion.sh
sudo tail -n 12 /var/log/bastion_monitor.log   # último reporte
```

## Demo para la exposición

1. En la VM, abre el monitor en vivo:
   ```bash
   sudo ids_monitor
   ```
2. Desde **Windows** (PowerShell), lanza las pruebas:
   ```powershell
   ping 192.168.50.10                 # BAJA  (cian)
   curl.exe http://192.168.50.10      # MEDIA (amarillo)
   ssh usuario@192.168.50.10          # ALTA  (rojo)
   nmap -sS 192.168.50.10             # ALTA  (regla de escaneo, requiere Nmap instalado)
   ```
3. Prueba de servicio caído:
   ```bash
   sudo systemctl stop smbd
   sudo monitor_bastion.sh
   sudo tail -n 12 /var/log/bastion_monitor.log   # debe aparecer [CRITICO] smbd caido
   sudo systemctl start smbd
   ```
4. Ver alertas guardadas en `eve.json`:
   ```bash
   jq -c 'select(.event_type=="alert") | {src:.src_ip, puerto:.dest_port, nivel:.alert.severity, regla:.alert.signature}' /var/log/suricata/eve.json
   ```

---

## Problemas comunes

| Síntoma | Solución |
|---|---|
| `No existe la interfaz enp0s8` | Revisa `ip -br a` y cambia `IFACE` en PARÁMETROS |
| `$'\r': command not found` | El archivo se guardó con finales de Windows: `sudo apt install dos2unix && dos2unix bastion_seguridad.sh` |
| `ids_monitor` no muestra nada | Confirma que Suricata está activo y que el tráfico llega por la interfaz interna (no por la NAT) |
| Perdí el SSH tras ejecutarlo | Solo se permite SSH desde `192.168.50.0/24` y `10.0.2.2`; conéctate desde la red interna |
| Suricata no arranca | `sudo journalctl -u suricata -n 50` y `sudo suricata -T -c /etc/suricata/suricata.yaml` |

---

**Responsable:** Guillermo – Integrante 4 (Seguridad y monitoreo)
