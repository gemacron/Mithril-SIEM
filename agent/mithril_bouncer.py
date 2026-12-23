#!/usr/bin/env python3
"""
Mithril SIEM - Agente Bouncer para Servidores Proxy Nginx
Compatible con: Ubuntu 20.04/22.04/24.04, Debian 11/12, Rocky Linux 8/9, AlmaLinux, RHEL, CentOS.

Funcionalidades:
1. Envia Heartbeat y telemetria (CPU, RAM, version de Nginx, estado) a Mithril SIEM (Puerto 9900).
2. Sincroniza periodicamente la lista de IPs bloqueadas (Blacklist aprobada por el operador).
3. Aplica los bloqueos de forma automatica mediante:
   - fail2ban (Recomendado): Delega el bloqueo a Fail2ban (`fail2ban-client set mithril-jail banip <IP>`) con Smart Hybrid Action v3 (Kernel ipset L3/L4 + bloqueo exacto por CRLF en INPUT sobre la IP real del cliente, sin tocar OUTPUT ni recargar Nginx).
   - ipset / iptables (bloqueo directo a nivel de kernel/red, ultrarrapido, sin tocar Nginx).
   - nginx_conf (archivo dinamico /etc/nginx/conf.d/mithril_blocklist.conf + reload suave).
   - monitor (modo pasivo 100% observacion, cero bloqueos).
4. No requiere librerias externas pesadas (soporta urllib nativo).
"""

import os
import re
import sys
import time
import json
import struct
import socket
import ipaddress
import threading
import subprocess
import urllib.request
import urllib.parse
import urllib.error
from typing import Dict, List, Optional, Set, Tuple

# Forzar salida sin buffer para que systemd/journalctl muestre los logs en tiempo real
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(line_buffering=True)

# Configuracion desde Variables de Entorno (o valores por defecto)
AGENT_VERSION = "3.0"
MITHRIL_URL = os.getenv("MITHRIL_URL", "http://127.0.0.1:9900").rstrip("/")
NODE_API_KEY = os.getenv("NODE_API_KEY", "")
SYNC_INTERVAL = int(os.getenv("SYNC_INTERVAL", "15"))  # Segundos
BLOCK_METHOD = os.getenv("BLOCK_METHOD", "fail2ban")  # 'fail2ban', 'ipset', 'nginx_conf' o 'monitor'
FAIL2BAN_JAIL = os.getenv("FAIL2BAN_JAIL", "mithril-jail")
NGINX_BLOCK_FILE = os.getenv("NGINX_BLOCK_FILE", "/etc/nginx/conf.d/mithril_blocklist.conf")
SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", "5140"))


def normalize_ip(raw_ip: str) -> str:
    """Valida estrictamente una dirección IPv4/IPv6 y devuelve su representación canónica."""
    if not raw_ip:
        return ""
    try:
        return str(ipaddress.ip_address(str(raw_ip).strip()))
    except ValueError:
        return ""


def build_realip_hex_patterns(ip: str) -> Tuple[str, str]:
    """
    Genera patrones exactos delimitados por CRLF (|0d0a|) en ambos extremos para xt_string --hex-string.
    Garantiza cero colisiones de prefijo (ej. .25 jamás coincide con .250 ni con cabeceras arbitrarias).
    """
    canon = normalize_ip(ip)
    if not canon:
        raise ValueError(f"IP inválida para patrón xt_string: {ip!r}")
    return (
        f"|0d0a|CF-Connecting-IP: {canon}|0d0a|",
        f"|0d0a|X-Real-IP: {canon}|0d0a|",
    )

def http_request(url, method="GET", data=None):
    """Peticion HTTP ligera utilizando urllib nativo (sin dependencias externas requeridas)"""
    headers = {
        "Authorization": f"Bearer {NODE_API_KEY}",
        "Content-Type": "application/json",
        "User-Agent": "Mithril-Bouncer/1.0"
    }
    encoded_data = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=encoded_data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            res_body = response.read().decode("utf-8")
            return response.status, json.loads(res_body) if res_body else {}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="ignore")
        return e.code, {"error": body}
    except Exception as e:
        return 0, {"error": str(e)}

def get_ram_usage():
    """Calcula el porcentaje de RAM usada leyendo /proc/meminfo nativo"""
    try:
        with open("/proc/meminfo", "r") as f:
            lines = f.readlines()
        mem = {}
        for line in lines:
            parts = line.split(":")
            if len(parts) == 2:
                mem[parts[0].strip()] = int(parts[1].strip().split()[0])
        total = mem.get("MemTotal", 1)
        avail = mem.get("MemAvailable", mem.get("MemFree", 0))
        used = total - avail
        return round((used / total) * 100, 1)
    except Exception:
        return 0.0

def get_cpu_usage():
    """Calcula estimacion de carga de CPU normalizada por nucleos"""
    try:
        with open("/proc/loadavg", "r") as f:
            load = float(f.read().split()[0])
        cores = os.cpu_count() or 1
        return round(min((load / cores) * 100, 100.0), 1)
    except Exception:
        return 0.0

def get_nginx_version():
    """Detecta la version instalada de Nginx"""
    try:
        res = subprocess.run(["nginx", "-v"], capture_output=True, text=True, check=False)
        out = (res.stderr or res.stdout).strip()
        if "nginx/" in out:
            return out.replace("nginx version: ", "").strip()
        return out or "Nginx (activo)"
    except Exception:
        return "Nginx"

def get_active_connections():
    """Obtiene el numero de conexiones TCP establecidas hacia el proxy de forma universal"""
    try:
        res = subprocess.run(["ss", "-Htan", "state", "established"], capture_output=True, text=True, check=False)
        if res.returncode == 0 and res.stdout:
            lines = [l for l in res.stdout.strip().splitlines() if l.strip()]
            return len(lines)
    except Exception:
        pass
    return 0

_F2B_MEM_BANS: Set[str] = set()

FAIL2BAN_FILTER_CONTENT = """# Mithril SIEM - Filtro base para mithril-jail
[Definition]
failregex = ^MITHRIL_MANUAL_BAN <HOST>$
ignoreregex =
"""

F2B_ACTION_MARKER_V3 = "Smart Hybrid Action v3 (Exact-CRLF-INPUT)"


def build_fail2ban_action_content() -> str:
    """
    Construye el archivo /etc/fail2ban/action.d/mithril-smart.conf (Smart Hybrid Action v3):
    - Bloqueo directo L3/L4 en INPUT mediante ipset (mithril_f2b IPv4 / mithril_f2b6 IPv6).
    - Bloqueo exacto L7 sobre la IP real del cliente detrás de Cloudflare/balanceadores en INPUT
      mediante coincidencia delimitada por CRLF (--hex-string "|0d0a|CF-Connecting-IP: <ip>|0d0a|").
    - NUNCA toca la cadena OUTPUT (elimina por completo las cascadas 502 Bad Gateway en Nginx)
      y limpia automáticamente cualquier regla legacy en OUTPUT o sin delimitador CRLF.
    """
    return f"""# Mithril SIEM - {F2B_ACTION_MARKER_V3} (Sin OUTPUT, coincidencia exacta CRLF, sin punto y coma para INI parser)
[Definition]
actionstart = ipset create mithril_f2b hash:ip family inet timeout 0 counters -exist 2>/dev/null || ipset create mithril_f2b hash:ip family inet timeout 0 -exist
              ipset create mithril_f2b6 hash:ip family inet6 timeout 0 counters -exist 2>/dev/null || ipset create mithril_f2b6 hash:ip family inet6 timeout 0 -exist 2>/dev/null || true
              iptables -C INPUT -m set --match-set mithril_f2b src -j DROP 2>/dev/null || iptables -I INPUT 1 -m set --match-set mithril_f2b src -j DROP
              ip6tables -C INPUT -m set --match-set mithril_f2b6 src -j DROP 2>/dev/null || ip6tables -I INPUT 1 -m set --match-set mithril_f2b6 src -j DROP 2>/dev/null || true
              iptables -D OUTPUT -p tcp -j MITHRIL_REALIP 2>/dev/null || true
              iptables -N MITHRIL_REALIP 2>/dev/null || true
              iptables -C INPUT -p tcp -j MITHRIL_REALIP 2>/dev/null || iptables -I INPUT 2 -p tcp -j MITHRIL_REALIP

actionstop  = iptables -D INPUT -p tcp -j MITHRIL_REALIP 2>/dev/null || true
              iptables -D OUTPUT -p tcp -j MITHRIL_REALIP 2>/dev/null || true
              iptables -F MITHRIL_REALIP 2>/dev/null || true
              iptables -X MITHRIL_REALIP 2>/dev/null || true
              iptables -D INPUT -m set --match-set mithril_f2b src -j DROP 2>/dev/null || true
              ip6tables -D INPUT -m set --match-set mithril_f2b6 src -j DROP 2>/dev/null || true
              ipset destroy mithril_f2b 2>/dev/null || true
              ipset destroy mithril_f2b6 2>/dev/null || true

actioncheck = ipset list mithril_f2b >/dev/null 2>&1

actionban   = ipset add mithril_f2b <ip> -exist 2>/dev/null || ipset add mithril_f2b6 <ip> -exist 2>/dev/null || true
              iptables -C MITHRIL_REALIP -p tcp -m string --algo bm --icase --hex-string "|0d0a|CF-Connecting-IP: <ip>|0d0a|" -j REJECT --reject-with tcp-reset 2>/dev/null || iptables -A MITHRIL_REALIP -p tcp -m string --algo bm --icase --hex-string "|0d0a|CF-Connecting-IP: <ip>|0d0a|" -j REJECT --reject-with tcp-reset 2>/dev/null || true
              iptables -C MITHRIL_REALIP -p tcp -m string --algo bm --icase --hex-string "|0d0a|X-Real-IP: <ip>|0d0a|" -j REJECT --reject-with tcp-reset 2>/dev/null || iptables -A MITHRIL_REALIP -p tcp -m string --algo bm --icase --hex-string "|0d0a|X-Real-IP: <ip>|0d0a|" -j REJECT --reject-with tcp-reset 2>/dev/null || true

actionunban = ipset del mithril_f2b <ip> -exist 2>/dev/null || ipset del mithril_f2b6 <ip> -exist 2>/dev/null || true
              iptables -D MITHRIL_REALIP -p tcp -m string --algo bm --icase --hex-string "|0d0a|CF-Connecting-IP: <ip>|0d0a|" -j REJECT --reject-with tcp-reset 2>/dev/null || true
              iptables -D MITHRIL_REALIP -p tcp -m string --algo bm --icase --hex-string "|0d0a|X-Real-IP: <ip>|0d0a|" -j REJECT --reject-with tcp-reset 2>/dev/null || true
              iptables -D MITHRIL_REALIP -p tcp -m string --algo bm --icase --string "CF-Connecting-IP: <ip>" -j REJECT --reject-with tcp-reset 2>/dev/null || true
              iptables -D MITHRIL_REALIP -p tcp -m string --algo bm --icase --string "X-Real-IP: <ip>" -j REJECT --reject-with tcp-reset 2>/dev/null || true

[Init]
name = mithril
"""


FAIL2BAN_ACTION_CONTENT = build_fail2ban_action_content()


FAIL2BAN_JAIL_CONTENT = f"""# Mithril SIEM - Jail dedicado controlado por Mithril Bouncer
[{FAIL2BAN_JAIL}]
enabled  = true
filter   = mithril-empty
action   = mithril-smart
logpath  = /var/log/mithril-fail2ban.log
bantime  = -1
findtime = 600
maxretry = 1
"""

_REALIP_HDR_RX = re.compile(r"(?:CF-Connecting-IP|X-Real-IP):\s*([0-9a-fA-F\.:]+)", re.IGNORECASE)
_HEX_BLOCK_RX = re.compile(r"\|([0-9a-fA-F\s]{12,})\|")


def _extract_realip_from_iptables_line(line_s: str) -> str:
    """Extrae y normaliza una IP desde una línea de iptables MITHRIL_REALIP (ASCII mixto o hex puro)."""
    m = _REALIP_HDR_RX.search(line_s)
    if m:
        return normalize_ip(m.group(1))
    for hm in _HEX_BLOCK_RX.finditer(line_s):
        hex_clean = re.sub(r"\s+", "", hm.group(1))
        if len(hex_clean) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(hex_clean).decode("latin-1", errors="ignore")
        except ValueError:
            continue
        m2 = _REALIP_HDR_RX.search(decoded)
        if m2:
            ip_found = normalize_ip(m2.group(1))
            if ip_found:
                return ip_found
    return ""


def parse_realip_listed_ips(iptables_output: str) -> Set[str]:
    """Devuelve todas las IPs presentes en la cadena iptables MITHRIL_REALIP (tengan o no paquetes)."""
    found: Set[str] = set()
    if not iptables_output:
        return found
    for line in iptables_output.splitlines():
        line_s = line.strip()
        if not line_s or line_s.startswith(("Chain ", "pkts ", "-N ")):
            continue
        ip_found = _extract_realip_from_iptables_line(line_s)
        if ip_found:
            found.add(ip_found)
    return found


def parse_realip_hit_counters(iptables_output: str) -> Dict[str, int]:
    """
    Extrae contadores de paquetes repelidos desde la salida de `iptables -L MITHRIL_REALIP -n -v -x`.
    Soporta tanto salida mixta ASCII/hex (`"|0d0a|CF-Connecting-IP: 1.2.3.4|0d0a|"`)
    como salida hexadecimal pura de iptables-nft (`|0d0a4346...0d0a|`) y formato legacy.
    """
    hits: Dict[str, int] = {}
    if not iptables_output:
        return hits

    for line in iptables_output.splitlines():
        line_s = line.strip()
        if not line_s or line_s.startswith(("Chain ", "pkts ")):
            continue
        parts = line_s.split()
        if not parts or not parts[0].isdigit():
            continue
        pkts = int(parts[0])
        if pkts <= 0:
            continue

        ip_found = _extract_realip_from_iptables_line(line_s)
        if ip_found:
            hits[ip_found] = hits.get(ip_found, 0) + pkts
    return hits


def collect_blocked_hit_counters() -> Dict[str, int]:
    """
    Lee los contadores exactos del kernel (iptables MITHRIL_REALIP + ipset mithril_f2b/mithril_f2b6)
    para reportar al SIEM qué IPs bloqueadas volvieron a intentar conectarse y cuántas veces fueron repelidas.
    """
    hits: Dict[str, int] = {}
    # 1. Contadores exactos por IP en cadena L7 DPI (INPUT MITHRIL_REALIP, si está activa)
    try:
        res = subprocess.run(
            ["iptables", "-L", "MITHRIL_REALIP", "-n", "-v", "-x"],
            capture_output=True, text=True, check=False, timeout=4
        )
        if res.returncode == 0 and res.stdout:
            for ip_val, pkts in parse_realip_hit_counters(res.stdout).items():
                hits[ip_val] = hits.get(ip_val, 0) + pkts
    except Exception:
        pass

    # 2. Contadores por IP en ipset (si el conjunto fue creado con opción 'counters', tráfico directo L3/L4)
    for set_name in ("mithril_f2b", "mithril_f2b6"):
        try:
            res = subprocess.run(
                ["ipset", "list", set_name],
                capture_output=True, text=True, check=False, timeout=4
            )
            if res.returncode == 0 and res.stdout:
                for line in res.stdout.splitlines():
                    m = re.match(r'^([0-9a-fA-F\.:]+)\s+.*?\bpackets\s+(\d+)', line.strip())
                    if m:
                        ip_val = normalize_ip(m.group(1))
                        pkts = int(m.group(2))
                        if ip_val and pkts > 0:
                            hits[ip_val] = hits.get(ip_val, 0) + pkts
        except Exception:
            pass
    return hits


def _delete_all_iptables_rules(rule_args: List[str], max_iter: int = 10) -> int:
    """Elimina todas las ocurrencias (incluso duplicadas) de una regla en iptables."""
    removed = 0
    for _ in range(max_iter):
        res = subprocess.run(["iptables", "-D", *rule_args], capture_output=True, check=False)
        if res.returncode != 0:
            break
        removed += 1
    return removed


def ensure_f2b_kernel_structures() -> None:
    """
    Garantiza la integridad de kernel de Smart Hybrid Action v3 (100% Fail2ban + Kernel):
    1. Crea los conjuntos ipset (mithril_f2b / mithril_f2b6) y sus reglas DROP en INPUT.
    2. Elimina SIEMPRE cualquier salto legacy OUTPUT -> MITHRIL_REALIP (evita 502 Bad Gateway).
    3. Mantiene MITHRIL_REALIP únicamente en INPUT y purga cualquier regla legacy v2
       sin delimitador CRLF (--hex-string) para garantizar cero colisiones de prefijo.
    """
    try:
        subprocess.run(["ipset", "create", "mithril_f2b", "hash:ip", "family", "inet", "timeout", "0", "counters", "-exist"], capture_output=True, check=False)
        subprocess.run(["ipset", "create", "mithril_f2b6", "hash:ip", "family", "inet6", "timeout", "0", "counters", "-exist"], capture_output=True, check=False)
        if subprocess.run(["iptables", "-C", "INPUT", "-m", "set", "--match-set", "mithril_f2b", "src", "-j", "DROP"], capture_output=True, check=False).returncode != 0:
            subprocess.run(["iptables", "-I", "INPUT", "1", "-m", "set", "--match-set", "mithril_f2b", "src", "-j", "DROP"], capture_output=True, check=False)
        if subprocess.run(["ip6tables", "-C", "INPUT", "-m", "set", "--match-set", "mithril_f2b6", "src", "-j", "DROP"], capture_output=True, check=False).returncode != 0:
            subprocess.run(["ip6tables", "-I", "INPUT", "1", "-m", "set", "--match-set", "mithril_f2b6", "src", "-j", "DROP"], capture_output=True, check=False)

        # NUNCA permitir MITHRIL_REALIP en OUTPUT (previene corte de sockets Nginx -> backend y errores 502)
        removed_out = _delete_all_iptables_rules(["OUTPUT", "-p", "tcp", "-j", "MITHRIL_REALIP"])
        if removed_out > 0:
            print(f"🧹 [MIGRACIÓN v3] Eliminadas {removed_out} regla(s) legacy OUTPUT -> MITHRIL_REALIP (cero 502 en Nginx).")

        subprocess.run(["iptables", "-N", "MITHRIL_REALIP"], capture_output=True, check=False)
        if subprocess.run(["iptables", "-C", "INPUT", "-p", "tcp", "-j", "MITHRIL_REALIP"], capture_output=True, check=False).returncode != 0:
            subprocess.run(["iptables", "-I", "INPUT", "2", "-p", "tcp", "-j", "MITHRIL_REALIP"], capture_output=True, check=False)

        # Purgar reglas legacy v2 (--string sin delimitador CRLF --hex-string) para garantizar coincidencia exacta
        s_res = subprocess.run(["iptables", "-S", "MITHRIL_REALIP"], capture_output=True, text=True, check=False)
        if s_res.returncode == 0 and s_res.stdout:
            has_legacy = any(
                ln.strip().startswith("-A MITHRIL_REALIP ") and "--hex-string" not in ln
                for ln in s_res.stdout.splitlines()
            )
            if has_legacy:
                subprocess.run(["iptables", "-F", "MITHRIL_REALIP"], capture_output=True, check=False)
                print("🧹 [MIGRACIÓN v3] Reglas legacy sin delimitador CRLF purgadas de MITHRIL_REALIP; recargando reglas exactas.")
    except Exception as e:
        print(f"⚠️ [KERNEL] Aviso verificando estructuras de firewall: {e}")


def sync_f2b_kernel_ip(ip: str, ban: bool = True) -> None:
    """
    Sincroniza una IP en mithril_f2b/mithril_f2b6 y con coincidencia exacta CRLF en MITHRIL_REALIP (INPUT).
    Doble seguro de inmunidad: jamás permite insertar IPs de Cloudflare, WAN propias, proxies ni balanceadores.
    """
    canon_ip = normalize_ip(ip)
    if not canon_ip:
        return
    if ban and is_immune_ip(canon_ip):
        print(f"🛡️ [INMUNIDAD-KERNEL] Bloqueo rechazado para IP protegida: {canon_ip}")
        return
    try:
        set_name = "mithril_f2b6" if ":" in canon_ip else "mithril_f2b"
        hex_patterns = build_realip_hex_patterns(canon_ip)
        legacy_patterns = (f"CF-Connecting-IP: {canon_ip}", f"X-Real-IP: {canon_ip}")

        if ban:
            subprocess.run(["ipset", "add", set_name, canon_ip, "-exist"], capture_output=True, check=False)
            for hex_pat in hex_patterns:
                rule = [
                    "MITHRIL_REALIP", "-p", "tcp", "-m", "string", "--algo", "bm",
                    "--icase", "--hex-string", hex_pat, "-j", "REJECT", "--reject-with", "tcp-reset",
                ]
                chk = subprocess.run(["iptables", "-C", *rule], capture_output=True, check=False)
                if chk.returncode != 0:
                    subprocess.run(["iptables", "-A", *rule], capture_output=True, check=False)
        else:
            subprocess.run(["ipset", "del", set_name, canon_ip, "-exist"], capture_output=True, check=False)
            for hex_pat in hex_patterns:
                _delete_all_iptables_rules([
                    "MITHRIL_REALIP", "-p", "tcp", "-m", "string", "--algo", "bm",
                    "--icase", "--hex-string", hex_pat, "-j", "REJECT", "--reject-with", "tcp-reset",
                ])
            # Limpiar también posibles reglas legacy v2
            for leg_pat in legacy_patterns:
                _delete_all_iptables_rules([
                    "MITHRIL_REALIP", "-p", "tcp", "-m", "string", "--algo", "bm",
                    "--icase", "--string", leg_pat, "-j", "REJECT", "--reject-with", "tcp-reset",
                ])
    except Exception:
        pass


def init_fail2ban() -> bool:
    """Verifica que Fail2ban y el jail 'mithril-jail' estén activos; los provisiona o migra automáticamente a v3."""
    try:
        ensure_f2b_kernel_structures()
        need_reload = False
        os.makedirs("/etc/fail2ban/filter.d", exist_ok=True)
        os.makedirs("/etc/fail2ban/action.d", exist_ok=True)
        os.makedirs("/etc/fail2ban/jail.d", exist_ok=True)
        if not os.path.exists("/var/log/mithril-fail2ban.log"):
            with open("/var/log/mithril-fail2ban.log", "a") as f:
                f.write("")
        if not os.path.exists("/etc/fail2ban/filter.d/mithril-empty.conf"):
            with open("/etc/fail2ban/filter.d/mithril-empty.conf", "w") as f:
                f.write(FAIL2BAN_FILTER_CONTENT)
            need_reload = True

        action_path = "/etc/fail2ban/action.d/mithril-smart.conf"
        write_action = not os.path.exists(action_path)
        if not write_action:
            try:
                with open(action_path, "r") as f:
                    if F2B_ACTION_MARKER_V3 not in f.read():
                        write_action = True
            except Exception:
                write_action = True
        if write_action:
            with open(action_path, "w") as f:
                f.write(FAIL2BAN_ACTION_CONTENT)
            need_reload = True

        if not os.path.exists("/etc/fail2ban/jail.d/mithril.local"):
            with open("/etc/fail2ban/jail.d/mithril.local", "w") as f:
                f.write(FAIL2BAN_JAIL_CONTENT)
            need_reload = True

        chk = subprocess.run(["fail2ban-client", "status", FAIL2BAN_JAIL], capture_output=True, text=True, check=False)
        if chk.returncode == 0 and not need_reload:
            return True

        subprocess.run(["systemctl", "enable", "--now", "fail2ban"], capture_output=True, check=False)
        subprocess.run(["fail2ban-client", "reload"], capture_output=True, text=True, check=False)
        ensure_f2b_kernel_structures()
        chk2 = subprocess.run(["fail2ban-client", "status", FAIL2BAN_JAIL], capture_output=True, text=True, check=False)
        if chk2.returncode == 0:
            print(f"🛡️ [FAIL2BAN] Jail '{FAIL2BAN_JAIL}' ({F2B_ACTION_MARKER_V3}) activo y listo.")
            return True
        return False
    except FileNotFoundError:
        return False
    except Exception as e:
        print(f"⚠️ [FAIL2BAN] Aviso verificando Fail2ban: {e}")
        return False

def _get_fail2ban_jail_raw_ips() -> List[str]:
    """Devuelve la lista exacta de IPs que Fail2ban reporta en `Banned IP list:` para FAIL2BAN_JAIL."""
    raw_ips: List[str] = []
    seen: Set[str] = set()
    try:
        st = subprocess.run(["fail2ban-client", "status", FAIL2BAN_JAIL], capture_output=True, text=True, check=False, timeout=8)
        if st.returncode == 0 and "Banned IP list:" in st.stdout:
            after = st.stdout.split("Banned IP list:", 1)[1]
            for tok in after.replace(",", " ").split():
                clean_ip = normalize_ip(tok)
                if clean_ip and clean_ip not in seen:
                    seen.add(clean_ip)
                    raw_ips.append(clean_ip)
    except Exception:
        pass
    return raw_ips


def get_fail2ban_banned_ips() -> Set[str]:
    """Obtiene el conjunto de IPs actualmente bloqueadas en Fail2ban, ipset y MITHRIL_REALIP."""
    banned: Set[str] = set(_get_fail2ban_jail_raw_ips())

    # 2. Consultar directamente los conjuntos ipset (soporta filas con 'packets X bytes Y')
    for set_name in ("mithril_f2b", "mithril_f2b6"):
        try:
            res = subprocess.run(["ipset", "list", set_name], capture_output=True, text=True, check=False)
            if res.returncode == 0 and res.stdout:
                in_members = False
                for line in res.stdout.splitlines():
                    if line.startswith("Members:"):
                        in_members = True
                        continue
                    if in_members:
                        parts = line.strip().split()
                        if parts:
                            clean_ip = normalize_ip(parts[0])
                            if clean_ip:
                                banned.add(clean_ip)
        except Exception:
            pass

    # 3. Consultar reglas presentes en MITHRIL_REALIP para garantizar limpieza de huérfanas al desbloquear
    try:
        res = subprocess.run(["iptables", "-L", "MITHRIL_REALIP", "-n", "-v", "-x"], capture_output=True, text=True, check=False, timeout=4)
        if res.returncode == 0 and res.stdout:
            banned.update(parse_realip_listed_ips(res.stdout))
    except Exception:
        pass

    # 4. Incluir memoria interna si Fail2ban/ipset no reportaron nada
    if not banned and _F2B_MEM_BANS:
        banned.update(_F2B_MEM_BANS)
    return banned

def init_firewall():
    """Inicializa el motor de bloqueo configurado (fail2ban o ipset)"""
    if BLOCK_METHOD == "monitor":
        print("👁️ [MODO MONITOR] Mitigación pasiva activa (cero cambios en firewall).")
        return

    if BLOCK_METHOD == "fail2ban":
        if init_fail2ban():
            print(f"🛡️ [FAIL2BAN] Motor de bloqueo '{FAIL2BAN_JAIL}' vinculado a Mithril SIEM (sin tocar Nginx).")
            return
        print("⚠️ [AVISO] 'fail2ban-client' no detectado o inactivo; activando respaldo directo en Kernel (ipset).")

    if BLOCK_METHOD in ("ipset", "fail2ban"):
        try:
            subprocess.run(["ipset", "create", "mithril_blacklist", "hash:ip", "-exist"], check=True)
            check = subprocess.run(["iptables", "-C", "INPUT", "-m", "set", "--match-set", "mithril_blacklist", "src", "-j", "DROP"],
                                   capture_output=True, check=False)
            if check.returncode != 0:
                subprocess.run(["iptables", "-I", "INPUT", "1", "-m", "set", "--match-set", "mithril_blacklist", "src", "-j", "DROP"], check=True)
                print("🛡️ [FIREWALL] Regla de bloqueo iptables + ipset creada exitosamente.")
            else:
                print("🛡️ [FIREWALL] ipset 'mithril_blacklist' listo y vinculado a iptables.")
        except FileNotFoundError:
            print("⚠️ [AVISO] 'ipset' o 'iptables' no encontrados. Instala fail2ban e ipset.")
        except Exception as e:
            print(f"⚠️ [FIREWALL] Error iniciando ipset: {e}")

def flush_all_mithril_blocks() -> bool:
    """
    Limpia de forma segura y determinista TODOS los bloqueos gestionados por Mithril en este proxy:
    - Fail2ban jail 'mithril-jail' mediante `fail2ban-client set <jail> unbanip <IPs...>` en lotes
      (compatible con Fail2ban 0.9 / 0.10 / 0.11 / 1.0+ y sin afectar jamás otros jails como sshd).
    - ipset 'mithril_f2b', 'mithril_f2b6' y 'mithril_blacklist'.
    - Cadena iptables 'MITHRIL_REALIP' (deja la cadena vacía y elimina cualquier salto en OUTPUT).
    NUNCA modifica Nginx, SSH ni otras reglas/jails del sistema ajenos a Mithril.
    """
    jail_ips = _get_fail2ban_jail_raw_ips()
    initial_count = len(jail_ips)

    # 1. Desbanear todas las IPs del jail de Mithril en lotes de 50 (con respaldo individual para versiones antiguas)
    batch_size = 50
    for idx in range(0, len(jail_ips), batch_size):
        chunk = jail_ips[idx:idx + batch_size]
        res = subprocess.run(
            ["fail2ban-client", "set", FAIL2BAN_JAIL, "unbanip", *chunk],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if res.returncode != 0:
            for ip in chunk:
                subprocess.run(
                    ["fail2ban-client", "set", FAIL2BAN_JAIL, "unbanip", ip],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=8,
                )

    # 2. Limpiar ipset y cadena MITHRIL_REALIP (propiedad exclusiva de Mithril)
    for set_name in ("mithril_f2b", "mithril_f2b6", "mithril_blacklist"):
        subprocess.run(["ipset", "flush", set_name], capture_output=True, text=True, check=False)
    subprocess.run(["iptables", "-F", "MITHRIL_REALIP"], capture_output=True, text=True, check=False)
    _delete_all_iptables_rules(["OUTPUT", "-p", "tcp", "-j", "MITHRIL_REALIP"])

    # 3. Verificación real post-limpieza sobre el jail de Fail2ban
    remaining = _get_fail2ban_jail_raw_ips()
    if remaining:
        for ip in remaining:
            subprocess.run(
                ["fail2ban-client", "set", FAIL2BAN_JAIL, "unbanip", ip],
                capture_output=True,
                text=True,
                check=False,
                timeout=8,
            )
        remaining = _get_fail2ban_jail_raw_ips()

    _F2B_MEM_BANS.clear()
    _F2B_MEM_BANS.update(remaining)

    if remaining:
        print(f"⚠️ [LIBERACIÓN TOTAL] Quedaron {len(remaining)} IP(s) aún listadas en Fail2ban '{FAIL2BAN_JAIL}' (se reintentará en el próximo ciclo).")
        return False

    print(
        f"🧹 [LIBERACIÓN TOTAL] {initial_count} IP(s) liberadas — 0 bloqueos restantes en Fail2ban '{FAIL2BAN_JAIL}', "
        f"ipset y MITHRIL_REALIP (Cero cambios en Nginx)."
    )
    return True


def apply_blocklist(banned_ips: List[str], force_flush: bool = False) -> bool:
    """
    Sincroniza la lista de IPs denegadas aprobadas por el operador en Mithril SIEM.
    - Valida y normaliza estrictamente cada IP (cero inyección, cero colisiones de prefijo).
    - Protege con inmunidad absoluta los rangos de Cloudflare (IPv4/IPv6), IPs públicas WAN propias
      y de los demás proxies, el SIEM, el gateway por defecto y los balanceadores internos autodetectados.
    - Con BLOCK_METHOD='fail2ban' (por defecto): aplica Smart Hybrid Action v3 (ipset L3/L4 +
      coincidencia exacta CRLF en INPUT sobre la IP real del cliente, sin tocar OUTPUT ni Nginx)
      y expulsa automáticamente cualquier IP inmune que pudiera haberse quedado en el firewall.
    """
    safe_ips: List[str] = []
    seen_ips: Set[str] = set()
    for raw_ip in banned_ips:
        ip = normalize_ip(str(raw_ip))
        if not ip or ip in seen_ips:
            continue
        if is_immune_ip(ip):
            print(f"🛡️ [INMUNIDAD] Ignorando IP protegida (Cloudflare/WAN/Proxy/Balanceador): {ip}")
            continue
        seen_ips.add(ip)
        safe_ips.append(ip)

    if BLOCK_METHOD == "monitor":
        print(f"👁️ [MONITOR-PASIVO] {len(safe_ips)} IPs en lista negra (modo solo lectura, sin tocar firewall ni Nginx).")
        return True

    # 1. MODO RECOMENDADO: Fail2ban Smart Hybrid Action v3 (Exacta CRLF solo INPUT, sin OUTPUT, sin tocar Nginx)
    if BLOCK_METHOD == "fail2ban":
        if init_fail2ban():
            target_set = set(safe_ips)
            if force_flush and len(target_set) == 0:
                cleaned_ok = flush_all_mithril_blocks()
                if cleaned_ok:
                    print(f"✅ [FAIL2BAN v3] Sincronización activa: 0 IP(s) bloqueada(s) tras limpieza total (Cero cambios en Nginx).")
                return cleaned_ok

            if force_flush:
                flush_all_mithril_blocks()

            current_f2b = get_fail2ban_banned_ips()
            to_ban = sorted(target_set - current_f2b)
            to_unban = sorted(current_f2b - target_set)

            for ip in to_ban:
                res = subprocess.run(["fail2ban-client", "set", FAIL2BAN_JAIL, "banip", ip], capture_output=True, text=True, check=False)
                sync_f2b_kernel_ip(ip, ban=True)
                if res.returncode == 0:
                    _F2B_MEM_BANS.add(ip)
                    print(f"🔒 [FAIL2BAN] IP {ip} bloqueada en jail '{FAIL2BAN_JAIL}', ipset y MITHRIL_REALIP exacto.")
                else:
                    print(f"⚠️ [FAIL2BAN] Error bloqueando {ip}: {res.stderr.strip() or res.stdout.strip()}")

            # Garantizar que todas las IPs activas estén cargadas en mithril_f2b y MITHRIL_REALIP exacto
            for ip in sorted(target_set):
                sync_f2b_kernel_ip(ip, ban=True)

            for ip in to_unban:
                subprocess.run(["fail2ban-client", "set", FAIL2BAN_JAIL, "unbanip", ip], capture_output=True, text=True, check=False)
                sync_f2b_kernel_ip(ip, ban=False)
                _F2B_MEM_BANS.discard(ip)
                if is_immune_ip(ip):
                    print(f"🛡️🔓 [INMUNIDAD] IP protegida {ip} expulsada automáticamente de Fail2ban/firewall.")
                else:
                    print(f"🔓 [FAIL2BAN] IP {ip} desbloqueada de jail '{FAIL2BAN_JAIL}', ipset y MITHRIL_REALIP.")

            if len(target_set) == 0 and len(to_unban) > 0:
                flush_all_mithril_blocks()

            print(f"✅ [FAIL2BAN v3] Sincronización activa: {len(target_set)} IP(s) bloqueada(s) [ipset L3/L4 + MITHRIL_REALIP exacto CRLF solo INPUT] (Cero cambios en Nginx).")
            return True
        else:
            print("⚠️ [FAIL2BAN] Servicio Fail2ban no disponible localmente; aplicando respaldo en Kernel ipset.")

    # 2. Bloqueo directo en Kernel / Firewall con ipset (sin tocar Nginx)
    if BLOCK_METHOD in ("ipset", "fail2ban"):
        try:
            init_firewall()
            if force_flush or len(safe_ips) == 0:
                subprocess.run(["ipset", "flush", "mithril_blacklist"], capture_output=True, text=True, check=False)
                subprocess.run(["iptables", "-F", "MITHRIL_REALIP"], capture_output=True, text=True, check=False)
            subprocess.run(["ipset", "create", "mithril_temp", "hash:ip", "-exist"], check=True)
            subprocess.run(["ipset", "flush", "mithril_temp"], check=True)
            for ip in safe_ips:
                if ":" not in ip:
                    subprocess.run(["ipset", "add", "mithril_temp", ip, "-exist"], check=True)
            subprocess.run(["ipset", "swap", "mithril_temp", "mithril_blacklist"], check=True)
            subprocess.run(["ipset", "destroy", "mithril_temp"], check=True)
            print(f"✅ [IPSET] {len(safe_ips)} IP(s) bloqueada(s) en kernel/firewall (Cero cambios en Nginx).")
        except Exception as e:
            print(f"⚠️ [IPSET] Error aplicando bloqueo por ipset: {e}")
            return False
        return True

    # 3. Modo legacy: Bloqueo en archivo de Nginx (solo si se selecciona explícitamente BLOCK_METHOD=nginx_conf)
    if BLOCK_METHOD == "nginx_conf":
        try:
            os.makedirs(os.path.dirname(NGINX_BLOCK_FILE), exist_ok=True)
            content = "# Mithril SIEM - Lista de Bloqueo Dinamica\n"
            for ip in safe_ips:
                content += f"deny {ip};\n"

            with open(NGINX_BLOCK_FILE, "w") as f:
                f.write(content)

            test = subprocess.run(["nginx", "-t"], capture_output=True, text=True, check=False)
            if test.returncode == 0:
                subprocess.run(["nginx", "-s", "reload"], check=False)
                print(f"✅ [NGINX] {len(safe_ips)} IPs sincronizadas en {NGINX_BLOCK_FILE} y Nginx recargado.")
            else:
                print(f"❌ [NGINX] Error en sintaxis de Nginx: {test.stderr}")
                return False
        except Exception as e:
            print(f"⚠️ [NGINX] Error escribiendo lista de bloqueo en Nginx: {e}")
            return False
    return True

HTTP_METHODS_BYTES = (
    b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ",
    b"CONNECT ", b"TRACE ", b"TRACK ", b"SEARCH ", b"PURGE ",
    b"PROPFIND ", b"PROPPATCH ", b"MKCOL ", b"COPY ", b"MOVE ", b"LOCK ", b"UNLOCK ", b"REPORT "
)

_SENSITIVE_BODY_RX = re.compile(
    r'((?:password|passwd|pwd|pass|secret|api_key|apikey|access_token|refresh_token|authorization|credit_card|cvv)["\']?\s*[:=]\s*["\']?)([^&"\'\s,}]+)',
    re.IGNORECASE,
)

def _extract_safe_body_snippet(payload, head_end, headers_map, max_len=2048):
    """Extrae y sanitiza hasta 2KB del cuerpo HTTP (POST/PUT/PATCH) para inspección de ataques (SQLi/XSS/RCE/XXE/SSTI)."""
    if head_end == -1:
        return ""
    body_bytes = payload[head_end + 4:]
    if not body_bytes:
        return ""
    ctype = headers_map.get("content-type", "").lower()
    if any(b in ctype for b in ("image/", "video/", "audio/", "octet-stream", "pdf", "zip", "gzip")):
        return ""
    snippet = body_bytes[:max_len].decode("latin-1", errors="ignore")
    # Descartar si es binario puro (muchos bytes nulos)
    if snippet.count("\x00") > 4:
        return ""
    snippet = _SENSITIVE_BODY_RX.sub(r"\1[REDACTED]", snippet)
    return snippet.strip()

_CF_NETS = [
    ipaddress.ip_network(c) for c in (
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    )
]
_CF_CACHE = {}

def is_cf_ip(ip_s):
    if not ip_s:
        return False
    if ip_s in _CF_CACHE:
        return _CF_CACHE[ip_s]
    try:
        ip_obj = ipaddress.ip_address(ip_s.strip())
        res = any(ip_obj in net for net in _CF_NETS)
    except Exception:
        res = False
    if len(_CF_CACHE) > 2000:
        _CF_CACHE.clear()
    _CF_CACHE[ip_s] = res
    return res

def get_own_interface_ips():
    """Obtiene dinámicamente las IPs asignadas a las interfaces de red de este servidor proxy."""
    own = {"127.0.0.1", "::1"}
    try:
        res = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, check=False)
        if res.returncode == 0 and res.stdout:
            for m in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)", res.stdout):
                own.add(m.group(1))
    except Exception:
        pass
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            addr = info[4][0]
            if addr:
                own.add(addr)
    except Exception:
        pass
    return own


def discover_own_public_wan_ip():
    """
    Descubre dinámicamente la IP Pública WAN de salida de este servidor (sin hardcodear ninguna IP)
    consultando reflectores públicos estándar (Cloudflare Trace / ipify).
    """
    trace_urls = (
        "https://1.1.1.1/cdn-cgi/trace",
        "https://api.ipify.org",
        "https://icanhazip.com",
    )
    for url in trace_urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mithril-Bouncer/2.1"}, method="GET")
            with urllib.request.urlopen(req, timeout=3) as resp:
                body = resp.read().decode("utf-8", errors="ignore").strip()
            if "ip=" in body:
                for line in body.splitlines():
                    if line.startswith("ip="):
                        cand = line.split("=", 1)[1].strip()
                        ipaddress.ip_address(cand)
                        return cand
            else:
                ipaddress.ip_address(body)
                return body
        except Exception:
            continue
    return ""


def discover_default_gateway_ips() -> Set[str]:
    """Descubre dinámicamente las IPs de puerta de enlace por defecto del servidor proxy (sin hardcodear)."""
    gws: Set[str] = set()
    for cmd in (["ip", "-4", "route", "show", "default"], ["ip", "-6", "route", "show", "default"]):
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=3)
            if res.returncode == 0 and res.stdout:
                for m in re.finditer(r"\bvia\s+([0-9a-fA-F\.:]+)", res.stdout):
                    canon = normalize_ip(m.group(1))
                    if canon:
                        gws.add(canon)
        except Exception:
            pass
    return gws


_OWN_HOST_IPS = get_own_interface_ips()
_LOCAL_NODE_IPS = sorted(ip for ip in _OWN_HOST_IPS if not ip.startswith("127.") and ip != "::1")
_MITHRIL_SIEM_HOST = urllib.parse.urlparse(MITHRIL_URL).hostname or "127.0.0.1"
_OWN_PUBLIC_WAN_IP = ""
_EXTRA_PROTECTED_IPS = {
    normalize_ip(x) for x in os.getenv("PROTECTED_IPS", "").split(",") if normalize_ip(x)
}
_OWN_PROTECTED_WAN_IPS: Set[str] = (
    set(_OWN_HOST_IPS)
    | ({normalize_ip(_MITHRIL_SIEM_HOST)} if normalize_ip(_MITHRIL_SIEM_HOST) else {_MITHRIL_SIEM_HOST})
    | _EXTRA_PROTECTED_IPS
)
_SIEM_PROTECTED_IPS: Set[str] = set()
_DISCOVERED_BALANCER_IPS: Set[str] = set()
_PROTECTED_LOCK = threading.Lock()


def init_runtime_identity() -> None:
    """Inicializa dinámicamente la IP Pública WAN y gateways propios al arrancar el agente."""
    global _OWN_PUBLIC_WAN_IP
    gws = discover_default_gateway_ips()
    wan_ip = discover_own_public_wan_ip()
    with _PROTECTED_LOCK:
        _OWN_PROTECTED_WAN_IPS.update(gws)
        if wan_ip:
            _OWN_PUBLIC_WAN_IP = normalize_ip(wan_ip) or wan_ip
            _OWN_PROTECTED_WAN_IPS.add(_OWN_PUBLIC_WAN_IP)


def update_siem_protected_ips(raw_ips: List[str]) -> None:
    """Actualiza dinámicamente las IPs de infraestructura protegida reportadas por Mithril SIEM (todos los proxies/WAN/whitelist)."""
    clean: Set[str] = set()
    for item in raw_ips or []:
        canon = normalize_ip(str(item))
        if canon:
            clean.add(canon)
    with _PROTECTED_LOCK:
        _SIEM_PROTECTED_IPS.clear()
        _SIEM_PROTECTED_IPS.update(clean)


def register_protected_balancer_ip(ip_s: str) -> None:
    """Registra dinámicamente una IP privada/interna que actúa como balanceador reenviando tráfico de Cloudflare."""
    canon = normalize_ip(ip_s)
    if not canon:
        return
    try:
        ip_obj = ipaddress.ip_address(canon)
        if not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local):
            return
    except ValueError:
        return
    with _PROTECTED_LOCK:
        if canon not in _DISCOVERED_BALANCER_IPS and len(_DISCOVERED_BALANCER_IPS) < 256:
            _DISCOVERED_BALANCER_IPS.add(canon)
            print(f"🛡️ [INMUNIDAD] Balanceador interno autodetectado y protegido contra bloqueo: {canon}")


def get_dynamic_protected_snapshot() -> Set[str]:
    """Devuelve una instantánea thread-safe de las IPs protegidas recibidas del SIEM y balanceadores detectados."""
    with _PROTECTED_LOCK:
        return set(_SIEM_PROTECTED_IPS) | set(_DISCOVERED_BALANCER_IPS)


def is_own_balancer_ip(ip_s: str) -> bool:
    """True si la IP es loopback, pertenece a la interfaz propia o fue autodetectada como balanceador interno."""
    if not ip_s:
        return True
    s = normalize_ip(ip_s) or str(ip_s).strip()
    if s in _OWN_HOST_IPS or s.startswith("127.") or s == "::1":
        return True
    with _PROTECTED_LOCK:
        return s in _DISCOVERED_BALANCER_IPS


def is_protected_infra_ip(ip_s: str) -> bool:
    """True si la IP pertenece a infraestructura propia (interfaces, gateway, balanceador, SIEM, WAN propia o de otros proxies)."""
    if not ip_s:
        return True
    s = normalize_ip(ip_s) or str(ip_s).strip()
    if is_own_balancer_ip(s):
        return True
    with _PROTECTED_LOCK:
        return (s in _OWN_PROTECTED_WAN_IPS) or (s in _SIEM_PROTECTED_IPS)


_LOCAL_VPN_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),       # RFC 1918 LAN / VPN corporativa (FortiGate, OpenVPN, IPsec)
    ipaddress.ip_network("172.16.0.0/12"),    # RFC 1918 LAN / Contenedores / VPN
    ipaddress.ip_network("192.168.0.0/16"),   # RFC 1918 LAN interna
    ipaddress.ip_network("100.64.0.0/10"),    # RFC 6598 Shared / CGNAT / Tailscale / WireGuard / VPN
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback IPv4
    ipaddress.ip_network("169.254.0.0/16"),   # Link-Local / APIPA
    ipaddress.ip_network("0.0.0.0/8"),        # Unspecified
    ipaddress.ip_network("224.0.0.0/4"),      # Multicast IPv4
    ipaddress.ip_network("240.0.0.0/4"),      # Reservado IPv4
)

_LOCAL_VPN_V6_NETS = (
    ipaddress.ip_network("::1/128"),          # Loopback IPv6
    ipaddress.ip_network("::/128"),           # Unspecified IPv6
    ipaddress.ip_network("fc00::/7"),         # RFC 4193 Unique Local Address (ULA / LAN / VPN IPv6)
    ipaddress.ip_network("fe80::/10"),        # RFC 4291 Link-Local IPv6
    ipaddress.ip_network("ff00::/8"),         # Multicast IPv6
)


def is_private_or_vpn_ip(ip_s: str) -> bool:
    """
    True si la IP pertenece a rangos locales, privados, VPN o infraestructura interna
    (RFC 1918, RFC 6598 CGNAT/VPN 100.64.0.0/10, loopback, link-local, IPv6 ULA, multicast/reservadas).
    """
    canon = normalize_ip(ip_s)
    if not canon:
        return True
    try:
        ip_obj = ipaddress.ip_address(canon)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return any(ip_obj in net for net in _LOCAL_VPN_V4_NETS)
        return any(ip_obj in net for net in _LOCAL_VPN_V6_NETS)
    except ValueError:
        return True


def is_immune_ip(ip_s: str) -> bool:
    """
    Inmunidad absoluta para Fail2ban/ipset/iptables:
    Jamás bloquea rangos oficiales de Cloudflare (IPv4/IPv6), redes locales/VPN privadas
    (RFC 1918, RFC 6598 100.64.0.0/10, loopback, link-local, IPv6 ULA), IPs públicas WAN
    propias/otros proxies, el servidor Mithril SIEM, gateways ni balanceadores internos.
    """
    canon = normalize_ip(ip_s)
    if not canon:
        return True
    return is_cf_ip(canon) or is_private_or_vpn_ip(canon) or is_protected_infra_ip(canon)

def is_local_balancer_ip(ip_s):
    return ip_s.startswith(("127.", "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31."))

def extract_tls_sni(payload):
    """Extrae el dominio SNI (Server Name Indication) en memoria de un paquete TLS ClientHello"""
    try:
        if len(payload) < 44 or payload[0] != 0x16 or payload[5] != 0x01:
            return ""
        # Saltar Record Header (5) + Handshake Header (4) + Version (2) + Random (32) = 43
        pos = 43
        session_id_len = payload[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(payload):
            return ""
        cipher_suites_len = struct.unpack("!H", payload[pos:pos+2])[0]
        pos += 2 + cipher_suites_len
        if pos + 1 > len(payload):
            return ""
        comp_methods_len = payload[pos]
        pos += 1 + comp_methods_len
        if pos + 2 > len(payload):
            return ""
        extensions_len = struct.unpack("!H", payload[pos:pos+2])[0]
        pos += 2
        end_ext = min(len(payload), pos + extensions_len)
        while pos + 4 <= end_ext:
            ext_type, ext_len = struct.unpack("!HH", payload[pos:pos+4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= end_ext:  # server_name extension
                name_len = struct.unpack("!H", payload[pos+3:pos+5])[0]
                if pos + 5 + name_len <= end_ext:
                    return payload[pos+5:pos+5+name_len].decode("ascii", errors="ignore")
                break
            pos += ext_len
    except Exception:
        pass
    return ""

def kernel_network_mirror_worker():
    """
    Espejo de Red en Memoria del Kernel (AF_PACKET Zero-File-Read Mirror):
    - NO lee ningún archivo de /var/log/nginx/ ni de /etc/nginx/ (cero I/O de disco).
    - Captura en memoria RAM todas las peticiones HTTP entrantes y balanceadas (proxy_pass)
      así como las conexiones TLS (SNI) sin importar cómo esté configurado Nginx.
    """
    if not hasattr(socket, "AF_PACKET"):
        return

    parsed = urllib.parse.urlparse(MITHRIL_URL)
    target_host = parsed.hostname or "127.0.0.1"
    target_port = parsed.port or 9900
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    except Exception:
        pass

    try:
        raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        raw_sock.settimeout(0.5)
        try:
            raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        except Exception:
            pass
    except Exception as e:
        print(f"⚠️ [KERNEL-MIRROR] No se pudo abrir AF_PACKET ({e}).")
        return

    print(f"⚡ [KERNEL-MIRROR] Espejo en memoria RAM activo (Cero lectura de archivos) -> UDP {target_host}:{SYSLOG_PORT}")

    pending_http = {}  # (src_ip, src_port, dst_ip, dst_port) -> dict
    recent_client_activity = {}  # client_ip -> timestamp
    last_flush = time.time()
    req_seq_counter = 0

    def emit_pending_item(req_item, status_code=200, bytes_sent=0, latency=0.0):
        event_json = json.dumps({
            "node_api_key": NODE_API_KEY,
            "node_ips": _LOCAL_NODE_IPS,
            "req_seq": req_item.get("req_seq", 0),
            "src_port": req_item.get("src_port", 0),
            "client_ip": req_item["client_ip"],
            "real_client_ip": req_item.get("real_client_ip", ""),
            "cloudflare_ip": req_item.get("cloudflare_ip", ""),
            "http_method": req_item["http_method"],
            "uri": req_item["uri"],
            "query_params": req_item["query_params"],
            "status_code": status_code,
            "bytes_sent": bytes_sent,
            "latency_ms": round(max(0.0, latency), 4),
            "user_agent": req_item["user_agent"],
            "referer": req_item["referer"],
            "headers": req_item.get("headers", {}),
        })
        msg = f"<190>nginx: {event_json}".encode("utf-8", errors="ignore")
        udp_sock.sendto(msg[:60000], (target_host, SYSLOG_PORT))

    def flush_expired_pending(now_ts):
        for k, req_item in list(pending_http.items()):
            if now_ts - req_item["ts"] >= 0.8:
                pending_http.pop(k, None)
                hdrs = req_item.get("headers")
                if isinstance(hdrs, dict):
                    hdrs["backend_slow"] = True
                emit_pending_item(req_item, status_code=200, bytes_sent=0, latency=now_ts - req_item["ts"])
        if len(pending_http) > 10000:
            # Protección anti-OOM bajo ataques DoS extremos: despachar los más antiguos inmediatamente
            oldest_keys = sorted(pending_http.keys(), key=lambda x: pending_http[x]["ts"])[:2500]
            for ok_k in oldest_keys:
                old_item = pending_http.pop(ok_k, None)
                if old_item:
                    emit_pending_item(old_item, status_code=200, bytes_sent=0, latency=now_ts - old_item["ts"])

    while True:
        try:
            try:
                raw_packet, addr = raw_sock.recvfrom(65535)
            except socket.timeout:
                now_ts = time.time()
                flush_expired_pending(now_ts)
                last_flush = now_ts
                continue

            now = time.time()
            if now - last_flush >= 0.5:
                flush_expired_pending(now)
                last_flush = now
            # En loopback (lo), Linux entrega cada paquete dos veces (entrada y salida PACKET_OUTGOING=4)
            if addr and len(addr) >= 3 and addr[0] == "lo" and addr[2] == 4:
                continue

            if len(raw_packet) < 34:
                continue

            eth_proto = struct.unpack("!H", raw_packet[12:14])[0]
            eth_offset = 14
            if eth_proto == 0x8100:  # 802.1Q VLAN
                if len(raw_packet) < 38:
                    continue
                eth_proto = struct.unpack("!H", raw_packet[16:18])[0]
                eth_offset = 18

            if eth_proto == 0x0800:  # IPv4
                ver_ihl = raw_packet[eth_offset]
                ihl = (ver_ihl & 0x0F) * 4
                if raw_packet[eth_offset + 9] != 6:  # Solo TCP
                    continue
                ip_end = eth_offset + ihl
                if len(raw_packet) < ip_end + 20:
                    continue
                src_ip = socket.inet_ntoa(raw_packet[eth_offset + 12 : eth_offset + 16])
                dst_ip = socket.inet_ntoa(raw_packet[eth_offset + 16 : eth_offset + 20])
            elif eth_proto == 0x86DD:  # IPv6
                if len(raw_packet) < eth_offset + 60:
                    continue
                if raw_packet[eth_offset + 6] != 6:  # Solo TCP (Next Header = 6)
                    continue
                ip_end = eth_offset + 40
                src_ip = socket.inet_ntop(socket.AF_INET6, raw_packet[eth_offset + 8 : eth_offset + 24])
                dst_ip = socket.inet_ntop(socket.AF_INET6, raw_packet[eth_offset + 24 : eth_offset + 40])
            else:
                continue

            src_port, dst_port = struct.unpack("!HH", raw_packet[ip_end : ip_end + 4])

            # Ignorar tráfico propio hacia Mithril SIEM o SSH
            if src_port in (22, SYSLOG_PORT, target_port) or dst_port in (22, SYSLOG_PORT, target_port):
                continue

            tcp_header_len = ((raw_packet[ip_end + 12] >> 4) & 0x0F) * 4
            payload_start = ip_end + tcp_header_len
            if payload_start >= len(raw_packet):
                continue

            payload = raw_packet[payload_start:]
            if len(payload) < 8:
                continue

            # 1. Petición HTTP en memoria (entrante directa o desencriptada por Nginx hacia upstream)
            if payload.startswith(HTTP_METHODS_BYTES):
                head_End = payload.find(b"\r\n\r\n")
                header_bytes = payload[:head_End] if head_End != -1 else payload[:16384]
                header_text = header_bytes.decode("latin-1", errors="ignore")
                lines = header_text.split("\r\n")
                if not lines:
                    continue

                req_parts = lines[0].split(" ")
                if len(req_parts) < 2:
                    continue
                method = req_parts[0].upper()[:10]
                full_uri = req_parts[1]

                headers_map = {}
                for hline in lines[1:]:
                    if ":" in hline:
                        k, v = hline.split(":", 1)
                        headers_map[k.strip().lower()] = v.strip()

                # Extraer todas las cabeceras posibles donde Cloudflare o Nginx colocan la IP real y la IP del nodo
                cf_connecting_ip = (
                    headers_map.get("cf-connecting-ip")
                    or headers_map.get("true-client-ip")
                    or headers_map.get("x-cluster-client-ip")
                    or ""
                ).strip()
                xff_raw = headers_map.get("x-forwarded-for", "")
                xff_parts = [p.strip() for p in xff_raw.split(",") if p.strip()]
                x_real_ip = headers_map.get("x-real-ip", "").strip()
                cf_ray = headers_map.get("cf-ray", "").strip()
                cf_country = headers_map.get("cf-ipcountry", "").strip()

                # Separar con precisión determinista por petición (CERO cruce de IPs entre conexiones):
                # 1. Identificar si ESTA petición específica pasó por un nodo de Cloudflare
                cf_node_ip = ""
                for cand in [x_real_ip, *xff_parts, src_ip]:
                    if cand and is_cf_ip(cand):
                        cf_node_ip = cand
                        break

                is_via_cloudflare = bool(cf_node_ip or cf_connecting_ip or cf_ray or cf_country)

                # Si tráfico de Cloudflare llega encapsulado desde una IP privada (balanceador interno),
                # proteger automáticamente esa IP privada para que Fail2ban jamás pueda bloquear el balanceador.
                if is_via_cloudflare and src_ip and not is_cf_ip(src_ip) and not is_own_balancer_ip(src_ip):
                    register_protected_balancer_ip(src_ip)

                # 2. Extraer la IP Real del Cliente (externa detrás de Cloudflare, directa a IP pública, o LAN local)
                real_origin_ip = ""
                if is_via_cloudflare:
                    for cand in [cf_connecting_ip, *xff_parts, x_real_ip]:
                        if cand and not is_cf_ip(cand) and not is_own_balancer_ip(cand):
                            real_origin_ip = cand
                            break
                else:
                    # Tráfico directo (red local LAN o acceso directo a IP pública sin pasar por Cloudflare)
                    for cand in [x_real_ip, *xff_parts, src_ip]:
                        if cand and not is_cf_ip(cand) and not is_own_balancer_ip(cand):
                            real_origin_ip = cand
                            break

                ua_hdr = headers_map.get("user-agent", "")
                ua_low = ua_hdr.lower()
                # Descartar únicamente sondas internas de salud conocidas de Cloudflare sin IP de cliente real;
                # NUNCA descartar una petición HTTP real aunque falte la cabecera CF-Connecting-IP.
                if is_via_cloudflare and not real_origin_ip and (
                    "cloudflare-traffic-manager" in ua_low
                    or "cloudflare-healthchecks" in ua_low
                    or "cloudflare-ssldetector" in ua_low
                ):
                    continue

                edge_ip = cf_node_ip if is_via_cloudflare else (real_origin_ip or src_ip)
                real_ip = real_origin_ip

                # Ignorar peticiones internas de chequeo de estado de este mismo servidor
                if (real_ip or edge_ip) in _OWN_HOST_IPS and any(p in full_uri for p in ("/stub_status", "/nginx_status", "/metrics")):
                    continue

                host_hdr = headers_map.get("host", "")
                if "?" in full_uri:
                    uri, query_params = full_uri.split("?", 1)
                else:
                    uri, query_params = full_uri, ""

                body_snippet = _extract_safe_body_snippet(payload, head_End, headers_map) if method in ("POST", "PUT", "PATCH", "DELETE") else ""

                display_uri = f"[{host_hdr}] {uri}" if host_hdr and not uri.startswith("[") else uri
                primary_ip = (real_ip or cf_node_ip or src_ip) if not is_via_cloudflare else (cf_node_ip or real_ip or src_ip)
                recent_client_activity[primary_ip] = now
                if real_ip:
                    recent_client_activity[real_ip] = now

                req_headers_info = {
                    "host": host_hdr,
                    "cf_connecting_ip": cf_connecting_ip,
                    "x_forwarded_for": xff_raw,
                    "x_real_ip": x_real_ip,
                    "cf_ray": cf_ray,
                    "cf_ipcountry": cf_country,
                    "cloudflare_ip": cf_node_ip if is_via_cloudflare else "",
                    "real_client_ip": real_ip,
                    "edge_ip": edge_ip,
                    "raw_src_ip": src_ip,
                    "node_public_ip": _OWN_PUBLIC_WAN_IP,
                }
                if body_snippet:
                    req_headers_info["body_snippet"] = body_snippet

                req_seq_counter += 1
                conn_key = (src_ip, src_port, dst_ip, dst_port)
                prev_pending = pending_http.pop(conn_key, None)
                if prev_pending:
                    # En conexiones keep-alive/pipelining bajo DoS, despachar la petición previa en vez de sobrescribirla
                    emit_pending_item(prev_pending, status_code=200, bytes_sent=0, latency=now - prev_pending["ts"])

                pending_http[conn_key] = {
                    "ts": now,
                    "req_seq": req_seq_counter,
                    "src_port": src_port,
                    "client_ip": real_ip or primary_ip,
                    "real_client_ip": real_ip,
                    "cloudflare_ip": cf_node_ip if is_via_cloudflare else "",
                    "http_method": method,
                    "uri": display_uri,
                    "query_params": query_params,
                    "user_agent": headers_map.get("user-agent", ""),
                    "referer": headers_map.get("referer", host_hdr),
                    "headers": req_headers_info,
                }

            # 2. Respuesta HTTP en memoria (empareja el código de estado 200/404/500/403 con la petición)
            elif payload.startswith((b"HTTP/1.1 ", b"HTTP/1.0 ")):
                req_key = (dst_ip, dst_port, src_ip, src_port)
                req_item = pending_http.pop(req_key, None)
                if req_item:
                    first_line = payload[:64].decode("latin-1", errors="ignore").split("\r\n")[0]
                    parts = first_line.split(" ")
                    status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 200
                    emit_pending_item(req_item, status_code=status_code, bytes_sent=len(payload), latency=now - req_item["ts"])

            # 3. Handshake TLS ClientHello en puerto 443 (solo clientes directos que no sean nodos Cloudflare)
            elif dst_port == 443 and payload[0] == 0x16:
                if is_cf_ip(src_ip):
                    continue
                sni = extract_tls_sni(payload)
                if sni and (now - recent_client_activity.get(src_ip, 0)) > 2.5:
                    recent_client_activity[src_ip] = now
                    event_json = json.dumps({
                        "node_api_key": NODE_API_KEY,
                        "node_ips": _LOCAL_NODE_IPS,
                        "client_ip": src_ip,
                        "real_client_ip": "",
                        "cloudflare_ip": src_ip if is_cf_ip(src_ip) else "",
                        "http_method": "HTTPS",
                        "uri": f"[{sni}] /",
                        "query_params": "",
                        "status_code": 200,
                        "bytes_sent": len(payload),
                        "latency_ms": 0.0,
                        "user_agent": f"TLS SNI ({sni})",
                        "referer": sni,
                        "headers": {
                            "host": sni,
                            "cloudflare_ip": src_ip if is_cf_ip(src_ip) else "",
                            "real_client_ip": "",
                        }
                    })
                    msg = f"<190>nginx: {event_json}".encode("utf-8", errors="ignore")
                    udp_sock.sendto(msg[:60000], (target_host, SYSLOG_PORT))

        except Exception:
            pass

def main():
    global BLOCK_METHOD, SYNC_INTERVAL, _OWN_PUBLIC_WAN_IP
    if not NODE_API_KEY:
        print("❌ [FATAL] La variable de entorno NODE_API_KEY es obligatoria.")
        print("   Obten tu token en el panel de Mithril: Nodos -> Configurar Nodo.")
        sys.exit(1)

    init_runtime_identity()

    print("=" * 60)
    print(f"🛡️  MITHRIL BOUNCER AGENT v{AGENT_VERSION} - INICIADO")
    print(f"   SIEM Destino   : {MITHRIL_URL}")
    print(f"   Metodo Bloqueo : {BLOCK_METHOD} (Jail: {FAIL2BAN_JAIL})")
    print(f"   Accion Fail2ban: {F2B_ACTION_MARKER_V3} (Sin OUTPUT)")
    print(f"   Intervalo Sync : {SYNC_INTERVAL} segundos")
    if _OWN_PUBLIC_WAN_IP:
        print(f"   IP Pública WAN : {_OWN_PUBLIC_WAN_IP}")
    print("=" * 60)

    init_firewall()
    t_mirror = threading.Thread(target=kernel_network_mirror_worker, daemon=True)
    t_mirror.start()
    last_banned_set: Optional[Set[str]] = None
    last_protected_set: Optional[Set[str]] = None
    last_flush_epoch: float = 0.0
    last_wan_probe = time.time() if _OWN_PUBLIC_WAN_IP else 0.0

    env_lat = os.getenv("NODE_LAT", "").strip()
    env_lon = os.getenv("NODE_LON", "").strip()

    while True:
        cpu = get_cpu_usage()
        ram = get_ram_usage()
        nginx_ver = get_nginx_version()
        active_conns = get_active_connections()

        # Refrescar IP pública WAN cada 30 min (o cada 5 min si falló al iniciar)
        now_t = time.time()
        probe_interval = 1800 if _OWN_PUBLIC_WAN_IP else 300
        if now_t - last_wan_probe >= probe_interval:
            last_wan_probe = now_t
            wan_cand = discover_own_public_wan_ip()
            if wan_cand:
                _OWN_PUBLIC_WAN_IP = normalize_ip(wan_cand) or wan_cand
                with _PROTECTED_LOCK:
                    _OWN_PROTECTED_WAN_IPS.add(_OWN_PUBLIC_WAN_IP)

        # 1. Enviar Heartbeat y Telemetria al SIEM (incluyendo IP pública WAN real y contadores de intentos repelidos)
        hb_data = {
            "status": "ok",
            "cpu": cpu,
            "ram": ram,
            "nginx_version": nginx_ver,
            "active_connections": active_conns,
            "rps": 0,
            "node_ips": _LOCAL_NODE_IPS,
            "public_ip": _OWN_PUBLIC_WAN_IP,
            "blocked_hits": collect_blocked_hit_counters(),
        }
        if env_lat and env_lon:
            try:
                hb_data["latitude"] = float(env_lat)
                hb_data["longitude"] = float(env_lon)
            except ValueError:
                pass
        status_code, resp = http_request(f"{MITHRIL_URL}/nodes/api/heartbeat/", method="POST", data=hb_data)
        if status_code == 200:
            remote_method = resp.get("block_method")
            if remote_method and remote_method != BLOCK_METHOD and BLOCK_METHOD != "monitor":
                print(f"🔄 [CONFIG] Método de bloqueo actualizado desde Mithril SIEM: {BLOCK_METHOD} -> {remote_method}")
                BLOCK_METHOD = remote_method
                last_banned_set = None
        else:
            print(f"⚠️ [HEARTBEAT] Respuesta inesperada del SIEM ({status_code}): {resp.get('error', '')}")

        # 2. Sincronizar Bans Aprobados e IPs Protegidas de Infraestructura
        status_code, sync_resp = http_request(f"{MITHRIL_URL}/mitigation/api/sync-bans/", method="GET")
        if status_code == 200:
            protected_ips = sync_resp.get("protected_ips", [])
            if isinstance(protected_ips, list):
                update_siem_protected_ips(protected_ips)
            current_protected = get_dynamic_protected_snapshot()
            banned_ips = sync_resp.get("banned_ips", [])
            current_set = set(banned_ips)
            try:
                remote_flush_epoch = float(sync_resp.get("flush_epoch") or 0.0)
            except (TypeError, ValueError):
                remote_flush_epoch = 0.0
            should_force_flush = bool(
                sync_resp.get("force_flush")
                and (remote_flush_epoch > last_flush_epoch or (last_banned_set is None and len(current_set) == 0))
            )
            # Auto-reparación (drift check): si Fail2ban/ipset/MITHRIL_REALIP difiere de la lista oficial del SIEM
            # (por ej. IPs residuales en mithril-jail), forzar resincronización automática en este ciclo.
            safe_expected_set = {
                ip_c for ip_c in (normalize_ip(str(x)) for x in banned_ips)
                if ip_c and not is_immune_ip(ip_c)
            }
            has_local_drift = False
            if BLOCK_METHOD == "fail2ban" and last_banned_set is not None and not should_force_flush:
                live_local_set = get_fail2ban_banned_ips()
                if live_local_set != safe_expected_set:
                    has_local_drift = True
                    print(
                        f"🔄 [AUTO-REPARACIÓN] Desfase detectado en firewall local ({len(live_local_set)} activas vs "
                        f"{len(safe_expected_set)} en SIEM); resincronizando..."
                    )

            # Reaplicar si cambió la lista de bloqueos, la infraestructura protegida, llegó force_flush o hay desfase local
            if should_force_flush or has_local_drift or last_banned_set is None or current_set != last_banned_set or current_protected != last_protected_set:
                effective_flush = should_force_flush or (has_local_drift and len(current_set) == 0)
                ok_sync = apply_blocklist(banned_ips, force_flush=effective_flush)
                if ok_sync:
                    last_banned_set = current_set
                    last_protected_set = current_protected
                    if remote_flush_epoch > last_flush_epoch:
                        last_flush_epoch = remote_flush_epoch
        else:
            print(f"⚠️ [SYNC-BANS] Error sincronizando lista de bans ({status_code})")

        time.sleep(SYNC_INTERVAL)

if __name__ == "__main__":
    main()
