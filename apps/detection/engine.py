import os
import re
import zlib
import json
import time
import threading
import urllib.parse
import urllib.request
import ipaddress
from collections import deque
from datetime import timedelta
from django.utils import timezone
from django.core.cache import cache
from django.db import transaction
from django.db.models import F
from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from .models import TrafficLog, SecurityRule, SecurityEvent
from apps.nodes.models import ProxyNode
from apps.mitigation.models import IpReputation, BanCandidate, ActiveBan
from apps.notifications.services import send_telegram_alert, send_telegram_candidate_alert

# Caché en memoria de reglas activas y expresiones regulares precompiladas (TTL 5s)
_RULES_CACHE = {'ts': 0.0, 'rules': [], 'calibrated': False}
# Cooldown por (client_ip, rule_code) para evitar saturar PostgreSQL ante ráfagas DoS/Scanners
_EVENT_COOLDOWN_CACHE = {}
# Control de cadencia de WebSocket por ventana de 1s y envío asíncrono en segundo plano (cero bloqueo en ingesta)
_WS_LAST_BROADCAST = {'window_ts': 0.0, 'count': 0}
_WS_QUEUE_LOCK = threading.Lock()
_WS_QUEUE = deque(maxlen=250)
_WS_WAKE_EVENT = threading.Event()
_WS_WORKER_STARTED = False

def _ws_broadcast_worker():
    while True:
        _WS_WAKE_EVENT.wait(timeout=1.0)
        _WS_WAKE_EVENT.clear()
        while True:
            with _WS_QUEUE_LOCK:
                if not _WS_QUEUE:
                    break
                payload = _WS_QUEUE.popleft()
            try:
                channel_layer = get_channel_layer()
                if channel_layer:
                    async_to_sync(channel_layer.group_send)('soc_live_feed', payload)
            except Exception:
                pass

def _ensure_ws_worker():
    global _WS_WORKER_STARTED
    if not _WS_WORKER_STARTED:
        with _WS_QUEUE_LOCK:
            if not _WS_WORKER_STARTED:
                _WS_WORKER_STARTED = True
                threading.Thread(target=_ws_broadcast_worker, daemon=True).start()
# Control de cadencia para sincronización retroactiva de candidatos a bloqueo
_LAST_CANDIDATE_SYNC = {'ts': 0.0}
_CANDIDATE_SYNC_LOCK = threading.Lock()
_CANDIDATE_CREATE_LOCK = threading.Lock()

# Contadores deslizantes en memoria RAM (cero SELECT COUNT(*) en PostgreSQL por petición)
_MEM_WINDOW_LOCK = threading.Lock()
_MEM_REQ_WINDOW = {}            # client_ip -> deque[monotonic_ts]
_MEM_REQ_BURST_10S = {}         # client_ip -> deque[monotonic_ts] (detección rápida de ráfagas en 10s)
_MEM_ENDPOINT_IP_WINDOW = {}    # (client_ip, endpoint_key) -> deque[monotonic_ts]
_MEM_ENDPOINT_WRITE_WINDOW = {} # (client_ip, endpoint_key) -> deque[monotonic_ts]
_MEM_ENDPOINT_ERR_WINDOW = {}   # (client_ip, endpoint_key) -> deque[monotonic_ts]
_MEM_ENDPOINT_QUERY_WINDOW = {} # (client_ip, endpoint_key) -> deque[(monotonic_ts, query_str)]
_MEM_ENDPOINT_GLOBAL_WINDOW = {}# endpoint_key -> deque[(monotonic_ts, client_ip, status_code)]
_MEM_AUTH_FAIL_WINDOW = {}      # client_ip -> deque[monotonic_ts]
_MEM_404_WINDOW = {}            # client_ip -> deque[(monotonic_ts, uri_path)]
_MEM_EXT_PROBE_WINDOW = {}      # client_ip -> deque[(monotonic_ts, pure_path_ext)]
_MEM_NODE_RPS_WINDOW = {}       # node_id_str -> deque[monotonic_ts]
_REP_MEM_CACHE = {}             # client_ip -> (status_str, monotonic_ts)

_BROWSER_UA_RX = re.compile(
    r'Mozilla/5\.0\s*\([^)]+\).*(?:AppleWebKit/|Gecko/|Firefox/|Edg/|Chrome/|Safari/)',
    re.IGNORECASE,
)
_AUTOMATION_UA_RX = re.compile(
    r'(?:sqlmap|nikto|nmap|gobuster|ffuf|nuclei|dirb|dirbuster|wpscan|hydra|zgrab|masscan|'
    r'acunetix|nessus|burp|curl/|wget/|python-requests|python-urllib|go-http-client|httpx|'
    r'aiohttp|scrapy|libwww-perl|java/|okhttp|headlesschrome|phantomjs|'
    r'k6/|wrk\b|apachebench|siege/|hey/|vegeta|locust|jmeter)',
    re.IGNORECASE,
)
_DOS_ATTACK_TOOL_UA_RX = re.compile(
    r'(?:sqlmap|nikto|nmap|gobuster|ffuf|nuclei|dirb|dirbuster|wpscan|hydra|zgrab|masscan|'
    r'acunetix|nessus|burp|curl/|wget/|python-requests|python-urllib|go-http-client|httpx|'
    r'aiohttp|scrapy|libwww-perl|headlesschrome|phantomjs|'
    r'k6/|wrk\b|apachebench|siege/|hey/|vegeta|locust|jmeter)',
    re.IGNORECASE,
)
_HIGH_CONFIDENCE_WEBSHELL_RX = re.compile(
    r'(?i)(?:(?:^|/)(?:shell|webshell|c99|r57|wso|b374k|alfa|alfa-rex|cmd|backdoor|eval-stdin|'
    r'phpunit|xmlrpc|wp-login|wp-config|adminer|phpinfo|pma|filemanager|upload_shell|probe)\.(?:php\d?|phtml|phar|pht|aspx?|jsp|jspx|cgi|pl|sh)$'
    r'|(?:^|/)(?:rce[_-]?probe|rce\d+|rcephp|rcedir|webshell)[a-z0-9_.-]*(?:/|$))'
)
_ALWAYS_DANGEROUS_RCE_EXT_RX = re.compile(
    r'\.(?:phtml|phar|pht|php[34578]|phps|pgif)$',
    re.IGNORECASE,
)
_ENHANCED_AUTH_BRUTE_REGEX = (
    r'(login|auth|admin|signin|signup|token|session|oauth|wp-login|xmlrpc|'
    r'reset|forgot|recover|password|restore|otp|verify|2fa|mfa)'
)
_DOS_ESCALATION_RULE_CODES = frozenset({
    'R-HTTP-FLOOD-DOS',
    'R-ENDPOINT-DOS-BURST',
    'R-DDOS-ENDPOINT-SURGE',
})
_TELEMETRY_INGEST_SUFFIXES = (
    '/gelf', '/log', '/logs', '/v1/logs', '/v1/traces', '/v1/metrics',
    '/envelope', '/telemetry', '/metrics', '/traces',
    '/heartbeat', '/health', '/healthz', '/ping', '/status',
    '/check_version', '/check-version', '/version', '/sync',
)
_SENSITIVE_DOS_ENDPOINT_RX = re.compile(
    r'(?i)(?:^|/)(?:login|auth|signin|signup|register|reset|forgot|recover|password|'
    r'restore|otp|verify|2fa|mfa|token|oauth|wp-login|xmlrpc)(?:/|$|[._-])'
)
_MEDIA_PREVIEW_ENDPOINT_RX = re.compile(
    r'(?i)(?:^|/)(?:preview|previews|thumb|thumbs|thumbnail|thumbnails|avatar|avatars|'
    r'icon|icons|tile|tiles|image|images|photo|photos)(?:/|$)'
)
_STATIC_DOS_SKIP_EXTS = (
    '.ico', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.woff', '.woff2',
    '.ttf', '.eot', '.css', '.js', '.mjs', '.css.map', '.js.map', '.mp4', '.webm', '.pdf',
)


def _extract_endpoint_identity(uri_str: str, host_hdr: str = ''):
    """Normaliza una URI a (host_low, pure_path_low, display_label) para conteo por endpoint sin hardcodeo."""
    raw = str(uri_str or '/').split('?', 1)[0].strip()
    host = str(host_hdr or '').strip().lower()
    pure_path = raw
    if raw.startswith('[') and '] ' in raw:
        bracket_host, rest = raw[1:].split('] ', 1)
        if not host:
            host = bracket_host.strip().lower()
        pure_path = rest.strip()
    if not pure_path.startswith('/'):
        pure_path = '/' + pure_path
    if len(pure_path) > 1:
        pure_path = pure_path.rstrip('/')
    pure_low = pure_path.lower()
    display = f"[{host}] {pure_path}" if host else pure_path
    return host, pure_low, display


def _is_static_or_telemetry_path(pure_path_low: str, status_code: int) -> bool:
    if pure_path_low in ('/favicon.ico', '/robots.txt', '/sitemap.xml', '/apple-touch-icon.png'):
        return True
    if pure_path_low.endswith(_STATIC_DOS_SKIP_EXTS):
        return True
    return False


def _is_telemetry_accepted_endpoint(pure_path_low: str, status_code: int) -> bool:
    return int(status_code or 0) in (200, 201, 202, 204) and pure_path_low.endswith(_TELEMETRY_INGEST_SUFFIXES)


def _is_explicit_dos_tool_ua(user_agent: str) -> bool:
    ua = str(user_agent or '').strip()
    if not ua:
        return False
    return bool(_DOS_ATTACK_TOOL_UA_RX.search(ua))


def _compute_endpoint_dos_thresholds(
    *,
    base_threshold: int,
    pure_path_low: str,
    http_method: str,
    status_code: int,
    user_agent: str,
    distinct_queries: int = 0,
    is_telemetry_ep: bool = False,
):
    """
    Calcula umbrales adaptativos (total_thr, write_thr, err_thr) para R-ENDPOINT-DOS-BURST
    en ventana corta (10s), de forma 100% agnóstica a aplicaciones y sin IPs hardcodeadas:
    - Estricto en endpoints sensibles de autenticación/reseteo (/reset, /login, /otp, etc.).
    - Estricto en herramientas de carga/escáneres (curl, k6, wrk, python, sqlmap...) y en ráfagas 4xx/5xx.
    - Tolerante para telemetría/logs/heartbeats/sincronización con respuestas HTTP 2xx (cajeros, apps, IoT).
    - Realista para navegadores y apps nativas (.NET, móviles, kioscos sin UA) cuando reciben HTTP 2xx/3xx.
    """
    cfg_base = max(25, int(base_threshold or 60))
    is_write = str(http_method or 'GET').upper() in ('POST', 'PUT', 'PATCH', 'DELETE')
    is_error = 400 <= int(status_code or 200) <= 599
    is_browser = _is_standard_browser_ua(user_agent)
    is_attack_tool = _is_explicit_dos_tool_ua(user_agent)
    is_sensitive = bool(_SENSITIVE_DOS_ENDPOINT_RX.search(pure_path_low or ''))
    is_media_preview = (
        not is_write
        and not is_error
        and bool(_MEDIA_PREVIEW_ENDPOINT_RX.search(pure_path_low or ''))
    )

    if is_sensitive:
        return min(cfg_base, 40), 20, 15

    if is_attack_tool:
        return min(cfg_base, 30), 20, 20

    if is_telemetry_ep and not is_error:
        return max(cfg_base * 2, 150), max(cfg_base * 2, 120), 25

    # Navegadores y apps nativas / cajeros / terminales (incluso sin User-Agent) con respuestas sanas (2xx/3xx)
    write_thr = max(cfg_base, 60)
    err_thr = 25 if is_browser else 20
    if is_media_preview or (not is_write and not is_error and int(distinct_queries or 0) >= 10):
        total_thr = max(cfg_base * 2, 150)
    else:
        total_thr = max(cfg_base, 80)
    return total_thr, write_thr, err_thr


def _count_endpoint_4xx_in_window(endpoint_key: str, now_mono: float, window_sec: int) -> int:
    """Cuenta errores HTTP 4xx en la ventana móvil global de un endpoint sin alterar la firma de retorno existente."""
    cutoff = now_mono - max(5, int(window_sec or 15))
    with _MEM_WINDOW_LOCK:
        dq = _MEM_ENDPOINT_GLOBAL_WINDOW.get(endpoint_key)
        if not dq:
            return 0
        return sum(1 for ts_val, _, st_val in dq if ts_val >= cutoff and 400 <= st_val <= 499)


def _evaluate_ddos_endpoint_surge(
    *,
    base_threshold: int,
    pure_path_low: str,
    g_total: int,
    g_distinct_ips: int,
    g_5xx: int,
    g_4xx: int,
    g_top_ips,
    is_telemetry_ep: bool = False,
):
    """
    Evalúa de forma agnóstica si un pico multi-IP sobre un endpoint es un ataque DDoS real o saturación,
    diferenciándolo de tráfico orgánico distribuido (ej. flotas de cajeros, apps o usuarios haciendo
    1–5 peticiones sanas HTTP 200 por IP):
    - Colapso 5xx (>= 25 errores 500-599 en ventana): alerta inmediata de saturación.
    - Tormenta distribuida de errores 4xx/5xx (>= 60 errores desde >= 3 IPs, max_ip >= 10): alerta inmediata.
    - DDoS volumétrico con HTTP 200: exige concentración real por IP (avg >= 8..10 o max_ip >= 20..35).
    - Escala a BanCandidate únicamente IPs con >= 12..15 peticiones en ventana (nunca clientes con 1–5 hits).
    """
    cfg_base = max(40, int(base_threshold or 80))
    is_sensitive = bool(_SENSITIVE_DOS_ENDPOINT_RX.search(pure_path_low or ''))
    avg_per_ip = (g_total / float(g_distinct_ips)) if g_distinct_ips > 0 else 0.0
    max_ip_cnt = int(g_top_ips[0][1]) if g_top_ips else 0
    total_err = int(g_5xx or 0) + int(g_4xx or 0)

    is_5xx_collapse = int(g_5xx or 0) >= 25
    is_error_flood = (
        g_distinct_ips >= 3
        and total_err >= 60
        and max_ip_cnt >= 10
    )

    if is_sensitive:
        vol_thr = max(120, cfg_base)
        is_volumetric_ddos = (
            g_distinct_ips >= 3
            and g_total >= vol_thr
            and (avg_per_ip >= 8.0 or max_ip_cnt >= 20)
        )
        offender_min_hits = 12
    else:
        vol_thr = max(600, cfg_base * 6) if is_telemetry_ep else max(450, cfg_base * 5)
        is_volumetric_ddos = (
            g_distinct_ips >= 3
            and g_total >= vol_thr
            and (avg_per_ip >= 10.0 or max_ip_cnt >= 35)
        )
        offender_min_hits = 15

    return {
        'triggered': bool(is_5xx_collapse or is_error_flood or is_volumetric_ddos),
        'is_5xx_collapse': is_5xx_collapse,
        'is_error_flood': is_error_flood,
        'is_volumetric_ddos': is_volumetric_ddos,
        'offender_min_hits': offender_min_hits,
        'avg_per_ip': avg_per_ip,
        'max_ip_cnt': max_ip_cnt,
    }


def _record_and_analyze_endpoint_global(endpoint_key: str, client_ip: str, status_code: int, now_mono: float, window_sec: int):
    """
    Registra una petición en la ventana móvil global por endpoint (multi-IP) en RAM y devuelve:
    (total_reqs, distinct_ips_count, errors_5xx_count, top_ips_list[(ip, cnt)]).
    """
    cutoff = now_mono - max(5, int(window_sec or 15))
    with _MEM_WINDOW_LOCK:
        if len(_MEM_ENDPOINT_GLOBAL_WINDOW) > 3000:
            stale = [k for k, dq in _MEM_ENDPOINT_GLOBAL_WINDOW.items() if not dq or dq[-1][0] < cutoff]
            for k in stale[:1500]:
                _MEM_ENDPOINT_GLOBAL_WINDOW.pop(k, None)
        dq = _MEM_ENDPOINT_GLOBAL_WINDOW.get(endpoint_key)
        if dq is None:
            dq = deque()
            _MEM_ENDPOINT_GLOBAL_WINDOW[endpoint_key] = dq
        dq.append((now_mono, client_ip, int(status_code or 200)))
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        total_reqs = len(dq)
        ip_counts = {}
        errors_5xx = 0
        for _, ip_val, st_val in dq:
            ip_counts[ip_val] = ip_counts.get(ip_val, 0) + 1
            if 500 <= st_val <= 599:
                errors_5xx += 1
        top_ips = sorted(ip_counts.items(), key=lambda item: item[1], reverse=True)[:5]
        return total_reqs, len(ip_counts), errors_5xx, top_ips


def _is_standard_browser_ua(user_agent: str) -> bool:
    ua = str(user_agent or '').strip()
    if not ua:
        return False
    if _AUTOMATION_UA_RX.search(ua):
        return False
    return bool(_BROWSER_UA_RX.search(ua))

def record_node_traffic(node_id, count=1):
    """Registra peticiones recibidas por nodo en ventana móvil de 10s en RAM (cero SELECT COUNT(*) en BD)."""
    if not node_id:
        return
    key = str(node_id)
    now_m = time.monotonic()
    cutoff = now_m - 10.0
    with _MEM_WINDOW_LOCK:
        dq = _MEM_NODE_RPS_WINDOW.get(key)
        if dq is None:
            dq = deque()
            _MEM_NODE_RPS_WINDOW[key] = dq
        for _ in range(max(1, int(count))):
            dq.append(now_m)
        while dq and dq[0] < cutoff:
            dq.popleft()

def get_node_live_rps(node_id):
    """Calcula RPS en tiempo real desde RAM (ventana 10s) en 0.005 ms sin consultar PostgreSQL."""
    if not node_id:
        return 0
    key = str(node_id)
    cutoff = time.monotonic() - 10.0
    with _MEM_WINDOW_LOCK:
        dq = _MEM_NODE_RPS_WINDOW.get(key)
        if not dq:
            return 0
        while dq and dq[0] < cutoff:
            dq.popleft()
        cnt = len(dq)
    return max(1, round(cnt / 10)) if cnt > 0 else 0

def invalidate_reputation_cache(client_ip=None):
    if client_ip:
        _REP_MEM_CACHE.pop(str(client_ip).strip(), None)
    else:
        _REP_MEM_CACHE.clear()

def _record_and_count_window(store, client_ip, now_mono, window_sec, value=None):
    """Registra un evento en ventana móvil en RAM y devuelve el conteo (o conteo de valores distintos si value != None)."""
    cutoff = now_mono - max(1, window_sec)
    with _MEM_WINDOW_LOCK:
        if len(store) > 5000:
            # Limpiar entradas antiguas para mantener uso de RAM acotado (<5 MB)
            stale_keys = [
                k for k, dq in store.items()
                if not dq or (dq[-1][0] if isinstance(dq[-1], tuple) else dq[-1]) < cutoff
            ]
            for k in stale_keys[:2500]:
                store.pop(k, None)
        dq = store.get(client_ip)
        if dq is None:
            dq = deque()
            store[client_ip] = dq
        if value is None:
            dq.append(now_mono)
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq)
        else:
            dq.append((now_mono, value))
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            return len({item[1] for item in dq})

ENHANCED_ENV_SCAN_REGEX = (
    r'((^|/)\.env(\b|$)|(^|/)\.git(/|$)|(^|/)\.aws/|(^|/)\.ssh/|(^|/)\.docker/|wp-config|wp-login\.php|wp-admin|xmlrpc\.php|'
    r'phpmyadmin|pma/|myadmin|adminer|phpinfo|\.sql(\.gz|\.bz2|\.zip)?$|\.bak$|\.old$|\.swp$|'
    r'(^|/)\.htaccess|/actuator|/server-status|vendor/phpunit|eval-stdin\.php|boaform|cgi-bin|'
    r'nmaplowercheck|/sdk|/evox/about|/HNAP1|/GponForm|/shell|cmd\.php|cmd\.jsp|owa/auth|autodiscover|/solr/)'
)

def invalidate_rules_cache():
    _RULES_CACHE['ts'] = 0.0

def _calibrate_security_rules_once():
    if _RULES_CACHE.get('calibrated'):
        return
    _RULES_CACHE['calibrated'] = True
    try:
        # Garantizar automáticamente las reglas críticas Anti-DoS/DDoS por endpoint sin migraciones destructivas
        SecurityRule.objects.get_or_create(
            code='R-ENDPOINT-DOS-BURST',
            defaults={
                'name': 'Heurística Anti-DoS de Martilleo de Endpoint por IP (10s)',
                'description': 'Detecta en segundos cuando una IP bombardea repetidamente la misma ruta dinámica (ej. /reset, /login, APIs) con umbrales adaptativos según navegador, método y errores',
                'category': 'RATE_LIMIT',
                'pattern_regex': '',
                'threshold_count': 60,
                'threshold_seconds': 10,
                'risk_points': 90,
                'is_active': True,
            },
        )
        SecurityRule.objects.get_or_create(
            code='R-DDOS-ENDPOINT-SURGE',
            defaults={
                'name': 'Heurística Anti-DDoS Multi-IP y Colapso 5xx por Endpoint (15s)',
                'description': 'Detecta inundaciones distribuidas desde múltiples IPs o picos súbitos de errores 500/502/503/504 sobre una misma ruta dinámica',
                'category': 'RATE_LIMIT',
                'pattern_regex': '',
                'threshold_count': 80,
                'threshold_seconds': 15,
                'risk_points': 95,
                'is_active': True,
            },
        )

        for r in SecurityRule.objects.all():
            updated_fields = []
            if r.code == 'R-ENV-SCAN' and 'wp-login' not in (r.pattern_regex or ''):
                r.pattern_regex = ENHANCED_ENV_SCAN_REGEX
                updated_fields.append('pattern_regex')
            if r.code == 'R-ENDPOINT-DOS-BURST' and r.threshold_count < 60:
                r.threshold_count = 60
                updated_fields.append('threshold_count')
            if r.code in (
                'R-ENV-SCAN', 'R-SQLI-URL', 'R-PATH-TRAVERSAL', 'R-XSS-PAYLOAD',
                'R-RCE-CMD', 'R-SSRF-METADATA', 'R-BAD-USER-AGENT', 'R-HTTP-FLOOD-DOS',
                'R-ENDPOINT-DOS-BURST', 'R-DDOS-ENDPOINT-SURGE',
            ) and r.risk_points < 80:
                r.risk_points = 80
                updated_fields.append('risk_points')
            elif r.code == 'R-SCAN-404-BRUTE':
                if r.threshold_count < 40:
                    r.threshold_count = 40
                    updated_fields.append('threshold_count')
                if r.risk_points < 80:
                    r.risk_points = 80
                    updated_fields.append('risk_points')
            elif r.code == 'R-AUTH-BRUTE-401':
                if 'reset' not in (r.pattern_regex or ''):
                    r.pattern_regex = _ENHANCED_AUTH_BRUTE_REGEX
                    updated_fields.append('pattern_regex')
                if r.threshold_count < 15:
                    r.threshold_count = 15
                    updated_fields.append('threshold_count')
                if r.risk_points < 80:
                    r.risk_points = 80
                    updated_fields.append('risk_points')
            elif r.code == 'R-DIRECT-IP-ACCESS' and r.risk_points < 80:
                r.risk_points = 80
                updated_fields.append('risk_points')
            if updated_fields:
                r.save(update_fields=updated_fields)
    except Exception:
        pass

def get_cached_active_rules():
    now_mono = time.monotonic()
    if (now_mono - _RULES_CACHE['ts']) > 5.0 or not _RULES_CACHE['rules']:
        _calibrate_security_rules_once()
        rules_list = list(SecurityRule.objects.filter(is_active=True))
        for r in rules_list:
            if r.pattern_regex:
                try:
                    r._compiled_regex = re.compile(r.pattern_regex, re.IGNORECASE)
                except re.error:
                    r._compiled_regex = None
            else:
                r._compiled_regex = None
        _RULES_CACHE['rules'] = rules_list
        _RULES_CACHE['ts'] = now_mono
    return _RULES_CACHE['rules']

def _is_in_event_cooldown(client_ip, rule_code, cooldown_sec=4.0):
    now_mono = time.monotonic()
    if len(_EVENT_COOLDOWN_CACHE) > 4000:
        cutoff = now_mono - 15.0
        for k in [k for k, v in _EVENT_COOLDOWN_CACHE.items() if v < cutoff]:
            _EVENT_COOLDOWN_CACHE.pop(k, None)
    key = (client_ip, rule_code)
    last_ts = _EVENT_COOLDOWN_CACHE.get(key, 0.0)
    if (now_mono - last_ts) < cooldown_sec:
        return True
    _EVENT_COOLDOWN_CACHE[key] = now_mono
    return False

# ==============================================================================
# INTEGRACIÓN DINÁMICA DE IPs DE CLOUDFLARE (API OFICIAL + CACHÉ PERSISTENTE)
# ==============================================================================
CLOUDFLARE_JSON_API_URL = "https://api.cloudflare.com/client/v4/ips"
CLOUDFLARE_IPS_V4_URL = "https://www.cloudflare.com/ips-v4"
CLOUDFLARE_IPS_V6_URL = "https://www.cloudflare.com/ips-v6"
CLOUDFLARE_CACHE_KEY = "mithril:cloudflare_dynamic_ips_v1"
CLOUDFLARE_LOCAL_FILE = "/tmp/mithril_cloudflare_ips.json"
CLOUDFLARE_SYNC_TTL_SEC = 3600  # Auto-revalidar cada 1 hora desde la API oficial de Cloudflare

# Semilla inicial de respaldo únicamente en caso de arranque sin internet
_BOOTSTRAP_IPV4 = [
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
    '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
    '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
]
_BOOTSTRAP_IPV6 = [
    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
    '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
]

_CF_STATE_LOCK = threading.Lock()
_CF_DYNAMIC_STATE = {
    'ipv4_cidrs': list(_BOOTSTRAP_IPV4),
    'ipv6_cidrs': list(_BOOTSTRAP_IPV6),
    'networks': [ipaddress.ip_network(c, strict=False) for c in (_BOOTSTRAP_IPV4 + _BOOTSTRAP_IPV6)],
    'etag': 'bootstrap',
    'source': 'Pendiente sincronización con api.cloudflare.com',
    'last_sync_epoch': 0.0,
    'last_sync_str': 'Sincronizando...',
    'syncing': False,
    'last_error': '',
}
_CF_IP_CACHE = {}


def _compile_cf_networks(ipv4_list, ipv6_list):
    nets = []
    clean_v4, clean_v6 = [], []
    for c in ipv4_list:
        c_str = str(c).strip()
        if not c_str:
            continue
        try:
            nets.append(ipaddress.ip_network(c_str, strict=False))
            clean_v4.append(c_str)
        except Exception:
            pass
    for c in ipv6_list:
        c_str = str(c).strip()
        if not c_str:
            continue
        try:
            nets.append(ipaddress.ip_network(c_str, strict=False))
            clean_v6.append(c_str)
        except Exception:
            pass
    return clean_v4, clean_v6, nets


def _apply_cf_state(ipv4_list, ipv6_list, etag, source, sync_epoch=None, sync_str=None):
    clean_v4, clean_v6, nets = _compile_cf_networks(ipv4_list, ipv6_list)
    if not nets:
        return False
    now_ep = sync_epoch or time.time()
    now_str = sync_str or timezone.now().strftime('%Y-%m-%d %H:%M:%S UTC')
    with _CF_STATE_LOCK:
        changed = (
            clean_v4 != _CF_DYNAMIC_STATE['ipv4_cidrs']
            or clean_v6 != _CF_DYNAMIC_STATE['ipv6_cidrs']
            or etag != _CF_DYNAMIC_STATE['etag']
        )
        _CF_DYNAMIC_STATE['ipv4_cidrs'] = clean_v4
        _CF_DYNAMIC_STATE['ipv6_cidrs'] = clean_v6
        _CF_DYNAMIC_STATE['networks'] = nets
        _CF_DYNAMIC_STATE['etag'] = etag or 'dynamic'
        _CF_DYNAMIC_STATE['source'] = source
        _CF_DYNAMIC_STATE['last_sync_epoch'] = now_ep
        _CF_DYNAMIC_STATE['last_sync_str'] = now_str
        _CF_DYNAMIC_STATE['last_error'] = ''
        if changed:
            _CF_IP_CACHE.clear()
    return True


def _load_cf_from_shared_cache():
    """Intenta recuperar los rangos dinámicos desde Redis/Django Cache o archivo persistente local."""
    try:
        cached = cache.get(CLOUDFLARE_CACHE_KEY)
        if isinstance(cached, dict) and cached.get('ipv4_cidrs'):
            _apply_cf_state(
                cached.get('ipv4_cidrs', []),
                cached.get('ipv6_cidrs', []),
                cached.get('etag', 'cached'),
                cached.get('source', CLOUDFLARE_JSON_API_URL),
                cached.get('last_sync_epoch', time.time()),
                cached.get('last_sync_str', ''),
            )
            return True
    except Exception:
        pass

    try:
        if os.path.exists(CLOUDFLARE_LOCAL_FILE):
            with open(CLOUDFLARE_LOCAL_FILE, 'r', encoding='utf-8') as f:
                disk_data = json.load(f)
            if isinstance(disk_data, dict) and disk_data.get('ipv4_cidrs'):
                _apply_cf_state(
                    disk_data.get('ipv4_cidrs', []),
                    disk_data.get('ipv6_cidrs', []),
                    disk_data.get('etag', 'disk-cache'),
                    disk_data.get('source', CLOUDFLARE_JSON_API_URL),
                    disk_data.get('last_sync_epoch', 0.0),
                    disk_data.get('last_sync_str', ''),
                )
                return True
    except Exception:
        pass
    return False


def sync_cloudflare_ips(force=False):
    """
    Consulta dinámicamente los endpoints oficiales de Cloudflare:
      1) Primario (JSON API v4): https://api.cloudflare.com/client/v4/ips
      2) Secundario (Texto plano): https://www.cloudflare.com/ips-v4 y https://www.cloudflare.com/ips-v6
    Actualiza los bloques CIDR IPv4 e IPv6 en memoria, Redis y disco sin reiniciar el SIEM.
    """
    if not force and _CF_DYNAMIC_STATE['syncing']:
        return get_cloudflare_sync_status()

    _CF_DYNAMIC_STATE['syncing'] = True
    headers = {
        'User-Agent': 'Mithril-SIEM-ThreatIntel/2.0',
        'Accept': 'application/json, text/plain;q=0.9',
    }
    ipv4_list, ipv6_list = [], []
    etag = ''
    source_used = ''
    err_msg = ''

    # 1. Intentar API Oficial JSON v4 de Cloudflare
    try:
        req = urllib.request.Request(CLOUDFLARE_JSON_API_URL, headers=headers, method='GET')
        with urllib.request.urlopen(req, timeout=6) as resp:
            payload = json.loads(resp.read().decode('utf-8', errors='ignore'))
        if payload.get('success') and isinstance(payload.get('result'), dict):
            res = payload['result']
            ipv4_list = res.get('ipv4_cidrs', []) or []
            ipv6_list = res.get('ipv6_cidrs', []) or []
            etag = res.get('etag', 'cf-api-v4')
            source_used = CLOUDFLARE_JSON_API_URL
    except Exception as e:
        err_msg = str(e)

    # 2. Fallback a los endpoints oficiales de texto plano (/ips-v4 y /ips-v6)
    if not ipv4_list:
        try:
            req4 = urllib.request.Request(CLOUDFLARE_IPS_V4_URL, headers=headers, method='GET')
            with urllib.request.urlopen(req4, timeout=6) as r4:
                ipv4_list = [line.strip() for line in r4.read().decode('utf-8', errors='ignore').splitlines() if line.strip()]
            req6 = urllib.request.Request(CLOUDFLARE_IPS_V6_URL, headers=headers, method='GET')
            with urllib.request.urlopen(req6, timeout=6) as r6:
                ipv6_list = [line.strip() for line in r6.read().decode('utf-8', errors='ignore').splitlines() if line.strip()]
            if ipv4_list:
                etag = f"txt-{len(ipv4_list)}v4-{len(ipv6_list)}v6"
                source_used = f"{CLOUDFLARE_IPS_V4_URL} + /ips-v6"
                err_msg = ''
        except Exception as e2:
            err_msg = f"{err_msg} | Fallback: {e2}".strip(' |')

    try:
        if ipv4_list:
            now_ep = time.time()
            now_str = timezone.now().strftime('%Y-%m-%d %H:%M:%S UTC')
            _apply_cf_state(ipv4_list, ipv6_list, etag, source_used, now_ep, now_str)
            cache_payload = {
                'ipv4_cidrs': _CF_DYNAMIC_STATE['ipv4_cidrs'],
                'ipv6_cidrs': _CF_DYNAMIC_STATE['ipv6_cidrs'],
                'etag': _CF_DYNAMIC_STATE['etag'],
                'source': _CF_DYNAMIC_STATE['source'],
                'last_sync_epoch': now_ep,
                'last_sync_str': now_str,
            }
            try:
                cache.set(CLOUDFLARE_CACHE_KEY, cache_payload, timeout=86400)
            except Exception:
                pass
            try:
                with open(CLOUDFLARE_LOCAL_FILE, 'w', encoding='utf-8') as f:
                    json.dump(cache_payload, f)
            except Exception:
                pass
        else:
            _CF_DYNAMIC_STATE['last_error'] = err_msg or 'No se recibieron CIDRs desde Cloudflare'
            _CF_DYNAMIC_STATE['last_sync_epoch'] = time.time() - (CLOUDFLARE_SYNC_TTL_SEC - 300)  # Reintentar en 5 min
    finally:
        _CF_DYNAMIC_STATE['syncing'] = False

    return get_cloudflare_sync_status()


def ensure_cloudflare_ips_fresh():
    """
    Garantiza que los rangos de Cloudflare estén actualizados desde la API oficial
    sin bloquear jamás el hilo de análisis de tráfico.
    """
    now_ep = time.time()
    if _CF_DYNAMIC_STATE['last_sync_epoch'] == 0.0:
        _load_cf_from_shared_cache()

    if (now_ep - _CF_DYNAMIC_STATE['last_sync_epoch']) > CLOUDFLARE_SYNC_TTL_SEC and not _CF_DYNAMIC_STATE['syncing']:
        t = threading.Thread(target=sync_cloudflare_ips, kwargs={'force': False}, daemon=True)
        t.start()


def get_cloudflare_sync_status():
    """Devuelve el estado actual y la lista dinámica de CIDRs de Cloudflare."""
    ensure_cloudflare_ips_fresh()
    with _CF_STATE_LOCK:
        v4 = list(_CF_DYNAMIC_STATE['ipv4_cidrs'])
        v6 = list(_CF_DYNAMIC_STATE['ipv6_cidrs'])
        return {
            'ipv4_cidrs': v4,
            'ipv6_cidrs': v6,
            'ipv4_count': len(v4),
            'ipv6_count': len(v6),
            'total_cidrs': len(v4) + len(v6),
            'etag': _CF_DYNAMIC_STATE['etag'],
            'source': _CF_DYNAMIC_STATE['source'],
            'last_sync_str': _CF_DYNAMIC_STATE['last_sync_str'],
            'last_error': _CF_DYNAMIC_STATE['last_error'],
            'api_endpoint': CLOUDFLARE_JSON_API_URL,
            'fallback_v4_endpoint': CLOUDFLARE_IPS_V4_URL,
            'fallback_v6_endpoint': CLOUDFLARE_IPS_V6_URL,
        }


def is_cloudflare_ip(ip_str):
    """
    Identifica de forma ultrarrápida (con caché en RAM + actualización dinámica desde api.cloudflare.com)
    si una IP pertenece a la red Edge/CDN de Cloudflare.
    """
    if not ip_str:
        return False
    ensure_cloudflare_ips_fresh()
    ip_clean = str(ip_str).strip()
    if ip_clean in _CF_IP_CACHE:
        return _CF_IP_CACHE[ip_clean]
    try:
        ip_obj = ipaddress.ip_address(ip_clean)
        networks = _CF_DYNAMIC_STATE['networks']
        is_cf = any(ip_obj in net for net in networks)
    except Exception:
        is_cf = False
    if len(_CF_IP_CACHE) > 5000:
        _CF_IP_CACHE.clear()
    _CF_IP_CACHE[ip_clean] = is_cf
    return is_cf


def _is_valid_ip(ip_candidate):
    if not ip_candidate:
        return False
    s = str(ip_candidate).strip()
    if not s or s == '-':
        return False
    try:
        ipaddress.ip_address(s)
        return True
    except Exception:
        return False


_LOCAL_VPN_V4_NETWORKS = (
    ipaddress.ip_network('10.0.0.0/8'),       # RFC 1918 LAN / VPN corporativa (FortiGate, OpenVPN, IPsec)
    ipaddress.ip_network('172.16.0.0/12'),    # RFC 1918 LAN / Contenedores / VPN
    ipaddress.ip_network('192.168.0.0/16'),   # RFC 1918 LAN interna
    ipaddress.ip_network('100.64.0.0/10'),    # RFC 6598 Shared / CGNAT / Tailscale / WireGuard / VPN
    ipaddress.ip_network('127.0.0.0/8'),      # Loopback IPv4
    ipaddress.ip_network('169.254.0.0/16'),   # Link-Local / APIPA / Cloud metadata
    ipaddress.ip_network('0.0.0.0/8'),        # Unspecified / red local
    ipaddress.ip_network('224.0.0.0/4'),      # Multicast IPv4
    ipaddress.ip_network('240.0.0.0/4'),      # Reservado IPv4
)

_LOCAL_VPN_V6_NETWORKS = (
    ipaddress.ip_network('::1/128'),          # Loopback IPv6
    ipaddress.ip_network('::/128'),           # Unspecified IPv6
    ipaddress.ip_network('fc00::/7'),         # RFC 4193 Unique Local Address (ULA / LAN / VPN IPv6)
    ipaddress.ip_network('fe80::/10'),        # RFC 4291 Link-Local IPv6
    ipaddress.ip_network('ff00::/8'),         # Multicast IPv6
)


def _clean_ip_token(ip_str):
    if not ip_str:
        return ''
    s = str(ip_str).strip()
    if s.startswith('[') and ']' in s:
        s = s[1:s.index(']')]
    if '%' in s:
        s = s.split('%', 1)[0]
    return s.strip()


def is_private_local_ip(ip_str):
    """
    Detecta si una dirección IP pertenece a rangos locales, privados o de VPN/infraestructura interna:
    - RFC 1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) — LAN y VPN corporativas
    - RFC 6598 Shared/CGNAT/VPN (100.64.0.0/10 — Tailscale, WireGuard, VPNs privadas)
    - Loopback (127.0.0.0/8, ::1), Link-Local (169.254.0.0/16, fe80::/10)
    - IPv6 ULA (fc00::/7), Reservadas, Multicast, Unspecified e IPv4-mapeadas (::ffff:...)
    """
    if not ip_str:
        return False
    s = _clean_ip_token(ip_str)
    if not s or s.lower() in ('localhost', '-', 'unknown'):
        return True
    try:
        ip_obj = ipaddress.ip_address(s)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return any(ip_obj in net for net in _LOCAL_VPN_V4_NETWORKS)
        return any(ip_obj in net for net in _LOCAL_VPN_V6_NETWORKS)
    except ValueError:
        return False


# ==============================================================================
# AUTODESCUBRIMIENTO DINÁMICO DE INFRAESTRUCTURA PROPIA (CERO IPs HARDCODEADAS)
# ==============================================================================
OWN_WAN_CACHE_KEY = 'mithril:own_public_wan_info:v1'
_OWN_INFRA_LOCK = threading.Lock()
_OWN_INFRA_STATE = {
    'public_wan_ips': set(),
    'public_wan_country': '',
    'internal_node_ips': {'127.0.0.1', '::1'},
    'last_wan_probe_epoch': 0.0,
    'last_db_refresh_epoch': 0.0,
    'probing_wan': False,
}
_GEOIP_MEM_CACHE = {}


def _probe_own_public_wan_worker():
    """
    Descubre automáticamente la IP Pública WAN de salida del propio entorno y su país ISO
    consultando reflectores públicos estándar (Cloudflare Trace / ipify), sin hardcodear ninguna IP.
    """
    try:
        for url in ('https://1.1.1.1/cdn-cgi/trace', 'https://api.ipify.org', 'https://icanhazip.com'):
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'Mithril-SIEM/2.1'}, method='GET')
                with urllib.request.urlopen(req, timeout=3) as resp:
                    body = resp.read().decode('utf-8', errors='ignore').strip()
                discovered_ip = ''
                discovered_cc = ''
                if 'ip=' in body:
                    for line in body.splitlines():
                        if line.startswith('ip='):
                            discovered_ip = line.split('=', 1)[1].strip()
                        elif line.startswith('loc='):
                            discovered_cc = line.split('=', 1)[1].strip().upper()
                else:
                    discovered_ip = body
                if _is_valid_ip(discovered_ip) and not is_private_local_ip(discovered_ip):
                    register_own_public_wan_ip(discovered_ip, discovered_cc)
                    break
            except Exception:
                continue
    finally:
        _OWN_INFRA_STATE['probing_wan'] = False
        _OWN_INFRA_STATE['last_wan_probe_epoch'] = time.time()


def register_own_public_wan_ip(ip_str, country_code=''):
    """Registra dinámicamente en RAM y Redis una IP Pública WAN perteneciente a la propia infraestructura."""
    if not _is_valid_ip(ip_str) or is_private_local_ip(ip_str) or is_cloudflare_ip(ip_str):
        return
    s = str(ip_str).strip()
    cc = str(country_code or '').strip().upper()
    with _OWN_INFRA_LOCK:
        _OWN_INFRA_STATE['public_wan_ips'].add(s)
        if cc and cc not in ('XX', 'T1', '-'):
            _OWN_INFRA_STATE['public_wan_country'] = cc
        payload = {
            'ips': list(_OWN_INFRA_STATE['public_wan_ips']),
            'country': _OWN_INFRA_STATE['public_wan_country'],
        }
    try:
        cache.set(OWN_WAN_CACHE_KEY, payload, timeout=86400)
    except Exception:
        pass


def _refresh_own_infra_ips_if_needed():
    now_ep = time.time()
    # 1. Sondear la IP Pública WAN del servidor en segundo plano cada 30 minutos
    if (now_ep - _OWN_INFRA_STATE['last_wan_probe_epoch']) > 1800 and not _OWN_INFRA_STATE['probing_wan']:
        _OWN_INFRA_STATE['probing_wan'] = True
        try:
            cached = cache.get(OWN_WAN_CACHE_KEY)
            if isinstance(cached, dict):
                with _OWN_INFRA_LOCK:
                    for ip_c in cached.get('ips', []):
                        if _is_valid_ip(ip_c):
                            _OWN_INFRA_STATE['public_wan_ips'].add(ip_c)
                    if cached.get('country') and not _OWN_INFRA_STATE['public_wan_country']:
                        _OWN_INFRA_STATE['public_wan_country'] = cached['country']
        except Exception:
            pass
        threading.Thread(target=_probe_own_public_wan_worker, daemon=True).start()

    # 2. Sincronizar nodos registrados e IPs en lista blanca desde PostgreSQL cada 45 segundos
    if (now_ep - _OWN_INFRA_STATE['last_db_refresh_epoch']) > 45:
        _OWN_INFRA_STATE['last_db_refresh_epoch'] = now_ep
        try:
            node_ips = set(ProxyNode.objects.values_list('ip_address', flat=True))
            own_wan_db = set(
                IpReputation.objects.filter(asn='OWN_INFRASTRUCTURE').values_list('client_ip', flat=True)
            )
            whitelisted_db = set(
                IpReputation.objects.filter(status='WHITELISTED').values_list('client_ip', flat=True)
            )
            with _OWN_INFRA_LOCK:
                for nip in (node_ips | whitelisted_db):
                    if _is_valid_ip(nip):
                        if is_private_local_ip(nip):
                            _OWN_INFRA_STATE['internal_node_ips'].add(nip)
                        else:
                            _OWN_INFRA_STATE['public_wan_ips'].add(nip)
                for wip in own_wan_db:
                    if _is_valid_ip(wip) and not is_private_local_ip(wip):
                        _OWN_INFRA_STATE['public_wan_ips'].add(wip)
        except Exception:
            pass


def get_own_public_wan_ips():
    """
    Devuelve el conjunto de IPs Públicas WAN propias de la infraestructura:
      - Autodescubiertas en tiempo de ejecución (reflector WAN / agentes mithril-bouncer / monitores internos)
      - Registradas en BD con ASN 'OWN_INFRASTRUCTURE'
      - Opcionalmente declaradas en la variable de entorno MITHRIL_OWN_PUBLIC_IPS
    """
    _refresh_own_infra_ips_if_needed()
    env_extra = os.environ.get('MITHRIL_OWN_PUBLIC_IPS', '')
    extra_set = {x.strip() for x in env_extra.split(',') if _is_valid_ip(x.strip())}
    with _OWN_INFRA_LOCK:
        return set(_OWN_INFRA_STATE['public_wan_ips']) | extra_set


def get_own_internal_infra_ips():
    """
    Devuelve el conjunto de IPs internas de la infraestructura (nodos Proxy registrados,
    loopback, IPs en lista blanca y variable opcional MITHRIL_PROTECTED_IPS).
    """
    _refresh_own_infra_ips_if_needed()
    env_extra = os.environ.get('MITHRIL_PROTECTED_IPS', '')
    extra_set = {x.strip() for x in env_extra.split(',') if _is_valid_ip(x.strip())}
    with _OWN_INFRA_LOCK:
        return set(_OWN_INFRA_STATE['internal_node_ips']) | extra_set


def is_own_public_wan_ip(ip_str):
    """
    Detecta dinámicamente si una IP pública corresponde a la propia IP pública WAN de la infraestructura
    (por ejemplo cuando un monitor interno como Zabbix o un servicio propio sale a Internet y entra por Cloudflare).
    ESTA IP TIENE INMUNIDAD ABSOLUTA Y JAMÁS DEBE BLOQUEARSE.
    """
    if not ip_str:
        return False
    return str(ip_str).strip() in get_own_public_wan_ips()


def _is_in_env_protected_cidrs(ip_str):
    """Permite proteger subredes CIDR adicionales (ej. VPN pública corporativa) vía MITHRIL_PROTECTED_IPS / MITHRIL_PROTECTED_CIDRS."""
    raw = ",".join(
        filter(
            None,
            [
                os.environ.get('MITHRIL_PROTECTED_IPS', ''),
                os.environ.get('MITHRIL_PROTECTED_CIDRS', ''),
            ],
        )
    )
    if not raw or '/' not in raw:
        return False
    s = _clean_ip_token(ip_str)
    try:
        ip_obj = ipaddress.ip_address(s)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
    except ValueError:
        return False
    for token in raw.replace(';', ',').split(','):
        tok = token.strip()
        if '/' not in tok:
            continue
        try:
            net = ipaddress.ip_network(tok, strict=False)
            if ip_obj.version == net.version and ip_obj in net:
                return True
        except ValueError:
            continue
    return False


def is_own_infrastructure_ip(ip_str):
    """
    Verifica dinámicamente si una IP pertenece a la infraestructura crítica propia (WAN Pública propia,
    Nodos Proxy registrados, Servidores en Lista Blanca, CIDRs protegidos por entorno o Loopback).
    Nunca debe ser bloqueada.
    """
    if not ip_str:
        return False
    s = _clean_ip_token(ip_str)
    if not s:
        return False
    if s in get_own_internal_infra_ips() or is_own_public_wan_ip(s):
        return True
    if _is_in_env_protected_cidrs(s):
        return True
    return False


def get_ip_block_protection(ip_str):
    """
    Evalúa de forma centralizada si una IP tiene el bloqueo estrictamente inhabilitado
    (sin impedir su detección, auditoría, inspección forense ni descarte).
    """
    s = _clean_ip_token(ip_str)
    if not s or not _is_valid_ip(s):
        return {
            'protected': True,
            'category': 'INVALID',
            'short_label': '🛡️ IP Inválida',
            'reason': 'No se especificó una dirección IP válida para bloquear.',
        }
    if is_cloudflare_ip(s):
        return {
            'protected': True,
            'category': 'CLOUDFLARE',
            'short_label': '🛡️ Nodo CF Protegido',
            'reason': (
                f"La IP {s} pertenece a los rangos oficiales de Cloudflare y está estrictamente "
                f"protegida contra bloqueos."
            ),
        }
    if is_private_local_ip(s):
        return {
            'protected': True,
            'category': 'LOCAL_VPN',
            'short_label': '🛡️ Red Local / VPN Protegida',
            'reason': (
                f"La IP {s} pertenece a una red local, VPN o infraestructura interna protegida. "
                f"Puedes inspeccionar toda la información capturada y descartar el evento, pero el bloqueo está inhabilitado."
            ),
        }
    if is_own_infrastructure_ip(s):
        return {
            'protected': True,
            'category': 'OWN_INFRA',
            'short_label': '🛡️ Infra Propia Protegida',
            'reason': (
                f"La IP {s} pertenece a su propia infraestructura (WAN / Proxy / Balanceador / SIEM / Lista Blanca) "
                f"y tiene inmunidad total contra bloqueos."
            ),
        }
    return {
        'protected': False,
        'category': '',
        'short_label': '',
        'reason': '',
    }


def is_non_blockable_ip(ip_str):
    """Retorna (True, motivo) si la IP NO puede ser bloqueada (Cloudflare, Red Local/VPN o Infra Propia)."""
    info = get_ip_block_protection(ip_str)
    return bool(info['protected']), info['reason']


ISO_COUNTRY_GEO_MAP = {
    'PY': ('PY', 'Paraguay', 'Asunción', -25.2637, -57.5759),
    'AR': ('AR', 'Argentina', 'Buenos Aires', -34.6037, -58.3816),
    'BR': ('BR', 'Brasil', 'São Paulo', -23.5505, -46.6333),
    'UY': ('UY', 'Uruguay', 'Montevideo', -34.9011, -56.1645),
    'CL': ('CL', 'Chile', 'Santiago', -33.4489, -70.6693),
    'BO': ('BO', 'Bolivia', 'La Paz', -16.4897, -68.1193),
    'PE': ('PE', 'Perú', 'Lima', -12.0464, -77.0428),
    'CO': ('CO', 'Colombia', 'Bogotá', 4.7110, -74.0721),
    'EC': ('EC', 'Ecuador', 'Quito', -0.1807, -78.4678),
    'VE': ('VE', 'Venezuela', 'Caracas', 10.4806, -66.9036),
    'MX': ('MX', 'México', 'Ciudad de México', 19.4326, -99.1332),
    'US': ('US', 'Estados Unidos', 'Ashburn', 39.0438, -77.4874),
    'CA': ('CA', 'Canadá', 'Toronto', 43.6532, -79.3832),
    'ES': ('ES', 'España', 'Madrid', 40.4168, -3.7038),
    'DE': ('DE', 'Alemania', 'Frankfurt', 50.1109, 8.6821),
    'FR': ('FR', 'Francia', 'París', 48.8566, 2.3522),
    'GB': ('GB', 'Reino Unido', 'Londres', 51.5074, -0.1278),
    'NL': ('NL', 'Países Bajos', 'Ámsterdam', 52.3676, 4.9041),
    'IT': ('IT', 'Italia', 'Milán', 45.4642, 9.1900),
    'PT': ('PT', 'Portugal', 'Lisboa', 38.7223, -9.1393),
    'CH': ('CH', 'Suiza', 'Zúrich', 47.3769, 8.5417),
    'PL': ('PL', 'Polonia', 'Varsovia', 52.2297, 21.0122),
    'UA': ('UA', 'Ucrania', 'Kiev', 50.4501, 30.5234),
    'RU': ('RU', 'Rusia', 'Moscú', 55.7558, 37.6173),
    'CN': ('CN', 'China', 'Beijing', 39.9042, 116.4074),
    'JP': ('JP', 'Japón', 'Tokio', 35.6762, 139.6503),
    'KR': ('KR', 'Corea del Sur', 'Seúl', 37.5665, 126.9780),
    'SG': ('SG', 'Singapur', 'Singapur', 1.3521, 103.8198),
    'IN': ('IN', 'India', 'Mumbai', 19.0760, 72.8777),
    'AU': ('AU', 'Australia', 'Sídney', -33.8688, 151.2093),
    'HK': ('HK', 'Hong Kong', 'Hong Kong', 22.3193, 114.1694),
    'TW': ('TW', 'Taiwán', 'Taipéi', 25.0330, 121.5654),
    'TR': ('TR', 'Turquía', 'Estambul', 41.0082, 28.9784),
    'IL': ('IL', 'Israel', 'Tel Aviv', 32.0853, 34.7818),
    'ZA': ('ZA', 'Sudáfrica', 'Johannesburgo', -26.2041, 28.0473),
    'IE': ('IE', 'Irlanda', 'Dublín', 53.3498, -6.2603),
    'SE': ('SE', 'Suecia', 'Estocolmo', 59.3293, 18.0686),
    'FI': ('FI', 'Finlandia', 'Helsinki', 60.1699, 24.9384),
    'RO': ('RO', 'Rumania', 'Bucarest', 44.4268, 26.1025),
    'BG': ('BG', 'Bulgaria', 'Sofía', 42.6977, 23.3219),
    'CZ': ('CZ', 'República Checa', 'Praga', 50.0755, 14.4378),
    'AT': ('AT', 'Austria', 'Viena', 48.2082, 16.3738),
    'BE': ('BE', 'Bélgica', 'Bruselas', 50.8503, 4.3517),
}


def resolve_cloudflare_and_real_ip(data):
    """
    Separa e identifica simultáneamente con precisión absoluta las 4 variables de red:
      1) `cloudflare_ip`: La IP del nodo Edge de Cloudflare (si la petición pasó por Cloudflare).
      2) `real_client_ip`: La IP real del cliente de origen (extraída estrictamente de cabeceras HTTP
         reales de ESTA petición: CF-Connecting-IP, True-Client-IP, X-Forwarded-For, X-Real-IP).
      3) `is_cloudflare`: True si la conexión proviene de un nodo de Cloudflare o trae cabeceras CF.
      4) `is_local_ip`: True si es tráfico originado directamente en la LAN privada (RFC1918).
      5) `is_own_public_ip`: True si `real_client_ip` es la propia IP Pública WAN de la infraestructura.
      6) `is_direct_public_ip`: True si un cliente externo se conectó directo a la IP pública sin pasar por Cloudflare.
    """
    headers = data.get('headers', {}) if isinstance(data.get('headers'), dict) else {}
    raw_ip = str(data.get('client_ip') or data.get('remote_addr') or '').strip()
    http_method = str(data.get('http_method') or data.get('method') or '').upper()
    user_agent = str(data.get('user_agent') or '')

    # Si el agente mithril-bouncer reportó su propia IP pública WAN de salida, registrarla dinámicamente
    node_pub_ip = str(headers.get('node_public_ip') or data.get('node_public_ip') or '').strip()
    if node_pub_ip:
        register_own_public_wan_ip(node_pub_ip)

    # 1. Detección de Handshakes TLS ClientHello
    # Un paquete de Handshake TLS en puerto 443 es previo a la desencriptación HTTP,
    # por lo que por definición criptográfica NO posee cabeceras HTTP CF-Connecting-IP.
    if http_method == 'HTTPS' or 'TLS SNI' in user_agent or 'ClientHello' in user_agent:
        is_cf = is_cloudflare_ip(raw_ip)
        return {
            'is_cloudflare': is_cf,
            'cloudflare_ip': raw_ip if is_cf else '',
            'real_client_ip': '',
            'is_local_ip': False if is_cf else is_private_local_ip(raw_ip),
            'is_own_public_ip': is_own_public_wan_ip(raw_ip),
            'is_direct_public_ip': False,
            'cf_ray': '',
            'cf_country': '',
        }

    # 2. Extracción de cabeceras de cliente reales
    cf_header_ip = str(
        headers.get('cf_connecting_ip')
        or headers.get('cf-connecting-ip')
        or headers.get('true_client_ip')
        or headers.get('true-client-ip')
        or data.get('cf_connecting_ip')
        or data.get('http_cf_connecting_ip')
        or ''
    ).strip()

    cf_ray = str(headers.get('cf_ray') or headers.get('cf-ray') or data.get('cf_ray') or '').strip()
    cf_country = str(headers.get('cf_country') or headers.get('cf-country') or headers.get('cf_ipcountry') or headers.get('cf-ipcountry') or data.get('cf_country') or '').strip()

    xff_raw = str(headers.get('x_forwarded_for') or headers.get('x-forwarded-for') or data.get('x_forwarded_for') or '').strip()
    xff_ips = []
    if xff_raw and xff_raw != '-':
        for part in xff_raw.split(','):
            cand = part.strip()
            if _is_valid_ip(cand):
                xff_ips.append(cand)

    x_real_ip = str(headers.get('x_real_ip') or headers.get('x-real-ip') or data.get('x_real_ip') or '').strip()

    # Verificar si las cabeceras HTTP reales del proxy (X-Real-IP / X-Forwarded-For) demuestran
    # que el cliente conectó directamente (por red local LAN o directo a IP pública)
    # sin pasar por Cloudflare (sin CF-Ray, sin CF-Connecting-IP y sin IPs de Cloudflare en X-Real-IP/XFF).
    header_peer_ips = [ip for ip in ([x_real_ip] + xff_ips) if _is_valid_ip(ip)]
    has_direct_non_cf_peer = (
        bool(header_peer_ips)
        and not cf_header_ip
        and not cf_ray
        and not cf_country
        and all(not is_cloudflare_ip(ip) for ip in header_peer_ips)
    )

    # Detección de si la conexión interviene Cloudflare Edge
    if has_direct_non_cf_peer:
        is_cf_node = False
        is_cf = False
        cf_node_ip = ''
    else:
        is_cf_node = is_cloudflare_ip(raw_ip) or any(is_cloudflare_ip(ip) for ip in header_peer_ips)
        is_cf = bool(is_cf_node or cf_ray or cf_country or (cf_header_ip and _is_valid_ip(cf_header_ip)))
        cf_node_ip = (
            raw_ip if is_cloudflare_ip(raw_ip)
            else next((ip for ip in header_peer_ips if is_cloudflare_ip(ip)), str(headers.get('cloudflare_ip') or data.get('cloudflare_ip') or '') if is_cf else '')
        )

    real_client_ip = ''

    if is_cf:
        # Petición a través de Cloudflare:
        # El cliente real DEBE venir de CF-Connecting-IP, True-Client-IP, X-Forwarded-For o X-Real-IP (si no es IP de Cloudflare).
        if _is_valid_ip(cf_header_ip) and not is_cloudflare_ip(cf_header_ip):
            real_client_ip = cf_header_ip
        else:
            for cand in [*xff_ips, x_real_ip]:
                if _is_valid_ip(cand) and not is_cloudflare_ip(cand):
                    real_client_ip = cand
                    break

        # Si NO vino ninguna cabecera de cliente externa:
        # ES UNA SONDA DE SALUD (HEALTHCHECK) INTERNA DE CLOUDFLARE O UN RECURSO INTERNO DE EDGE.
        final_real_ip = real_client_ip
        is_local = is_private_local_ip(final_real_ip) if final_real_ip else False
        # Autodescubrimiento de Hairpinning WAN: si un monitor interno (Zabbix, Prometheus, Uptime-Kuma, Nagios)
        # sale por la WAN de la infraestructura y entra por Cloudflare, registrar automáticamente esa IP como WAN Propia.
        if final_real_ip and not is_local and any(m in user_agent for m in ('Zabbix', 'Prometheus', 'Uptime-Kuma', 'Nagios', 'Blackbox-Exporter')):
            register_own_public_wan_ip(final_real_ip, cf_country)
    else:
        # Petición directa que no pasó por Cloudflare (red local LAN o acceso directo a IP pública):
        direct_cand = ''
        for cand in [x_real_ip, *xff_ips]:
            if _is_valid_ip(cand) and not is_cloudflare_ip(cand):
                direct_cand = cand
                break
        final_cand = direct_cand or raw_ip
        if _is_valid_ip(final_cand) and final_cand not in ('127.0.0.1', '::1'):
            final_real_ip = final_cand
        else:
            final_real_ip = ''
        is_local = is_private_local_ip(final_real_ip or raw_ip)

    is_own_pub = is_own_public_wan_ip(final_real_ip or raw_ip)
    is_direct_pub = (not is_cf) and (not is_local) and (not is_own_pub) and bool(final_real_ip)

    return {
        'is_cloudflare': is_cf,
        'cloudflare_ip': cf_node_ip,
        'real_client_ip': final_real_ip,
        'is_local_ip': is_local,
        'is_own_public_ip': is_own_pub,
        'is_direct_public_ip': is_direct_pub,
        'cf_ray': cf_ray,
        'cf_country': cf_country,
    }


def extract_log_ip_meta(ip_str, headers=None):
    """
    Extrae metadatos de red (`is_cloudflare`, `cloudflare_ip`, `real_client_ip`, `is_local_ip`,
    `is_own_public_ip`, `is_direct_public_ip`, `cf_ray`, `cf_country`)
    a partir de una IP y un diccionario `raw_headers` o `details` almacenado en BD.
    """
    hdrs = headers if isinstance(headers, dict) else {}
    nested_hdrs = hdrs.get('headers', {}) if isinstance(hdrs.get('headers'), dict) else {}
    merged = {**nested_hdrs, **hdrs}

    # Verificar si una fila tenía X-Real-IP directo (sin cabeceras reales de Cloudflare)
    x_real = str(merged.get('x_real_ip') or merged.get('x-real-ip') or '').strip()
    cf_conn = str(merged.get('cf_connecting_ip') or merged.get('cf-connecting-ip') or '').strip()
    cf_ray_val = str(merged.get('cf_ray') or merged.get('cf-ray') or '').strip()
    cf_country_val = str(merged.get('cf_country') or merged.get('cf_ipcountry') or '').strip()

    if _is_valid_ip(x_real) and not is_cloudflare_ip(x_real) and not cf_conn and not cf_ray_val and not cf_country_val:
        is_loc = is_private_local_ip(x_real)
        is_own_pub = is_own_public_wan_ip(x_real)
        return {
            'is_cloudflare': False,
            'cloudflare_ip': '',
            'real_client_ip': x_real,
            'is_local_ip': is_loc,
            'is_own_public_ip': is_own_pub,
            'is_direct_public_ip': (not is_loc) and (not is_own_pub),
            'cf_ray': '',
            'cf_country': '',
        }

    # Si ya se procesó y almacenó previamente en raw_headers, retornar directamente
    stored_real = merged.get('real_client_ip') or ''
    stored_cf = merged.get('cloudflare_ip') or ''
    is_cf_flag = bool(merged.get('is_cloudflare'))

    if is_cf_flag or stored_cf or (stored_real and stored_real != ip_str):
        is_cf = is_cf_flag or bool(stored_cf) or is_cloudflare_ip(ip_str) or is_cloudflare_ip(merged.get('connection_ip'))
        cf_node = stored_cf or (ip_str if is_cloudflare_ip(ip_str) else str(merged.get('connection_ip') or ''))
        eff_real_out = stored_real or (ip_str if (ip_str and not is_cloudflare_ip(ip_str)) else '')
        eff_target = eff_real_out or ip_str
        is_loc = is_private_local_ip(eff_target)
        is_own_pub = bool(merged.get('is_own_public_ip')) or is_own_public_wan_ip(eff_target)
        is_direct_val = merged.get('is_direct_public_ip')
        if is_direct_val is None:
            is_direct_val = (not is_cf) and (not is_loc) and (not is_own_pub) and bool(eff_target)
        return {
            'is_cloudflare': is_cf,
            'cloudflare_ip': cf_node if is_cf else '',
            'real_client_ip': eff_real_out,
            'is_local_ip': is_loc,
            'is_own_public_ip': is_own_pub,
            'is_direct_public_ip': bool(is_direct_val) and not is_own_pub,
            'cf_ray': cf_ray_val,
            'cf_country': cf_country_val,
        }

    merged['client_ip'] = ip_str
    meta = resolve_cloudflare_and_real_ip(merged)
    if not meta['is_cloudflare'] and hdrs.get('is_cloudflare'):
        meta['is_cloudflare'] = True
    if not meta['cloudflare_ip'] and is_cloudflare_ip(ip_str):
        meta['cloudflare_ip'] = ip_str
    return meta

def normalize_inspection_payload(raw_text):
    """
    Decodifica payloads URL-encoded (simple y doble codificación como %20, %2e%2e%2f, %3cscript%3e)
    y normaliza comentarios de evasión SQL (/**/) para que las reglas regex detecten ataques ofuscados.
    """
    if not raw_text:
        return ""
    try:
        decoded_once = urllib.parse.unquote_plus(str(raw_text))
        decoded_twice = urllib.parse.unquote_plus(decoded_once)
        cleaned = re.sub(r'/\*.*?\*/', ' ', decoded_twice)
        return f"{raw_text} {decoded_once} {cleaned}"
    except Exception:
        return str(raw_text)


# Integración de Base de Datos GeoIP Offline MaxMind (GeoLite2-City.mmdb) para precisión de ciudad en 0 ms
_MAXMIND_READER = None
_MAXMIND_CHECKED = False
_MAXMIND_DOWNLOADING = False
_MAXMIND_LOCK = threading.Lock()
_GEOIP_FAIL_CACHE = {}

def _download_mmdb_worker(dest_path):
    """Descarga en segundo plano una base de datos GeoIP City offline (.mmdb) gratuita y sin límites."""
    global _MAXMIND_READER, _MAXMIND_DOWNLOADING
    import gzip
    import shutil
    now_dt = timezone.now()
    prev_dt = (now_dt.replace(day=1) - timedelta(days=1))
    candidate_urls = [
        ("https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-City.mmdb", False),
        (f"https://download.db-ip.com/free/dbip-city-lite-{now_dt.strftime('%Y-%m')}.mmdb.gz", True),
        (f"https://download.db-ip.com/free/dbip-city-lite-{prev_dt.strftime('%Y-%m')}.mmdb.gz", True),
    ]
    tmp_path = dest_path + ".tmp"
    try:
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        for url, is_gz in candidate_urls:
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'Mithril-SIEM/2.2'})
                with urllib.request.urlopen(req, timeout=25.0) as resp:
                    if is_gz:
                        with gzip.GzipFile(fileobj=resp) as gz_in, open(tmp_path, 'wb') as out_f:
                            shutil.copyfileobj(gz_in, out_f)
                    else:
                        with open(tmp_path, 'wb') as out_f:
                            shutil.copyfileobj(resp, out_f)
                if os.path.isfile(tmp_path) and os.path.getsize(tmp_path) > 5_000_000:
                    os.replace(tmp_path, dest_path)
                    import maxminddb
                    reader = maxminddb.open_database(dest_path)
                    with _MAXMIND_LOCK:
                        _MAXMIND_READER = reader
                    _GEOIP_MEM_CACHE.clear()
                    print(f"✅ [GEOIP] Base de datos offline MMDB descargada y cargada: {dest_path}")
                    break
            except Exception:
                try:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
                except Exception:
                    pass
    except Exception:
        pass
    finally:
        with _MAXMIND_LOCK:
            _MAXMIND_DOWNLOADING = False


def _get_maxmind_reader():
    global _MAXMIND_READER, _MAXMIND_CHECKED, _MAXMIND_DOWNLOADING
    if _MAXMIND_READER is not None:
        return _MAXMIND_READER
    if _MAXMIND_CHECKED:
        return _MAXMIND_READER
    with _MAXMIND_LOCK:
        if _MAXMIND_READER is not None:
            return _MAXMIND_READER
        _MAXMIND_CHECKED = True
        try:
            import maxminddb
            from django.conf import settings
            default_dest = os.path.join(str(settings.BASE_DIR), 'data', 'GeoLite2-City.mmdb')
            possible_paths = [
                os.getenv('MAXMIND_DB_PATH', ''),
                default_dest,
                '/etc/mithril/GeoLite2-City.mmdb',
                '/var/lib/mithril/GeoLite2-City.mmdb',
                os.path.join(str(settings.BASE_DIR), 'GeoLite2-City.mmdb'),
                os.path.join(str(settings.BASE_DIR), 'GeoIP2-City.mmdb'),
            ]
            for p in possible_paths:
                if p and os.path.isfile(p) and os.path.getsize(p) > 1_000_000:
                    _MAXMIND_READER = maxminddb.open_database(p)
                    return _MAXMIND_READER
            if not _MAXMIND_DOWNLOADING:
                _MAXMIND_DOWNLOADING = True
                threading.Thread(target=_download_mmdb_worker, args=(default_dest,), daemon=True).start()
        except Exception:
            _MAXMIND_READER = None
    return _MAXMIND_READER


def _lookup_maxmind(ip_str):
    reader = _get_maxmind_reader()
    if not reader:
        return None
    try:
        rec = reader.get(ip_str)
        if not rec or not isinstance(rec, dict):
            return None
        country = rec.get('country') or rec.get('registered_country') or {}
        cc = str(country.get('iso_code', '')).strip().upper()
        if not cc:
            return None
        cname = (
            country.get('names', {}).get('es')
            or country.get('names', {}).get('en')
            or ISO_COUNTRY_GEO_MAP.get(cc, (cc, cc, 'Remoto', 0.0, 0.0))[1]
        )
        city_rec = rec.get('city') or {}
        subdivs = rec.get('subdivisions') or []
        subdiv_name = ''
        if subdivs and isinstance(subdivs, list) and isinstance(subdivs[0], dict):
            subdiv_name = subdivs[0].get('names', {}).get('es') or subdivs[0].get('names', {}).get('en') or ''
        city = (
            city_rec.get('names', {}).get('es')
            or city_rec.get('names', {}).get('en')
            or subdiv_name
            or ISO_COUNTRY_GEO_MAP.get(cc, (cc, cname, 'Remoto', 0.0, 0.0))[2]
        )
        location = rec.get('location') or {}
        lat = float(location.get('latitude') or 0.0)
        lon = float(location.get('longitude') or 0.0)
        if not lat and not lon and cc in ISO_COUNTRY_GEO_MAP:
            lat = ISO_COUNTRY_GEO_MAP[cc][3]
            lon = ISO_COUNTRY_GEO_MAP[cc][4]
        return {
            'country_code': cc,
            'country_name': cname,
            'city': city,
            'latitude': round(lat, 4),
            'longitude': round(lon, 4),
            'is_cloudflare': False
        }
    except Exception:
        return None


_GEOIP_BG_INFLIGHT = set()

def _lookup_public_geoip_api(ip_clean, allow_network=True):
    """
    Consulta universal GeoIP con prioridad a la base offline MMDB (0.05 ms, sin límites),
    respaldo en caché RAM/Redis y fallback en línea HTTPS (ipwho.is -> ip-api.com -> freeipapi.com).
    Si allow_network=False (ruta crítica de ingesta), nunca bloquea con HTTP externo: agenda consulta en 2do plano.
    """
    if not ip_clean or is_private_local_ip(ip_clean) or is_cloudflare_ip(ip_clean):
        return None

    # 1. Base de datos offline MaxMind / DB-IP City (instantánea y 100% real)
    mm_res = _lookup_maxmind(ip_clean)
    if mm_res:
        _GEOIP_MEM_CACHE[ip_clean] = mm_res
        return mm_res

    if ip_clean in _GEOIP_MEM_CACHE:
        return _GEOIP_MEM_CACHE[ip_clean]

    cache_key = f"mithril:geoip:v2:{ip_clean}"
    try:
        cached = cache.get(cache_key)
        if isinstance(cached, dict) and cached.get('country_code') and cached.get('country_code') != 'XX':
            _GEOIP_MEM_CACHE[ip_clean] = cached
            return cached
    except Exception:
        pass

    # Evitar reintentos repetidos si las APIs externas acaban de fallar para esta IP
    now_mono = time.monotonic()
    if (now_mono - _GEOIP_FAIL_CACHE.get(ip_clean, 0.0)) < 180.0:
        return None

    if not allow_network:
        # En ruta caliente de ingesta, enriquecer en segundo plano sin frenar jamás la detección
        if len(_GEOIP_BG_INFLIGHT) < 12 and ip_clean not in _GEOIP_BG_INFLIGHT:
            _GEOIP_BG_INFLIGHT.add(ip_clean)
            def _bg_geo(target_ip):
                try:
                    _lookup_public_geoip_api(target_ip, allow_network=True)
                finally:
                    _GEOIP_BG_INFLIGHT.discard(target_ip)
            threading.Thread(target=_bg_geo, args=(ip_clean,), daemon=True).start()
        return None

    def _save_geo_result(cc, cname, city, lat, lon):
        cc_u = str(cc).strip().upper()[:8]
        res = {
            'country_code': cc_u,
            'country_name': str(cname or ISO_COUNTRY_GEO_MAP.get(cc_u, (cc_u, cc_u, 'Remoto', 0.0, 0.0))[1]),
            'city': str(city or 'Remoto'),
            'latitude': round(float(lat or 0.0), 4),
            'longitude': round(float(lon or 0.0), 4),
            'is_cloudflare': False,
        }
        if len(_GEOIP_MEM_CACHE) > 4000:
            _GEOIP_MEM_CACHE.clear()
        _GEOIP_MEM_CACHE[ip_clean] = res
        try:
            cache.set(cache_key, res, timeout=86400)
        except Exception:
            pass
        return res

    # 2. API primaria HTTPS sin límite estricto de 45 req/min: ipwho.is
    try:
        req = urllib.request.Request(f"https://ipwho.is/{ip_clean}", headers={'User-Agent': 'Mithril-SIEM/2.2'}, method='GET')
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            p = json.loads(resp.read().decode('utf-8', errors='ignore'))
        if p.get('success') and p.get('country_code'):
            return _save_geo_result(p['country_code'], p.get('country'), p.get('city') or p.get('region'), p.get('latitude'), p.get('longitude'))
    except Exception:
        pass

    # 3. API secundaria: ip-api.com
    try:
        req2 = urllib.request.Request(
            f"http://ip-api.com/json/{ip_clean}?fields=status,countryCode,country,city,lat,lon&lang=es",
            headers={'User-Agent': 'Mithril-SIEM/2.2'},
            method='GET'
        )
        with urllib.request.urlopen(req2, timeout=2.0) as resp2:
            p2 = json.loads(resp2.read().decode('utf-8', errors='ignore'))
        if p2.get('status') == 'success' and p2.get('countryCode'):
            return _save_geo_result(p2['countryCode'], p2.get('country'), p2.get('city'), p2.get('lat'), p2.get('lon'))
    except Exception:
        pass

    # 4. API terciaria HTTPS: freeipapi.com
    try:
        req3 = urllib.request.Request(f"https://freeipapi.com/api/json/{ip_clean}", headers={'User-Agent': 'Mithril-SIEM/2.2'}, method='GET')
        with urllib.request.urlopen(req3, timeout=2.0) as resp3:
            p3 = json.loads(resp3.read().decode('utf-8', errors='ignore'))
        if p3.get('countryCode') and p3.get('countryCode') != '-':
            return _save_geo_result(p3['countryCode'], p3.get('countryName'), p3.get('cityName') or p3.get('regionName'), p3.get('latitude'), p3.get('longitude'))
    except Exception:
        pass

    if len(_GEOIP_FAIL_CACHE) > 2000:
        _GEOIP_FAIL_CACHE.clear()
    _GEOIP_FAIL_CACHE[ip_clean] = now_mono
    return None


def resolve_geoip(ip_str, cf_country='', allow_network=True):
    """
    Resuelve la ubicación geográfica REAL y exacta de cualquier IP:
      1) IP Privada / Red Local (RFC1918 / Loopback) -> Asunción (Sede Central LAN)
      2) Base de datos offline MaxMind / DB-IP City (.mmdb) -> País, Ciudad y Coordenadas reales en 0.05 ms
      3) API GeoIP en línea con caché RAM + Redis (ipwho.is / ip-api.com / freeipapi.com)
      4) Cabecera HTTP `CF-IPCountry` real reportada por Cloudflare (solo si no hay MMDB/API disponible)
      5) Si no se pudo resolver, retorna Desconocido ('XX') — JAMÁS inventa un país ni fuerza Paraguay.
    """
    ip_clean = str(ip_str or '').strip()
    crc_val = zlib.crc32(ip_clean.encode('utf-8'))
    is_own_wan = is_own_public_wan_ip(ip_clean)

    try:
        ip_obj = ipaddress.ip_address(ip_clean)
        if ip_obj.is_private or ip_obj.is_loopback:
            lat_micro = (((crc_val % 100) - 50) / 100.0) * 0.012
            lon_micro = ((((crc_val // 100) % 100) - 50) / 100.0) * 0.012
            return {
                'country_code': 'LAN',
                'country_name': 'Red Interna (LAN)',
                'city': 'Asunción (Sede Central LAN)',
                'latitude': round(-25.2840 + lat_micro, 4),
                'longitude': round(-57.6200 + lon_micro, 4),
                'is_cloudflare': False
            }
    except Exception:
        pass

    cc_clean = str(cf_country or '').strip().upper()
    if not cc_clean and is_own_wan:
        cc_clean = _OWN_INFRA_STATE.get('public_wan_country', '')

    is_cf = is_cloudflare_ip(ip_clean)
    if is_cf and not is_own_wan and (not cc_clean or cc_clean in ('XX', 'T1', '-')):
        return {
            'country_code': 'CF',
            'country_name': 'Cloudflare Edge',
            'city': 'Cloudflare CDN',
            'latitude': 0.0,
            'longitude': 0.0,
            'is_cloudflare': True
        }

    # 1 y 2. Prioridad absoluta: GeoIP real por IP (MaxMind/DB-IP offline -> Caché -> APIs HTTPS)
    base_geo = None
    if not is_cf:
        base_geo = _lookup_public_geoip_api(ip_clean, allow_network=allow_network)

    # 3. Respaldo por cabecera real CF-IPCountry si la consulta por IP no devolvió datos
    if not base_geo and cc_clean and cc_clean not in ('XX', 'T1', '-'):
        jitter_scale = 0.025 if cc_clean == 'PY' else 0.45
        lat_jitter = (((crc_val % 100) - 50) / 100.0) * jitter_scale
        lon_jitter = ((((crc_val // 100) % 100) - 50) / 100.0) * jitter_scale
        if cc_clean in ISO_COUNTRY_GEO_MAP:
            g = ISO_COUNTRY_GEO_MAP[cc_clean]
            base_geo = {
                'country_code': g[0],
                'country_name': g[1],
                'city': g[2],
                'latitude': round(g[3] + lat_jitter, 4),
                'longitude': round(g[4] + lon_jitter, 4),
                'is_cloudflare': False
            }
        else:
            base_geo = {
                'country_code': cc_clean[:8],
                'country_name': f'País ({cc_clean})',
                'city': 'Remoto',
                'latitude': 20.0,
                'longitude': 0.0,
                'is_cloudflare': False
            }

    # 4. Si realmente no se pudo geolocalizar, devolver Desconocido sin inventar Paraguay ni otro país
    if not base_geo:
        base_geo = {
            'country_code': 'XX',
            'country_name': 'Desconocido',
            'city': 'Desconocido',
            'latitude': 0.0,
            'longitude': 0.0,
            'is_cloudflare': False
        }

    if is_own_wan:
        cname = base_geo['country_name']
        if '(WAN Propia)' not in cname:
            cname = f"{cname} (WAN Propia)"
        city_name = base_geo['city']
        if '(Infraestructura Propia)' not in city_name:
            city_name = f"{city_name} (Infraestructura Propia)"
        return {
            'country_code': base_geo['country_code'],
            'country_name': cname,
            'city': city_name,
            'latitude': base_geo['latitude'],
            'longitude': base_geo['longitude'],
            'is_cloudflare': False
        }

    return dict(base_geo)


def _is_benign_app_sync(uri_str, status_code):
    """
    Identifica únicamente respuestas estándar de caché HTTP (304 Not Modified)
    y recursos estáticos estándar de navegadores (favicon, robots, fuentes, imágenes, sourcemaps)
    sin hardcodear rutas de ninguna aplicación específica.
    """
    if status_code == 304:
        return True
    u = str(uri_str or '').lower().split('?')[0].strip()
    # Extraer ruta pura si viene con prefijo de vhost "[dominio] /ruta"
    if u.startswith('[') and '] ' in u:
        u = u.split('] ', 1)[1].strip()
    if status_code in (200, 206, 304, 404) and (
        u in ('/favicon.ico', '/robots.txt', '/sitemap.xml', '/apple-touch-icon.png', '/apple-touch-icon-precomposed.png')
        or u.endswith(('.ico', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.woff', '.woff2', '.ttf', '.eot', '.css', '.css.map', '.js.map'))
    ):
        return True
    return False


def ensure_ban_candidate_for_ip(
    target_ip,
    reputation=None,
    last_event=None,
    reason_override='',
    is_cf=False,
    cf_node_ip='',
    country_name='',
    node_name='',
    urgent_escalation=False,
):
    """
    Garantiza que toda IP atacante que dispare una amenaza en el SIEM tenga su correspondiente
    registro activo en Candidatos a Bloqueo (status='PENDING'), salvo que ya esté bloqueada
    activamente en ActiveBan o sea infraestructura protegida / Cloudflare Edge.
    Si urgent_escalation=True (DoS/DDoS activo o RCE HTTP 200), re-notifica de inmediato a Telegram
    incluso si ya existía un candidato PENDING previo sin revisar (respetando cooldown anti-spam de 120s).
    """
    ip_clean = str(target_ip or '').strip()
    if not ip_clean or is_cloudflare_ip(ip_clean) or is_own_infrastructure_ip(ip_clean):
        return None

    if ActiveBan.objects.filter(client_ip=ip_clean, is_active=True).exists():
        if reputation and reputation.status != 'BANNED':
            reputation.status = 'BANNED'
            reputation.save(update_fields=['status'])
        return None

    if not reputation:
        reputation, _ = IpReputation.objects.get_or_create(
            client_ip=ip_clean,
            defaults={'status': 'PENDING_BAN', 'current_risk_score': 85, 'total_violations': 1}
        )
    if reputation.status == 'WHITELISTED':
        return None

    eff_score = max(int(reputation.current_risk_score or 0), 90 if urgent_escalation else 80)
    if reputation.current_risk_score < eff_score or reputation.status != 'PENDING_BAN':
        reputation.current_risk_score = eff_score
        reputation.status = 'PENDING_BAN'
        reputation.save(update_fields=['current_risk_score', 'status'])

    if reason_override:
        reason_text = reason_override
    else:
        violations_cnt = max(1, int(reputation.total_violations or 1))
        reason_text = f"Puntaje de riesgo {eff_score}/100 alcanzado. Disparó {violations_cnt} infracción(es)."
        if last_event and last_event.rule:
            reason_text += f" Regla: {last_event.rule.name}."
        elif last_event and last_event.matched_payload:
            reason_text += f" Evidencia: {last_event.matched_payload[:100]}."
        if is_cf and cf_node_ip:
            reason_text += f" (Vía Cloudflare Edge: {cf_node_ip})"

    with _CANDIDATE_CREATE_LOCK:
        existing_cands = list(
            BanCandidate.objects.filter(client_ip=ip_clean, status='PENDING').order_by('id')[:10]
        )
        if existing_cands:
            candidate = existing_cands[0]
            created = False
            # Auto-limpiar posibles duplicados históricos en estado PENDING para la misma IP
            if len(existing_cands) > 1:
                BanCandidate.objects.filter(id__in=[c.id for c in existing_cands[1:]]).delete()
        else:
            candidate = BanCandidate.objects.create(
                client_ip=ip_clean,
                status='PENDING',
                accumulated_score=eff_score,
                suggested_reason=reason_text,
                trigger_event=last_event,
            )
            created = True

    if not created:
        update_f = []
        if eff_score > (candidate.accumulated_score or 0):
            candidate.accumulated_score = eff_score
            update_f.append('accumulated_score')
        if reason_text and candidate.suggested_reason != reason_text:
            candidate.suggested_reason = reason_text
            update_f.append('suggested_reason')
        if last_event and candidate.trigger_event_id != last_event.id:
            candidate.trigger_event = last_event
            update_f.append('trigger_event')
        if update_f:
            candidate.save(update_fields=update_f)

        # Si el ataque escala a DoS/DDoS activo o RCE HTTP 200, re-alertar inmediatamente a Telegram
        if urgent_escalation:
            event_snap = last_event
            transaction.on_commit(
                lambda c=candidate, ev=event_snap, cf=is_cf, cf_ip=cf_node_ip, cn=country_name, nn=node_name: send_telegram_candidate_alert(
                    candidate=c,
                    last_event=ev,
                    is_cf=cf,
                    cf_node_ip=cf_ip,
                    country_name=cn,
                    node_name=nn,
                    force_escalation=True,
                )
            )
    else:
        # Enviar la alerta a Telegram SOLO después de confirmar el COMMIT en PostgreSQL
        # (evita alertas fantasma o duplicadas si un lote atómico hace rollback y reintenta)
        event_snap = last_event
        transaction.on_commit(
            lambda c=candidate, ev=event_snap, cf=is_cf, cf_ip=cf_node_ip, cn=country_name, nn=node_name, esc=urgent_escalation: send_telegram_candidate_alert(
                candidate=c,
                last_event=ev,
                is_cf=cf,
                cf_node_ip=cf_ip,
                country_name=cn,
                node_name=nn,
                force_escalation=esc,
            )
        )
    return candidate


def sync_unbanned_threats_to_candidates(force=False):
    """
    Sincroniza retroactivamente las amenazas confirmadas en SecurityEvent (últimas 24h)
    con la cola de Candidatos a Bloqueo (PENDING), sin escanear la tabla pesada TrafficLog.
    """
    now_mono = time.monotonic()
    if not force and (now_mono - _LAST_CANDIDATE_SYNC['ts']) < 30.0:
        return
    if not _CANDIDATE_SYNC_LOCK.acquire(blocking=False):
        return
    try:
        now_mono = time.monotonic()
        if not force and (now_mono - _LAST_CANDIDATE_SYNC['ts']) < 30.0:
            return
        _LAST_CANDIDATE_SYNC['ts'] = now_mono

        since = timezone.now() - timedelta(hours=24)
        active_ban_ips = set(ActiveBan.objects.filter(is_active=True).values_list('client_ip', flat=True))
        pending_cand_ips = set(BanCandidate.objects.filter(status='PENDING').values_list('client_ip', flat=True))
        whitelisted_ips = set(IpReputation.objects.filter(status='WHITELISTED').values_list('client_ip', flat=True))

        # Revisar únicamente SecurityEvent (tabla pequeña e indexada, <1 ms)
        recent_events = list(
            SecurityEvent.objects.filter(created_at__gte=since)
            .select_related('rule', 'node')
            .order_by('-created_at')[:150]
        )
        seen_ips = set()
        for ev in recent_events:
            ev_details = ev.details if isinstance(ev.details, dict) else {}
            meta = extract_log_ip_meta(ev.client_ip, ev_details)
            target_ip = meta.get('real_client_ip') or (ev.client_ip if not is_cloudflare_ip(ev.client_ip) else '')
            if not target_ip or target_ip in seen_ips:
                continue
            seen_ips.add(target_ip)

            if target_ip in active_ban_ips or target_ip in pending_cand_ips or target_ip in whitelisted_ips:
                continue
            if is_cloudflare_ip(target_ip) or is_own_infrastructure_ip(target_ip):
                continue

            # Respetar si el operador descartó manualmente a esta IP DESPUÉS de su último evento de ataque
            if BanCandidate.objects.filter(client_ip=target_ip, status='DISMISSED', reviewed_at__gte=ev.created_at).exists():
                continue

            rep = IpReputation.objects.filter(client_ip=target_ip).first()
            ensure_ban_candidate_for_ip(
                target_ip=target_ip,
                reputation=rep,
                last_event=ev,
                is_cf=meta.get('is_cloudflare', False),
                cf_node_ip=meta.get('cloudflare_ip', ''),
                country_name=ev_details.get('country_name', ''),
                node_name=ev.node.name if ev.node else ev_details.get('node', ''),
            )
            pending_cand_ips.add(target_ip)
    except Exception:
        pass
    finally:
        _CANDIDATE_SYNC_LOCK.release()


_CF_CHALLENGE_SCRIPT_RX = re.compile(
    r'<script>\(function\(\)\{function c\(\)\{.*?window\.__CF\$cv\$params=.*?/cdn-cgi/challenge-platform/scripts/jsd/main\.js.*?(?:</script>|$)',
    re.IGNORECASE | re.DOTALL,
)
_REAL_XSS_BYPASS_GUARD_RX = re.compile(
    r'(\balert\s*\(|\bconfirm\s*\(|\bprompt\s*\(|\bdocument\.cookie\b|\beval\s*\()',
    re.IGNORECASE,
)


_INTERNAL_ALERT_JSON_MARKERS = (
    '"type_title"',
    '"errors"',
    '"subject"',
    '"detail"',
    'INJECTION_DETECTED',
    'REQUEST_BLOCKED',
    '"event_type"',
    '"security_event"',
    '"incident"',
)


def _sanitize_body_for_signature_scan(uri, method, status_code, body_snippet, is_local_ip=False):
    """
    Filtra únicamente:
    1. Protocolos estándar de telemetría/logs (GELF v1.1, OTLP, Sentry) aceptados con 200/202/204.
    2. Reportes internos JSON de alertas/incidentes enviados por servidores LAN privados (RFC1918)
       con HTTP 200/202/204 (evita falsos positivos cuando un backend reporta el payload de un ataque).
    3. El bloque <script> oficial de páginas de error de Cloudflare.
    Jamás debilita la inspección de tráfico externo ni de URI/query/headers.
    """
    if not body_snippet:
        return ''

    pure_path = str(uri or '').split('?', 1)[0].strip()
    if pure_path.startswith('[') and ']' in pure_path:
        pure_path = pure_path.split(']', 1)[1].strip()
    path_low = pure_path.rstrip('/').lower()
    body_stripped = body_snippet.lstrip()
    method_up = str(method or '').upper()
    st_code = int(status_code or 0)

    # 1. Protocolos universales de ingestión de logs / telemetría (GELF v1.1, OTLP, Sentry Envelope)
    if method_up == 'POST' and st_code in (200, 202, 204):
        if path_low.endswith('/gelf') and body_stripped.startswith('{') and '"version"' in body_stripped[:120] and '"short_message"' in body_stripped[:400]:
            return ''
        if path_low.endswith(('/v1/logs', '/v1/traces', '/v1/metrics', '/envelope')) and body_stripped.startswith('{'):
            return ''

        # 2. Reporte JSON interno de alerta de seguridad/error enviado por un servidor LAN propio (cero hardcodeo de rutas)
        if is_local_ip and body_stripped.startswith('{'):
            marker_hits = sum(1 for mk in _INTERNAL_ALERT_JSON_MARKERS if mk in body_stripped[:1200])
            if marker_hits >= 3:
                return ''

    # 3. Bloque <script> estándar de desafío JS inyectado por Cloudflare en páginas 5xx capturadas en logs
    if 'window.__CF$cv$params=' in body_snippet and '/cdn-cgi/challenge-platform/scripts/jsd/main.js' in body_snippet:
        if not _REAL_XSS_BYPASS_GUARD_RX.search(body_snippet):
            return _CF_CHALLENGE_SCRIPT_RX.sub(' ', body_snippet)

    return body_snippet


def _prepare_incoming_log(data, node=None):
    """
    Normaliza, resuelve IP real vs Cloudflare y geolocaliza offline en RAM una petición entrante.
    Devuelve (TrafficLog_sin_guardar, ctx_dict) o None si la petición debe omitirse.
    """
    raw_conn_ip = str(data.get('client_ip', '') or '').strip()
    if not raw_conn_ip:
        return None

    ip_meta = resolve_cloudflare_and_real_ip(data)
    is_cf = ip_meta['is_cloudflare']
    cf_node_ip = ip_meta['cloudflare_ip'] or (raw_conn_ip if is_cf else '')
    real_client_ip = ip_meta['real_client_ip']

    http_method_val = str(data.get('http_method', 'GET')).upper()
    ua_val = str(data.get('user_agent', '') or '')
    ua_low = ua_val.lower()

    # Descartar únicamente sondas internas de salud o handshakes TLS de Cloudflare sin IP de cliente real.
    is_cf_health_probe = (
        http_method_val == 'HTTPS'
        or 'cloudflare-traffic-manager' in ua_low
        or 'cloudflare-healthchecks' in ua_low
        or 'cloudflare-ssldetector' in ua_low
        or 'tls sni' in ua_low
    )
    if is_cf and not real_client_ip and is_cf_health_probe:
        return None

    target_client_ip = real_client_ip if real_client_ip else raw_conn_ip
    cf_country_hdr = ip_meta.get('cf_country', '')
    geo = resolve_geoip(target_client_ip, cf_country=cf_country_hdr, allow_network=False)

    incoming_headers = dict(data.get('headers', {})) if isinstance(data.get('headers'), dict) else {}
    if is_cf:
        incoming_headers['is_cloudflare'] = True
        incoming_headers['cloudflare_ip'] = cf_node_ip
        incoming_headers['connection_ip'] = cf_node_ip or raw_conn_ip
    else:
        incoming_headers['is_cloudflare'] = False
        incoming_headers['cloudflare_ip'] = ''
        incoming_headers['edge_ip'] = target_client_ip
        incoming_headers['connection_ip'] = target_client_ip
    if real_client_ip:
        incoming_headers['real_client_ip'] = real_client_ip
    is_local = ip_meta.get('is_local_ip', False) or is_private_local_ip(target_client_ip)
    incoming_headers['is_local_ip'] = is_local
    is_own_pub = ip_meta.get('is_own_public_ip', False) or is_own_public_wan_ip(target_client_ip)
    incoming_headers['is_own_public_ip'] = is_own_pub
    is_direct = ip_meta.get('is_direct_public_ip', False) or ((not is_cf) and (not is_local) and (not is_own_pub))
    incoming_headers['is_direct_public_ip'] = is_direct
    if ip_meta.get('cf_ray'):
        incoming_headers['cf_ray'] = ip_meta['cf_ray']
    if cf_country_hdr:
        incoming_headers['cf_country'] = cf_country_hdr

    try:
        raw_status = int(data.get('status_code', 200) or 200)
    except (TypeError, ValueError):
        raw_status = 200
    safe_status = max(0, min(999, raw_status))

    try:
        raw_bytes = int(data.get('bytes_sent', 0) or 0)
    except (TypeError, ValueError):
        raw_bytes = 0
    safe_bytes = max(0, min(2147483647, raw_bytes))

    try:
        raw_latency = float(data.get('latency_ms', 0.0) or 0.0)
    except (TypeError, ValueError):
        raw_latency = 0.0
    safe_latency = max(0.0, raw_latency)

    log = TrafficLog(
        node=node,
        client_ip=target_client_ip,
        http_method=http_method_val[:10],
        uri=str(data.get('uri', '/') or '/'),
        query_params=str(data.get('query_params', '') or ''),
        status_code=safe_status,
        bytes_sent=safe_bytes,
        latency_ms=safe_latency,
        user_agent=ua_val,
        referer=str(data.get('referer', '') or ''),
        country_code=geo['country_code'],
        country_name=geo['country_name'],
        city=geo['city'],
        latitude=geo['latitude'],
        longitude=geo['longitude'],
        raw_headers=incoming_headers,
    )
    ctx = {
        'data': data,
        'node': node,
        'ip_meta': ip_meta,
        'is_cf': is_cf,
        'cf_node_ip': cf_node_ip,
        'real_client_ip': real_client_ip,
        'target_client_ip': target_client_ip,
        'cf_country_hdr': cf_country_hdr,
        'geo': geo,
        'incoming_headers': incoming_headers,
        'is_local': is_local,
        'is_own_pub': is_own_pub,
        'is_direct': is_direct,
    }
    return log, ctx


def _evaluate_persisted_log(log, ctx, defer_node_update=False):
    """
    Ejecuta el motor de detección en tiempo real (firmas, heurísticas DoS/DDoS en ventana corta,
    RCE en HTTP 200, escalamiento urgente a Telegram y broadcast SOC) sobre un TrafficLog ya persistido.
    """
    data = ctx['data']
    node = ctx['node']
    ip_meta = ctx['ip_meta']
    is_cf = ctx['is_cf']
    cf_node_ip = ctx['cf_node_ip']
    real_client_ip = ctx['real_client_ip']
    target_client_ip = ctx['target_client_ip']
    cf_country_hdr = ctx['cf_country_hdr']
    geo = ctx['geo']
    incoming_headers = ctx['incoming_headers']
    is_local = ctx['is_local']
    is_own_pub = ctx['is_own_pub']
    is_direct = ctx['is_direct']

    if node:
        record_node_traffic(node.id, 1)
        if not defer_node_update:
            ProxyNode.objects.filter(id=node.id).update(total_logs_processed=F('total_logs_processed') + 1)

    # 2. Consultar estado de reputación en caché RAM (60s) para evitar SELECT/UPDATE en PostgreSQL por cada petición normal
    is_own_infra = is_own_infrastructure_ip(target_client_ip)
    rep_cc = str(geo.get('country_code') or '')[:4]
    reputation = None
    now_mono_rep = time.monotonic()
    cached_rep = _REP_MEM_CACHE.get(target_client_ip)
    cached_status = cached_rep[0] if (cached_rep and (now_mono_rep - cached_rep[1]) < 60.0) else None

    if cached_status is None:
        reputation, _ = IpReputation.objects.get_or_create(
            client_ip=target_client_ip,
            defaults={
                'country_code': rep_cc,
                'asn': 'OWN_INFRASTRUCTURE' if is_own_infra else ('CLOUDFLARE' if (is_cf and not real_client_ip) else ''),
                'status': 'WHITELISTED' if is_own_infra else 'MONITORED'
            }
        )
        if is_own_infra and (reputation.status != 'WHITELISTED' or reputation.country_code != rep_cc):
            reputation.status = 'WHITELISTED'
            reputation.country_code = rep_cc
            reputation.asn = 'OWN_INFRASTRUCTURE'
            reputation.current_risk_score = 0
            reputation.save(update_fields=['status', 'country_code', 'asn', 'current_risk_score'])
        elif not is_own_infra and cf_country_hdr and len(rep_cc) == 2 and reputation.country_code != rep_cc:
            reputation.country_code = rep_cc
            reputation.save(update_fields=['country_code'])
        elif is_cf and not real_client_ip and reputation.asn != 'CLOUDFLARE':
            reputation.asn = 'CLOUDFLARE'
            reputation.save(update_fields=['asn'])
        cached_status = reputation.status
        if len(_REP_MEM_CACHE) > 8000:
            _REP_MEM_CACHE.clear()
        _REP_MEM_CACHE[target_client_ip] = (cached_status, now_mono_rep)

    # Si la IP está en Lista Blanca o es la propia IP de la infraestructura (WAN o Balanceador), no generar alertas de bloqueo
    if cached_status == 'WHITELISTED' or is_own_infra:
        broadcast_to_soc(log, is_threat=False, reputation=reputation)
        return log

    skip_freq_heuristics = bool(is_cf and not real_client_ip)
    is_benign_sync = _is_benign_app_sync(log.uri, log.status_code)

    # 3. Motor Universal de Detección Heurística y Reglas (con caché en RAM y anti-saturación)
    now = timezone.now()
    now_mono = time.monotonic()
    active_rules = get_cached_active_rules()

    raw_body_snippet = str(incoming_headers.get('body_snippet') or '')
    body_for_scan = _sanitize_body_for_signature_scan(
        log.uri, log.http_method, log.status_code, raw_body_snippet, is_local_ip=is_local
    )
    host_hdr_val = str(incoming_headers.get('host') or incoming_headers.get('Host') or '')
    raw_combined = f"{log.uri} {log.query_params} {log.user_agent} {log.referer} {host_hdr_val} {body_for_scan}"
    full_target_string = normalize_inspection_payload(raw_combined)
    normalized_uri = normalize_inspection_payload(f"{log.uri} {log.query_params}")
    ep_host, ep_pure_low, ep_display = _extract_endpoint_identity(log.uri, host_hdr_val)
    ep_key = f"{ep_host}|{ep_pure_low}"
    is_static_ep = _is_static_or_telemetry_path(ep_pure_low, log.status_code)
    is_telemetry_ep = _is_telemetry_accepted_endpoint(ep_pure_low, log.status_code)

    risk_to_add = 0
    triggered_events = []
    matched_any_rule = False
    urgent_escalation = False
    ddos_extra_attackers = []

    base_req_details = {
        'log_id': log.id,
        'node': node.name if node else 'Direct',
        'http_method': log.http_method,
        'uri': log.uri,
        'query_params': log.query_params,
        'status_code': log.status_code,
        'bytes_sent': log.bytes_sent,
        'latency_ms': log.latency_ms,
        'user_agent': log.user_agent,
        'referer': log.referer,
        'country_code': log.country_code,
        'country_name': log.country_name,
        'city': log.city,
        'is_cloudflare': is_cf,
        'cloudflare_ip': cf_node_ip,
        'real_client_ip': real_client_ip,
        'is_own_public_ip': is_own_pub,
        'is_direct_public_ip': is_direct,
        'cf_ray': ip_meta.get('cf_ray', ''),
        'cf_country': ip_meta.get('cf_country', ''),
        'headers': log.raw_headers or {},
    }

    for rule in active_rules:
        compiled_rx = getattr(rule, '_compiled_regex', None)
        window_start = now - timedelta(seconds=max(1, rule.threshold_seconds))

        # E. Detección de Escaneo Directo por IP Pública (Host es IP cruda o vacío, evadiendo Cloudflare/DNS)
        if rule.code == 'R-DIRECT-IP-ACCESS':
            host_header = str(incoming_headers.get('host') or incoming_headers.get('Host') or data.get('host') or '').strip()
            host_only = host_header.split(':')[0].strip('[]')
            is_raw_ip_host = (not host_only) or _is_valid_ip(host_only)
            if is_direct and not is_cf and not is_own_infra and is_raw_ip_host:
                matched_any_rule = True
                if not _is_in_event_cooldown(target_client_ip, rule.code, cooldown_sec=10.0):
                    matched_msg = f"Escaneo directo a IP Pública sin dominio/Cloudflare (Host: {host_header or 'IP'}, URI: {log.uri})"
                    event = SecurityEvent.objects.create(
                        node=node,
                        rule=rule,
                        client_ip=target_client_ip,
                        severity='HIGH',
                        matched_payload=matched_msg,
                        details={**base_req_details, 'host': host_header, 'direct_bypass': True}
                    )
                    triggered_events.append(event)
                    risk_to_add += max(rule.risk_points, 80)

        # A. Reglas de Fuerza Bruta de Autenticación / Recuperación (401/403/429 repetidos >= umbral en RAM)
        elif rule.code == 'R-AUTH-BRUTE-401':
            if not skip_freq_heuristics and log.status_code in (401, 403, 429) and (not compiled_rx or compiled_rx.search(ep_pure_low)):
                recent_auth_fails = _record_and_count_window(
                    _MEM_AUTH_FAIL_WINDOW, target_client_ip, now_mono, rule.threshold_seconds
                )
                if recent_auth_fails >= max(1, rule.threshold_count):
                    matched_any_rule = True
                    if not _is_in_event_cooldown(target_client_ip, rule.code, cooldown_sec=3.0):
                        event = SecurityEvent.objects.create(
                            node=node,
                            rule=rule,
                            client_ip=target_client_ip,
                            severity='HIGH',
                            matched_payload=f"Fuerza bruta: {recent_auth_fails} respuestas HTTP {log.status_code} en {rule.threshold_seconds}s ({log.uri})",
                            details={**base_req_details, 'count_auth_fails': recent_auth_fails}
                        )
                        triggered_events.append(event)
                        risk_to_add += max(rule.risk_points, 80)

        # B. Detección Heurística de Enumeración de Directorios (rutas 404 DISTINTAS >= umbral en RAM)
        elif rule.code == 'R-SCAN-404-BRUTE' or (not rule.pattern_regex and rule.category == 'SCANNER'):
            if not skip_freq_heuristics and log.status_code == 404 and log.http_method != 'PROPFIND' and not is_benign_sync:
                distinct_404_count = _record_and_count_window(
                    _MEM_404_WINDOW, target_client_ip, now_mono, rule.threshold_seconds, value=log.uri
                )
                if distinct_404_count >= max(1, rule.threshold_count):
                    matched_any_rule = True
                    if not _is_in_event_cooldown(target_client_ip, rule.code, cooldown_sec=3.0):
                        event = SecurityEvent.objects.create(
                            node=node,
                            rule=rule,
                            client_ip=target_client_ip,
                            severity='HIGH',
                            matched_payload=f"Escaneo de rutas: {distinct_404_count} rutas 404 distintas en {rule.threshold_seconds}s ({log.uri})",
                            details={**base_req_details, 'count_404': distinct_404_count}
                        )
                        triggered_events.append(event)
                        risk_to_add += max(rule.risk_points, 80)

        # C1. Detección Rápida de Martilleo DoS contra un Mismo Endpoint Dinámico por IP (ventana corta 10s)
        elif rule.code == 'R-ENDPOINT-DOS-BURST':
            if (
                not skip_freq_heuristics
                and not is_benign_sync
                and not is_static_ep
                and log.status_code != 304
                and log.http_method != 'OPTIONS'
            ):
                ep_win = max(5, min(60, int(rule.threshold_seconds or 10)))
                ip_ep_key = f"{target_client_ip}|{ep_key}"
                ep_hits = _record_and_count_window(_MEM_ENDPOINT_IP_WINDOW, ip_ep_key, now_mono, ep_win)
                is_write_method = log.http_method in ('POST', 'PUT', 'PATCH', 'DELETE')
                is_error_status = (400 <= int(log.status_code or 200) <= 599)
                ep_writes = (
                    _record_and_count_window(_MEM_ENDPOINT_WRITE_WINDOW, ip_ep_key, now_mono, ep_win)
                    if is_write_method
                    else 0
                )
                ep_errors = (
                    _record_and_count_window(_MEM_ENDPOINT_ERR_WINDOW, ip_ep_key, now_mono, ep_win)
                    if is_error_status
                    else 0
                )
                ep_distinct_queries = (
                    _record_and_count_window(
                        _MEM_ENDPOINT_QUERY_WINDOW,
                        ip_ep_key,
                        now_mono,
                        ep_win,
                        value=str(log.query_params or '')[:160],
                    )
                    if (not is_write_method and not is_error_status and log.query_params)
                    else 0
                )

                total_thr, write_thr, err_thr = _compute_endpoint_dos_thresholds(
                    base_threshold=rule.threshold_count,
                    pure_path_low=ep_pure_low,
                    http_method=log.http_method,
                    status_code=log.status_code,
                    user_agent=log.user_agent,
                    distinct_queries=ep_distinct_queries,
                    is_telemetry_ep=is_telemetry_ep,
                )

                hit_by_error = is_error_status and ep_errors >= err_thr
                hit_by_write = is_write_method and ep_writes >= write_thr
                hit_by_total = ep_hits >= total_thr
                if hit_by_error or hit_by_write or hit_by_total:
                    matched_any_rule = True
                    urgent_escalation = True
                    if not _is_in_event_cooldown(ip_ep_key, rule.code, cooldown_sec=6.0):
                        if hit_by_error:
                            dos_msg = f"Ráfaga de errores HTTP {log.status_code} sobre endpoint: {ep_errors} errores en {ep_win}s → {ep_display}"
                        elif hit_by_write:
                            dos_msg = f"Martilleo DoS {log.http_method} sobre endpoint: {ep_writes} reqs en {ep_win}s → {ep_display}"
                        else:
                            dos_msg = f"Martilleo DoS sobre endpoint: {ep_hits} reqs en {ep_win}s → {ep_display}"
                        event = SecurityEvent.objects.create(
                            node=node,
                            rule=rule,
                            client_ip=target_client_ip,
                            severity='CRITICAL',
                            matched_payload=dos_msg,
                            details={
                                **base_req_details,
                                'endpoint': ep_display,
                                'endpoint_hits': ep_hits,
                                'endpoint_writes': ep_writes,
                                'endpoint_errors': ep_errors,
                                'window_seconds': ep_win,
                                'applied_thresholds': {
                                    'total': total_thr,
                                    'write': write_thr,
                                    'error': err_thr,
                                },
                            },
                        )
                        triggered_events.append(event)
                        risk_to_add += max(rule.risk_points, 90)

        # C2. Detección de DDoS Multi-IP y Colapso 5xx por Endpoint (ventana 15s)
        elif rule.code == 'R-DDOS-ENDPOINT-SURGE':
            if (
                not is_benign_sync
                and not is_static_ep
                and log.status_code != 304
                and log.http_method != 'OPTIONS'
            ):
                g_win = max(10, min(60, int(rule.threshold_seconds or 15)))
                g_total, g_distinct_ips, g_5xx, g_top_ips = _record_and_analyze_endpoint_global(
                    ep_key, target_client_ip, log.status_code, now_mono, g_win
                )
                g_4xx = _count_endpoint_4xx_in_window(ep_key, now_mono, g_win)
                ddos_eval = _evaluate_ddos_endpoint_surge(
                    base_threshold=rule.threshold_count,
                    pure_path_low=ep_pure_low,
                    g_total=g_total,
                    g_distinct_ips=g_distinct_ips,
                    g_5xx=g_5xx,
                    g_4xx=g_4xx,
                    g_top_ips=g_top_ips,
                    is_telemetry_ep=is_telemetry_ep,
                )

                if ddos_eval['triggered']:
                    offender_min = ddos_eval['offender_min_hits']
                    top_ip_map = dict(g_top_ips)
                    offending_top = [(ip_x, cnt_x) for ip_x, cnt_x in g_top_ips if cnt_x >= offender_min]
                    is_current_ip_offender = top_ip_map.get(target_client_ip, 0) >= offender_min

                    # Solo culpar a la IP actual si realmente participa en la ráfaga (>= offender_min reqs en ventana),
                    # evitando marcar a un cliente/cajero legítimo ocasional con 1–5 peticiones.
                    if is_current_ip_offender:
                        matched_any_rule = True
                        urgent_escalation = True

                    if not _is_in_event_cooldown(ep_key, rule.code, cooldown_sec=60.0):
                        if ddos_eval['is_5xx_collapse'] and not ddos_eval['is_volumetric_ddos']:
                            cause_lbl = f"Colapso 5xx ({g_5xx} errores 5xx / {g_total} reqs en {g_win}s)"
                        elif ddos_eval['is_error_flood'] and not ddos_eval['is_volumetric_ddos']:
                            cause_lbl = f"Tormenta de errores 4xx/5xx ({g_4xx + g_5xx} errores desde {g_distinct_ips} IPs en {g_win}s)"
                        else:
                            cause_lbl = f"DDoS Multi-IP ({g_total} reqs desde {g_distinct_ips} IPs, {g_5xx} errores 5xx en {g_win}s)"
                        top_summary = ", ".join(f"{ip_x} ({cnt_x})" for ip_x, cnt_x in g_top_ips)
                        event_client_ip = (
                            target_client_ip
                            if is_current_ip_offender
                            else (offending_top[0][0] if offending_top else (g_top_ips[0][0] if g_top_ips else target_client_ip))
                        )
                        event = SecurityEvent.objects.create(
                            node=node,
                            rule=rule,
                            client_ip=event_client_ip,
                            severity='CRITICAL',
                            matched_payload=f"{cause_lbl} → {ep_display} | Top IPs: {top_summary}",
                            details={
                                **base_req_details,
                                'endpoint': ep_display,
                                'total_requests': g_total,
                                'distinct_ips': g_distinct_ips,
                                'errors_5xx': g_5xx,
                                'errors_4xx': g_4xx,
                                'avg_per_ip': round(ddos_eval['avg_per_ip'], 2),
                                'window_seconds': g_win,
                                'top_attackers': [{'ip': ip_x, 'count': cnt_x} for ip_x, cnt_x in g_top_ips],
                            },
                        )
                        if is_current_ip_offender:
                            triggered_events.append(event)
                            risk_to_add += max(rule.risk_points, 95)

                        # Escalar estrictamente a las Top 3 IPs agresoras reales (>= offender_min reqs en ventana)
                        for ip_x, cnt_x in offending_top[:3]:
                            if (
                                (not is_current_ip_offender or ip_x != target_client_ip)
                                and not is_cloudflare_ip(ip_x)
                                and not is_own_infrastructure_ip(ip_x)
                            ):
                                ddos_extra_attackers.append((ip_x, cnt_x, event))

                        rps_global = round(g_total / float(g_win), 1)
                        node_lbl = node.name if node else 'Direct'
                        top_lines = "\n".join(f" • {ip_x}: {cnt_x} reqs" for ip_x, cnt_x in g_top_ips)
                        transaction.on_commit(
                            lambda ep_d=ep_display, c_l=cause_lbl, n_l=node_lbl, r_g=rps_global, t_l=top_lines: send_telegram_alert(
                                title="🚨 EMERGENCIA DDoS / SATURACIÓN DE ENDPOINT",
                                message=(
                                    f"Endpoint bajo ataque: {ep_d}\n"
                                    f"Proxy: {n_l} · Tasa estimada: ~{r_g} req/s\n"
                                    f"Diagnóstico: {c_l}\n"
                                    f"Top IPs atacantes:\n{t_l}\n"
                                    f"Acción: Usa /pendientes en Telegram para bloquear de inmediato."
                                ),
                                severity='CRITICAL',
                                event_type='dos_attack',
                            )
                        )

        # C3. Detección Heurística de Ráfaga / Flood DoS Global por IP (ventana 60s + ráfaga rápida 10s)
        elif not rule.pattern_regex and rule.category == 'RATE_LIMIT':
            if not skip_freq_heuristics and not is_benign_sync and log.status_code != 304:
                recent_req_count = _record_and_count_window(
                    _MEM_REQ_WINDOW, target_client_ip, now_mono, rule.threshold_seconds
                )
                burst_10s_count = _record_and_count_window(
                    _MEM_REQ_BURST_10S, target_client_ip, now_mono, 10
                )
                burst_10s_thr = max(60, int(rule.threshold_count or 300) // 4)
                hit_burst = burst_10s_count >= burst_10s_thr
                hit_minute = recent_req_count >= rule.threshold_count
                if (hit_burst or hit_minute) and not _is_in_event_cooldown(target_client_ip, rule.code, cooldown_sec=4.0):
                    matched_any_rule = True
                    urgent_escalation = True
                    flood_payload = (
                        f"Ráfaga DoS rápida: {burst_10s_count} reqs en 10s ({recent_req_count} en {rule.threshold_seconds}s)"
                        if hit_burst
                        else f"Ráfaga DoS: {recent_req_count} reqs en {rule.threshold_seconds}s"
                    )
                    event = SecurityEvent.objects.create(
                        node=node,
                        rule=rule,
                        client_ip=target_client_ip,
                        severity='CRITICAL',
                        matched_payload=flood_payload,
                        details={
                            **base_req_details,
                            'request_count': recent_req_count,
                            'burst_10s_count': burst_10s_count,
                            'window_seconds': rule.threshold_seconds,
                        },
                    )
                    triggered_events.append(event)
                    risk_to_add += max(rule.risk_points, 90)

        # D0. Detección universal de extensiones peligrosas / webshells / sondas RCE
        # - Extensiones RCE alternativas (.phtml, .phar, .pht, .php5...) o rutas de sonda/webshell (rce_probe, webshell, c99...):
        #   disparan CRITICAL INMEDIATO INCLUSO CON HTTP 200 (indicador de archivo subido / posible compromiso).
        # - Extensiones comunes (.php, .aspx, .jsp, .zip...) en 403/404/405 o sin UA: disparan al 1er intento para IPs públicas
        #   y exigen >= 4 rutas distintas en 60s para navegadores reales de LAN interna.
        elif rule.code == 'R-DANGEROUS-EXT-PROBE' and compiled_rx:
            pure_path_ext = ep_pure_low
            has_empty_ua = not bool((log.user_agent or '').strip())
            ext_rx_match = compiled_rx.search(pure_path_ext)
            is_always_rce_ext = bool(_ALWAYS_DANGEROUS_RCE_EXT_RX.search(pure_path_ext))
            is_high_conf_webshell = bool(_HIGH_CONFIDENCE_WEBSHELL_RX.search(pure_path_ext))

            if is_always_rce_ext or is_high_conf_webshell:
                matched_any_rule = True
                if log.status_code == 200:
                    urgent_escalation = True
                if not _is_in_event_cooldown(target_client_ip, f"{rule.code}:RCE", cooldown_sec=2.0):
                    if log.status_code == 200:
                        payload_msg = f"⚠️ POSIBLE COMPROMISO / WEBSHELL RCE ACTIVO (HTTP 200): {pure_path_ext}"
                    else:
                        payload_msg = f"Sonda RCE / Webshell de alta confianza (HTTP {log.status_code}): {pure_path_ext}"
                    event = SecurityEvent.objects.create(
                        node=node,
                        rule=rule,
                        client_ip=target_client_ip,
                        severity='CRITICAL',
                        matched_payload=payload_msg,
                        details={
                            **base_req_details,
                            'uri': log.uri,
                            'query': log.query_params,
                            'agent': log.user_agent,
                            'rce_active_200': (log.status_code == 200),
                        },
                    )
                    triggered_events.append(event)
                    risk_to_add += 95
            elif (log.status_code in (403, 404, 405) or has_empty_ua) and ext_rx_match:
                is_lan_client = is_private_local_ip(target_client_ip)
                is_browser_ua = _is_standard_browser_ua(log.user_agent)

                should_fire_ext_probe = True
                lan_probe_count = 1
                if is_lan_client and not has_empty_ua and is_browser_ua:
                    lan_window = max(60, int(rule.threshold_seconds or 60))
                    lan_probe_count = _record_and_count_window(
                        _MEM_EXT_PROBE_WINDOW,
                        target_client_ip,
                        now_mono,
                        lan_window,
                        value=pure_path_ext,
                    )
                    should_fire_ext_probe = (lan_probe_count >= 4)

                if should_fire_ext_probe:
                    matched_any_rule = True
                    if not _is_in_event_cooldown(target_client_ip, rule.code, cooldown_sec=2.0):
                        ext_match = ext_rx_match.group(0)
                        reason_tag = "sin User-Agent" if has_empty_ua else f"HTTP {log.status_code}"
                        if is_lan_client and is_browser_ua:
                            payload_msg = f"Sondeo LAN de extensiones peligrosas ({lan_probe_count} rutas distintas, último {ext_match} {reason_tag}): {pure_path_ext}"
                        else:
                            payload_msg = f"Extensión peligrosa ({ext_match}, {reason_tag}): {pure_path_ext}"
                        event = SecurityEvent.objects.create(
                            node=node,
                            rule=rule,
                            client_ip=target_client_ip,
                            severity='CRITICAL',
                            matched_payload=payload_msg,
                            details={**base_req_details, 'uri': log.uri, 'query': log.query_params, 'agent': log.user_agent}
                        )
                        triggered_events.append(event)
                        risk_to_add += max(rule.risk_points, 85)

        # D. Reglas basadas en Expresión Regular (evaluadas sobre el campo HTTP correcto para evitar falsos positivos en Base64/Body)
        elif compiled_rx:
            if rule.code == 'R-BAD-USER-AGENT':
                target_for_rule = str(log.user_agent or '')
            elif rule.code == 'R-ENV-SCAN':
                target_for_rule = normalized_uri
            else:
                target_for_rule = full_target_string
            match = compiled_rx.search(target_for_rule)
            if match:
                matched_any_rule = True
                matched_text = match.group(0)
                if not _is_in_event_cooldown(target_client_ip, rule.code, cooldown_sec=2.0):
                    should_trigger = True

                    if rule.threshold_count > 1:
                        recent_matches = SecurityEvent.objects.filter(
                            client_ip=target_client_ip,
                            rule=rule,
                            created_at__gte=window_start
                        ).count() + 1
                        if recent_matches < rule.threshold_count:
                            SecurityEvent.objects.create(
                                node=node,
                                rule=rule,
                                client_ip=target_client_ip,
                                severity='LOW',
                                matched_payload=f"[{recent_matches}/{rule.threshold_count}] {matched_text}",
                                details={**base_req_details, 'uri': log.uri, 'query': log.query_params, 'agent': log.user_agent}
                            )
                            should_trigger = False

                    if should_trigger:
                        severity = 'CRITICAL' if rule.risk_points >= 70 else ('HIGH' if rule.risk_points >= 50 else 'MEDIUM')
                        event = SecurityEvent.objects.create(
                            node=node,
                            rule=rule,
                            client_ip=target_client_ip,
                            severity=severity,
                            matched_payload=matched_text,
                            details={**base_req_details, 'uri': log.uri, 'query': log.query_params, 'agent': log.user_agent}
                        )
                        triggered_events.append(event)
                        risk_to_add += max(rule.risk_points, 80)

    # 4. Actualizar puntaje de riesgo de la IP DEL CLIENTE y garantizar Candidato a Bloqueo (nunca banear Cloudflare Edge)
    if (risk_to_add > 0 or matched_any_rule or len(triggered_events) > 0) and not is_cloudflare_ip(target_client_ip):
        if reputation is None:
            reputation, _ = IpReputation.objects.get_or_create(
                client_ip=target_client_ip,
                defaults={'country_code': rep_cc, 'status': 'MONITORED'}
            )
        reputation.current_risk_score = min(100, max(80, reputation.current_risk_score + max(risk_to_add, 80)))
        reputation.total_violations = max(1, reputation.total_violations + max(1, len(triggered_events)))
        reputation.last_seen_at = now
        reputation.last_evaluated_at = now
        if reputation.status != 'BANNED':
            reputation.status = 'PENDING_BAN'
        reputation.save()
        _REP_MEM_CACHE[target_client_ip] = (reputation.status, time.monotonic())

        last_event = triggered_events[0] if triggered_events else SecurityEvent.objects.filter(client_ip=target_client_ip).order_by('-created_at').first()
        if last_event and last_event.rule and last_event.rule.code in _DOS_ESCALATION_RULE_CODES:
            urgent_escalation = True
        ensure_ban_candidate_for_ip(
            target_ip=target_client_ip,
            reputation=reputation,
            last_event=last_event,
            is_cf=is_cf,
            cf_node_ip=cf_node_ip,
            country_name=geo.get('country_name', ''),
            node_name=node.name if node else 'Direct',
            urgent_escalation=urgent_escalation,
        )

    # 4b. Escalar también a las Top IPs agresoras adicionales en ataques DDoS distribuidos
    for extra_ip, extra_cnt, ddos_ev in ddos_extra_attackers:
        try:
            extra_geo = resolve_geoip(extra_ip, allow_network=False)
            ensure_ban_candidate_for_ip(
                target_ip=extra_ip,
                last_event=ddos_ev,
                reason_override=f"Participante activo en ataque DDoS sobre {ep_display} ({extra_cnt} reqs en ventana reciente).",
                country_name=extra_geo.get('country_name', ''),
                node_name=node.name if node else 'Direct',
                urgent_escalation=True,
            )
        except Exception:
            pass

    # 6. Emitir evento en vivo por WebSockets al SOC
    is_threat = bool(len(triggered_events) > 0 or matched_any_rule)
    if is_threat:
        incoming_headers['is_threat'] = True
        log.raw_headers = incoming_headers
        log.save(update_fields=['raw_headers'])
    broadcast_to_soc(log, is_threat=is_threat, reputation=reputation, events=triggered_events)

    return log


def process_incoming_log(data, node=None, defer_node_update=False):
    """
    Procesa, normaliza, enriquece e inspecciona una petición HTTP individual.
    """
    prepared = _prepare_incoming_log(data, node=node)
    if not prepared:
        return None
    log, ctx = prepared
    log.save()
    return _evaluate_persisted_log(log, ctx, defer_node_update=defer_node_update)


def process_incoming_logs_batch(resolved_items):
    """
    Ingesta de alto rendimiento por lote:
    - Inserta todos los TrafficLog del lote en 1 solo bulk_create() en PostgreSQL (10x-20x más rápido).
    - Evalúa inmediatamente en RAM las heurísticas DoS/DDoS, firmas y alertas Telegram sin acumular atraso FIFO.
    Devuelve (processed_count, touched_counts_by_node_id).
    """
    prepared_pairs = []
    for item, target_node in resolved_items:
        prep = _prepare_incoming_log(item, node=target_node)
        if prep:
            prepared_pairs.append(prep)

    if not prepared_pairs:
        return 0, {}

    logs_to_insert = [pair[0] for pair in prepared_pairs]
    TrafficLog.objects.bulk_create(logs_to_insert, batch_size=200)

    processed_count = 0
    touched_counts = {}
    for log_obj, ctx in prepared_pairs:
        _evaluate_persisted_log(log_obj, ctx, defer_node_update=True)
        n_obj = ctx['node']
        if n_obj:
            touched_counts[n_obj.id] = touched_counts.get(n_obj.id, 0) + 1
        processed_count += 1

    return processed_count, touched_counts


def broadcast_to_soc(log, is_threat=False, reputation=None, events=None):
    """
    Encola de forma NO BLOQUEANTE el evento para el mapa 2D y el Live Feed del operador.
    Un hilo dedicado envía los mensajes a Redis/WebSocket para que la ingesta HTTP jamás se frene.
    Las amenazas SIEMPRE se envían con prioridad; el tráfico normal se limita a 20 eventos/s en UI.
    """
    now_mono = time.monotonic()
    if (now_mono - _WS_LAST_BROADCAST['window_ts']) >= 1.0:
        _WS_LAST_BROADCAST['window_ts'] = now_mono
        _WS_LAST_BROADCAST['count'] = 0
    _WS_LAST_BROADCAST['count'] += 1
    if not is_threat and _WS_LAST_BROADCAST['count'] > 20:
        return

    meta = extract_log_ip_meta(log.client_ip, log.raw_headers)
    connection_ip = log.raw_headers.get('connection_ip') or (meta['cloudflare_ip'] if meta['is_cloudflare'] else log.client_ip)
    real_ip_clean = meta['real_client_ip'] or (log.client_ip if not is_cloudflare_ip(log.client_ip) else '')
    eff_real_ip = real_ip_clean or connection_ip
    is_own_pub = meta.get('is_own_public_ip', False) or is_own_public_wan_ip(eff_real_ip)
    is_direct_ip = meta.get('is_direct_public_ip')
    if is_direct_ip is None:
        is_direct_ip = (not meta['is_cloudflare']) and (not meta.get('is_local_ip', False)) and (not is_own_pub) and bool(eff_real_ip)

    payload = {
        'type': 'traffic_event',
        'event': {
            'id': log.id,
            'timestamp': timezone.localtime(log.created_at).strftime('%H:%M:%S'),
            'client_ip': eff_real_ip,
            'connection_ip': connection_ip,
            'method': log.http_method,
            'uri': log.uri,
            'status_code': log.status_code,
            'country_code': log.country_code,
            'country_name': log.country_name,
            'city': log.city,
            'latitude': log.latitude,
            'longitude': log.longitude,
            'node': log.node.name if log.node else 'Direct',
            'is_threat': is_threat,
            'is_cloudflare': meta['is_cloudflare'],
            'cloudflare_ip': meta['cloudflare_ip'],
            'real_client_ip': real_ip_clean,
            'is_local_ip': meta.get('is_local_ip', False) or is_private_local_ip(real_ip_clean or (connection_ip if not meta['is_cloudflare'] else '')),
            'is_own_public_ip': bool(is_own_pub),
            'is_direct_public_ip': bool(is_direct_ip) and not is_own_pub,
            'user_agent': log.user_agent or '',
            'risk_score': reputation.current_risk_score if reputation else 0,
            'violations_count': len(events) if events else 0,
        }
    }

    _ensure_ws_worker()
    with _WS_QUEUE_LOCK:
        if is_threat:
            _WS_QUEUE.appendleft(payload)
        else:
            _WS_QUEUE.append(payload)
    _WS_WAKE_EVENT.set()
