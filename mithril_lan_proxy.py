#!/usr/bin/env python3
"""
Mithril LAN Proxy - Forwarder & Ingestion Daemon para Windows
1. TCP 9900: Forwarding bidireccional de 0.0.0.0:9900 -> 127.0.0.1:9900 (Web UI y API)
2. UDP 5140: Syslog Receiver que escucha logs de Nginx en 0.0.0.0:5140, extrae el payload JSON
             y lo ingesta de forma asíncrona en http://127.0.0.1:9900/detection/api/ingest/
"""

import socket
import signal
import subprocess
import threading
import json
import re
import urllib.request
import urllib.error
import queue
import time
import sys
import os

SYSLOG_ONLY = "--syslog-only" in sys.argv

def detect_backend_host():
    """Detecta automáticamente la IP de la máquina WSL de Podman en Windows o usa 127.0.0.1 en Linux"""
    if SYSLOG_ONLY or os.name != "nt":
        return "127.0.0.1"
    try:
        res = subprocess.run(
            ["wsl", "-d", "podman-machine-default", "-u", "root", "sh", "-c", "ip -4 addr show eth0"],
            capture_output=True, text=True, encoding="utf-8", errors="ignore", timeout=5, check=False
        )
        if res.returncode == 0 and res.stdout:
            m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", res.stdout)
            if m:
                return m.group(1)
    except Exception:
        pass
    return "127.0.0.1"

LOCAL_HOST = detect_backend_host()
BIND_HOST = "0.0.0.0"
TCP_PORT = 9900
UDP_PORT = 5140
BUFFER_SIZE = 65536
INGEST_URL = f"http://{LOCAL_HOST}:{TCP_PORT}/detection/api/ingest/"

log_queue = queue.Queue(maxsize=30000)
INGEST_WORKERS = 8
INGEST_BATCH_MAX = 120
_DROP_STATS = {"dropped": 0, "last_warn": 0.0}
_STOP_EVENT = threading.Event()
_WORKER_THREADS = []


def _handle_shutdown_signal(signum, frame):
    _STOP_EVENT.set()

def forward_tcp_stream(src_sock, dst_sock):
    """Reenvía datos bidireccionales entre dos sockets TCP"""
    try:
        while True:
            data = src_sock.recv(BUFFER_SIZE)
            if not data:
                break
            dst_sock.sendall(data)
    except Exception:
        pass
    finally:
        try:
            dst_sock.shutdown(socket.SHUT_WR)
        except Exception:
            pass

def handle_tcp_client(client_sock, client_addr):
    """Puentea conexiones TCP entrantes al puerto 9900 local de Mithril"""
    try:
        backend_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        backend_sock.settimeout(5.0)
        backend_sock.connect((LOCAL_HOST, TCP_PORT))
        backend_sock.settimeout(None)
    except Exception as e:
        client_sock.close()
        return

    t1 = threading.Thread(target=forward_tcp_stream, args=(client_sock, backend_sock), daemon=True)
    t2 = threading.Thread(target=forward_tcp_stream, args=(backend_sock, client_sock), daemon=True)
    t1.start()
    t2.start()

def run_tcp_forwarder():
    """Servidor TCP escuchando en 0.0.0.0:9900"""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((BIND_HOST, TCP_PORT))
        server.listen(128)
        print(f"🌐 [TCP] Forwarder activo en {BIND_HOST}:{TCP_PORT} -> {LOCAL_HOST}:{TCP_PORT}", flush=True)
    except Exception as e:
        print(f"❌ [TCP] Error enlazando {TCP_PORT}: {e}", flush=True)
        return

    server.settimeout(0.5)
    while not _STOP_EVENT.is_set():
        try:
            client_sock, client_addr = server.accept()
            t = threading.Thread(target=handle_tcp_client, args=(client_sock, client_addr), daemon=True)
            t.start()
        except socket.timeout:
            continue
        except Exception as e:
            if not _STOP_EVENT.is_set():
                print(f"⚠️ [TCP] Error aceptando cliente: {e}", flush=True)
    try:
        server.close()
    except Exception:
        pass

def ingest_worker():
    """
    Consumidor de cola con micro-batching paralelo (hasta 120 logs/lote) y reintentos cortos
    para evitar pérdidas silenciosas o retrasos prolongados durante ráfagas DoS/DDoS.
    Al recibir SIGTERM vacía el lote pendiente y finaliza ordenadamente.
    """
    while not (_STOP_EVENT.is_set() and log_queue.empty()):
        try:
            first_item = log_queue.get(timeout=0.25)
        except queue.Empty:
            continue
        batch = [first_item]
        try:
            deadline = time.monotonic() + (0.01 if _STOP_EVENT.is_set() else 0.04)
            while len(batch) < INGEST_BATCH_MAX:
                try:
                    batch.append(log_queue.get_nowait())
                except queue.Empty:
                    if _STOP_EVENT.is_set() or time.monotonic() >= deadline:
                        break
                    time.sleep(0.005)

            payload_bytes = json.dumps(batch).encode('utf-8')
            headers = {
                "Content-Type": "application/json",
                "X-Node-IP": first_item.get('node_ip', '')
            }
            delivered = False
            last_err = None
            max_attempts = 1 if _STOP_EVENT.is_set() else 3
            req_timeout = 3 if _STOP_EVENT.is_set() else 15
            for attempt in range(max_attempts):
                try:
                    req = urllib.request.Request(INGEST_URL, data=payload_bytes, headers=headers, method="POST")
                    with urllib.request.urlopen(req, timeout=req_timeout) as resp:
                        resp.read()
                    delivered = True
                    break
                except urllib.error.HTTPError as http_err:
                    last_err = http_err
                    if http_err.code in (400, 403, 404) or _STOP_EVENT.is_set():
                        break
                    _STOP_EVENT.wait(timeout=0.25 * (attempt + 1))
                except Exception as req_err:
                    last_err = req_err
                    if _STOP_EVENT.is_set():
                        break
                    _STOP_EVENT.wait(timeout=0.25 * (attempt + 1))

            if not delivered and last_err is not None and not _STOP_EVENT.is_set():
                now_w = time.monotonic()
                if (now_w - _DROP_STATS["last_warn"]) >= 10.0:
                    _DROP_STATS["last_warn"] = now_w
                    print(f"⚠️ [UDP-INGEST] Error entregando lote ({len(batch)} logs, cola={log_queue.qsize()}): {last_err}", flush=True)
        except Exception as e:
            if not _STOP_EVENT.is_set():
                print(f"⚠️ [UDP-INGEST] Error inesperado en worker: {e}", flush=True)
        finally:
            for _ in batch:
                log_queue.task_done()

COMBINED_LOG_REGEX = re.compile(
    r'(?P<ip>[0-9a-fA-F\.:]+)\s+-\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)\s+'
    r'"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)"'
    r'(?P<extra>(?:\s+"[^"]*")*)'
)
IP_TOKEN_REGEX = re.compile(r'\b(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39})\b')

def is_private_ip(ip_str):
    if not ip_str:
        return False
    s = str(ip_str).strip()
    return s.startswith(('10.', '192.168.', '127.', '172.16.', '172.17.', '172.18.', '172.19.', '172.2', '172.30.', '172.31.')) or s == '::1'

INTERNAL_HEALTHCHECK_PATHS = ('/stub_status', '/nginx_status', '/metrics', '/healthz')
recent_dedup_cache = {}
DEDUP_WINDOW_SEC = 0.02

def is_duplicate_event(log_obj):
    """
    Evita procesar paquetes UDP de red estrictamente duplicados (<20ms) SIN descartar
    jamás ráfagas reales de ataques DoS/DDoS sobre el mismo endpoint (como /reset):
    - Si la petición incluye identificador único (cf_ray o req_seq+src_port del agente),
      dos peticiones distintas en el mismo milisegundo JAMÁS colisionan.
    - Si proviene de Syslog plano de Nginx sin cf_ray ni req_seq, no deduplica peticiones
      HTTP reales repetidas (solo evita ecos exactos con cf_ray/req_seq idéntico).
    """
    hdrs = log_obj.get('headers') if isinstance(log_obj.get('headers'), dict) else {}
    cf_ray = str(hdrs.get('cf_ray') or log_obj.get('cf_ray') or '').strip()
    req_seq = log_obj.get('req_seq')
    src_port = log_obj.get('src_port')

    # Sin identificador único de petición (cf_ray / req_seq), nunca descartar ráfagas DoS legítimas del mismo URI
    if not cf_ray and not req_seq:
        return False

    now = time.monotonic()
    if len(recent_dedup_cache) > 8000:
        cutoff = now - 2.0
        for k in [k for k, ts in recent_dedup_cache.items() if ts < cutoff]:
            recent_dedup_cache.pop(k, None)

    node_id = log_obj.get('node_api_key') or log_obj.get('node_ip', '')
    if cf_ray:
        sig = ('ray', node_id, cf_ray, log_obj.get('http_method', 'GET'))
    else:
        sig = ('seq', node_id, int(req_seq or 0), int(src_port or 0))

    last_ts = recent_dedup_cache.get(sig)
    if last_ts is not None and (now - last_ts) < DEDUP_WINDOW_SEC:
        return True
    recent_dedup_cache[sig] = now
    return False

def parse_nginx_combined_syslog(raw_msg, sender_ip):
    """
     Analizador universal para cualquier linea de access_log en formato estandar
    CLF / Combined / Main / Extendido de Nginx.
    """
    m = COMBINED_LOG_REGEX.search(raw_msg)
    if not m:
        return None

    client_ip = m.group('ip').strip()
    req_raw = m.group('request').strip()
    parts = req_raw.split(' ')
    if len(parts) >= 2:
        http_method = parts[0].upper()[:10]
        full_uri = parts[1]
    elif len(parts) == 1 and parts[0]:
        http_method = 'GET'
        full_uri = parts[0]
    else:
        http_method = 'GET'
        full_uri = '/'

    # Ignorar chequeos internos de metricas desde loopback
    if client_ip in ('127.0.0.1', '::1') and any(p in full_uri for p in INTERNAL_HEALTHCHECK_PATHS):
        return None

    if '?' in full_uri:
        uri, query_params = full_uri.split('?', 1)
    else:
        uri, query_params = full_uri, ''

    # Extraer etiqueta generica del VirtualHost / archivo origen si esta disponible
    vhost_tag = ''
    tag_match = re.search(r'\[(?:vhost|site):([a-zA-Z0-9_\-\.]+)\]', raw_msg)
    if tag_match:
        vhost_tag = tag_match.group(1)

    status_code = int(m.group('status'))
    bytes_str = m.group('bytes')
    bytes_sent = int(bytes_str) if bytes_str.isdigit() else 0
    referer = m.group('referer') if m.group('referer') != '-' else ''
    user_agent = m.group('agent') if m.group('agent') != '-' else ''

    # Extraer X-Forwarded-For / CF-Connecting-IP si el formato main/extendido de Nginx lo incluye al final
    extra_raw = (m.group('extra') or '').strip()
    xff_extracted = ''
    real_client_ip = ''
    if extra_raw:
        quoted_fields = re.findall(r'"([^"]*)"', extra_raw)
        valid_extra_ips = []
        for qf in quoted_fields:
            qf_clean = qf.strip()
            if qf_clean and qf_clean != '-':
                for ip_m in IP_TOKEN_REGEX.findall(qf_clean):
                    if '.' in ip_m or ':' in ip_m:
                        valid_extra_ips.append(ip_m)
        if valid_extra_ips:
            xff_extracted = ', '.join(valid_extra_ips)
            # Priorizar IPs públicas de clientes externos sobre IPs locales de balanceador
            for cand_ip in valid_extra_ips:
                if cand_ip != client_ip and not is_private_ip(cand_ip):
                    real_client_ip = cand_ip
                    break
            if not real_client_ip:
                for cand_ip in valid_extra_ips:
                    if cand_ip != client_ip and cand_ip not in ('127.0.0.1', '::1'):
                        real_client_ip = cand_ip
                        break

    if vhost_tag and vhost_tag not in ('access', 'nginx') and not uri.startswith('['):
        uri = f"[{vhost_tag}] {uri}"

    hdrs = {'log_type': 'access_combined', 'vhost': vhost_tag}
    if xff_extracted:
        hdrs['x_forwarded_for'] = xff_extracted
    if real_client_ip:
        hdrs['real_client_ip'] = real_client_ip

    return {
        'client_ip': client_ip,
        'real_client_ip': real_client_ip,
        'http_method': http_method,
        'uri': uri,
        'query_params': query_params,
        'status_code': status_code,
        'bytes_sent': bytes_sent,
        'latency_ms': 0.0,
        'user_agent': user_agent,
        'referer': referer or vhost_tag,
        'node_ip': sender_ip,
        'headers': hdrs
    }

def parse_nginx_error_syslog(raw_msg, sender_ip):
    """
    Convierte una línea de error_log de Nginx recibida por Syslog en un objeto estructurado para Mithril.
    Ejemplo Nginx error_log:
    2026/10/28 11:40:12 [error] 123#123: *45 open() "/var/www/..." failed (...), client: 1.2.3.4, server: x.com, request: "GET /test?a=1 HTTP/1.1", upstream: "...", host: "x.com"
    """
    if "nginx" not in raw_msg.lower() and not re.search(r'\[(emerg|alert|crit|error|warn|notice)\]', raw_msg):
        return None

    client_match = re.search(r'client:\s*([0-9a-fA-F\.:]+)', raw_msg)
    client_ip = client_match.group(1) if client_match else sender_ip

    req_match = re.search(r'request:\s*"([A-Z]+)\s+([^\s"]+)[^"]*"', raw_msg)
    if req_match:
        http_method = req_match.group(1)
        full_uri = req_match.group(2)
        if '?' in full_uri:
            uri, query_params = full_uri.split('?', 1)
        else:
            uri, query_params = full_uri, ''
    else:
        http_method = 'ERR'
        uri = '/nginx-error-log'
        query_params = ''

    level_match = re.search(r'\[(emerg|alert|crit|error|warn|notice)\]', raw_msg)
    level = level_match.group(1).upper() if level_match else 'ERROR'

    # Extraer el mensaje descriptivo principal del error
    msg_match = re.search(r'\[(?:emerg|alert|crit|error|warn|notice)\]\s+\d+#\d+:\s*(?:\*\d+\s+)?([^,]+)', raw_msg)
    err_detail = msg_match.group(1).strip() if msg_match else raw_msg[-120:].strip()

    host_match = re.search(r'host:\s*"([^"]+)"', raw_msg)
    server_match = re.search(r'server:\s*([^,\s]+)', raw_msg)
    vhost = host_match.group(1) if host_match else (server_match.group(1) if server_match else '')

    status_code = 500 if level in ('EMERG', 'ALERT', 'CRIT', 'ERROR') else 400
    if 'No such file or directory' in err_detail or ' is not found' in err_detail:
        status_code = 404
    elif 'access forbidden' in err_detail.lower() or 'permission denied' in err_detail.lower():
        status_code = 403
    elif 'timed out' in err_detail.lower():
        status_code = 504
    elif 'Connection refused' in err_detail or 'no live upstreams' in err_detail:
        status_code = 502

    return {
        'client_ip': client_ip,
        'http_method': http_method,
        'uri': f"[{level}] {uri}" if uri == '/nginx-error-log' else uri,
        'query_params': query_params or err_detail[:160],
        'status_code': status_code,
        'bytes_sent': 0,
        'latency_ms': 0.0,
        'user_agent': f"Nginx ErrorLog ({level}): {err_detail[:100]}",
        'referer': vhost,
        'node_ip': sender_ip,
        'headers': {'log_type': 'error_log', 'level': level, 'vhost': vhost, 'raw_error': err_detail}
    }

def run_udp_syslog_receiver():
    """Servidor UDP escuchando en 0.0.0.0:5140 para Syslog de Nginx (access_log JSON y error_log)"""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    except Exception:
        pass
    try:
        server.bind((BIND_HOST, UDP_PORT))
        print(f"📡 [UDP-SYSLOG] Receptor de logs activo en {BIND_HOST}:{UDP_PORT} (Access JSON + Error Log, {INGEST_WORKERS} workers)", flush=True)
    except Exception as e:
        print(f"❌ [UDP-SYSLOG] Error enlazando {UDP_PORT}: {e}", flush=True)
        return

    # Iniciar workers de ingestión concurrente para sostener ráfagas DoS/DDoS en tiempo real
    for _ in range(INGEST_WORKERS):
        wt = threading.Thread(target=ingest_worker, daemon=True)
        wt.start()
        _WORKER_THREADS.append(wt)

    server.settimeout(0.5)
    while not _STOP_EVENT.is_set():
        try:
            data, addr = server.recvfrom(BUFFER_SIZE)
        except socket.timeout:
            continue
        except OSError:
            if _STOP_EVENT.is_set():
                break
            continue
        try:
            raw = data.decode('utf-8', errors='ignore')
            
            # 1. Si es un mensaje JSON (mithril_json o json_analytics)
            start_idx = raw.find('{')
            end_idx = raw.rfind('}')
            if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
                json_str = raw[start_idx:end_idx+1]
                try:
                    log_obj = json.loads(json_str)
                    # Normalizar campos por si viene en formato json_analytics u otel_json
                    if 'client_ip' not in log_obj and 'remote_addr' in log_obj:
                        log_obj['client_ip'] = log_obj.get('remote_addr', '')
                    if 'http_method' not in log_obj and 'request_method' in log_obj:
                        log_obj['http_method'] = log_obj.get('request_method', 'GET')
                    if 'uri' not in log_obj and 'request_uri' in log_obj:
                        log_obj['uri'] = log_obj.get('request_uri', '/').split('?')[0]
                    if 'query_params' not in log_obj and 'args' in log_obj:
                        log_obj['query_params'] = log_obj.get('args', '')
                    if 'status_code' not in log_obj and 'status' in log_obj:
                        log_obj['status_code'] = int(log_obj.get('status') or 200)
                    if 'latency_ms' not in log_obj and 'request_time' in log_obj:
                        log_obj['latency_ms'] = float(log_obj.get('request_time') or 0.0)
                    if 'user_agent' not in log_obj and 'http_user_agent' in log_obj:
                        log_obj['user_agent'] = log_obj.get('http_user_agent', '')
                    if 'referer' not in log_obj and 'http_referer' in log_obj:
                        log_obj['referer'] = log_obj.get('http_referer', '')
                    # Preservar cabeceras de IP real de cliente detrás de Cloudflare / Proxy
                    hdrs = log_obj.get('headers') if isinstance(log_obj.get('headers'), dict) else {}
                    for src_k, dst_k in (
                        ('http_cf_connecting_ip', 'cf_connecting_ip'),
                        ('cf_connecting_ip', 'cf_connecting_ip'),
                        ('http_x_forwarded_for', 'x_forwarded_for'),
                        ('x_forwarded_for', 'x_forwarded_for'),
                        ('http_x_real_ip', 'x_real_ip'),
                        ('x_real_ip', 'x_real_ip'),
                        ('http_cf_ray', 'cf_ray'),
                        ('cf_ray', 'cf_ray'),
                        ('http_cf_ipcountry', 'cf_ipcountry'),
                        ('cf_country', 'cf_ipcountry'),
                        ('real_client_ip', 'real_client_ip'),
                        ('cloudflare_ip', 'cloudflare_ip'),
                    ):
                        val = str(log_obj.get(src_k) or '').strip()
                        if val and val != '-':
                            hdrs[dst_k] = val
                    log_obj['headers'] = hdrs
                    # Ignorar chequeos internos de metricas desde loopback
                    if log_obj.get('client_ip') in ('127.0.0.1', '::1') and any(p in str(log_obj.get('uri', '')) for p in INTERNAL_HEALTHCHECK_PATHS):
                        continue
                    log_obj['node_ip'] = addr[0]
                    if not is_duplicate_event(log_obj) and not log_queue.full():
                        log_queue.put_nowait(log_obj)
                    continue
                except json.JSONDecodeError:
                    pass

            # 2. Si es una línea de access_log en formato estandar CLF / Combined / Extendido de Nginx
            comb_obj = parse_nginx_combined_syslog(raw, addr[0])
            if comb_obj:
                if not is_duplicate_event(comb_obj) and not log_queue.full():
                    log_queue.put_nowait(comb_obj)
                continue

            # 3. Si es un mensaje de texto plano del error_log de Nginx
            err_obj = parse_nginx_error_syslog(raw, addr[0])
            if err_obj and not is_duplicate_event(err_obj) and not log_queue.full():
                log_queue.put_nowait(err_obj)
        except Exception:
            pass

    try:
        server.close()
    except Exception:
        pass

def main():
    signal.signal(signal.SIGTERM, _handle_shutdown_signal)
    signal.signal(signal.SIGINT, _handle_shutdown_signal)

    print("=" * 65)
    print("🛡️  MITHRIL SIEM - LAN PORT FORWARDER & SYSLOG RECEIVER")
    print(f"   IP Escucha : {BIND_HOST}")
    if SYSLOG_ONLY:
        print(f"   Puertos    : UDP {UDP_PORT} (Syslog Nginx -> {INGEST_URL})")
    else:
        print(f"   Puertos    : TCP {TCP_PORT} (Web/API) | UDP {UDP_PORT} (Syslog Nginx)")
    print("=" * 65, flush=True)

    if not SYSLOG_ONLY:
        t_tcp = threading.Thread(target=run_tcp_forwarder, daemon=True)
        t_tcp.start()

    t_udp = threading.Thread(target=run_udp_syslog_receiver, daemon=True)
    t_udp.start()

    try:
        while not _STOP_EVENT.is_set():
            _STOP_EVENT.wait(timeout=0.5)
    except KeyboardInterrupt:
        _STOP_EVENT.set()

    # Cierre ordenado: dejar de aceptar UDP y vaciar el último micro-lote (máx 1.5s)
    t_udp.join(timeout=0.8)
    deadline = time.monotonic() + 1.2
    for wt in list(_WORKER_THREADS):
        rem = max(0.05, deadline - time.monotonic())
        wt.join(timeout=rem)
    print("📡 [UDP-SYSLOG] Receptor detenido ordenadamente.", flush=True)

if __name__ == "__main__":
    main()
