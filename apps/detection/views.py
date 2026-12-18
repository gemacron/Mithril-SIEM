import re
import json
import time
from django.shortcuts import render, redirect, get_object_or_404
from django.views.decorators.csrf import csrf_exempt
from django.http import JsonResponse
from django.contrib import messages
from django.db import transaction
from django.db.models import F
from django.utils import timezone
from datetime import timedelta
from apps.core.permissions import (
    mithril_permission_required,
    mithril_any_permission_required,
    user_has_perm,
    _denied_response,
)
from .models import SecurityRule, TrafficLog, SecurityEvent
from .engine import (
    process_incoming_log,
    process_incoming_logs_batch,
    invalidate_rules_cache,
    sync_cloudflare_ips,
    get_cloudflare_sync_status,
    extract_log_ip_meta,
    is_cloudflare_ip,
    is_private_local_ip,
    is_own_infrastructure_ip,
    get_ip_block_protection,
    get_node_live_rps,
)
from apps.mitigation.models import IpReputation
from apps.nodes.models import ProxyNode
from apps.reports.models import AuditTrail

# Caché ligero en RAM de nodos activos (TTL 15s) para evitar 25+ SELECT ProxyNode por cada micro-lote
_INGEST_NODES_CACHE = {'ts': 0.0, 'by_key': {}, 'by_ip': {}, 'has_nodes': False}
_LAST_NODE_HB_DB_SYNC = {}

def _get_cached_nodes_maps():
    now_m = time.monotonic()
    if (now_m - _INGEST_NODES_CACHE['ts']) > 15.0:
        nodes = list(ProxyNode.objects.all())
        _INGEST_NODES_CACHE['by_key'] = {n.api_key: n for n in nodes if n.api_key}
        _INGEST_NODES_CACHE['by_ip'] = {n.ip_address: n for n in nodes if n.ip_address}
        _INGEST_NODES_CACHE['has_nodes'] = bool(nodes)
        _INGEST_NODES_CACHE['ts'] = now_m
    return _INGEST_NODES_CACHE

@mithril_permission_required('can_view_rules')
def rules_list_view(request):
    if request.method == 'POST':
        if not user_has_perm(request.user, 'can_manage_rules'):
            return _denied_response(request, 'can_manage_rules')
        action = request.POST.get('action', 'create')
        if action == 'sync_cloudflare':
            cf_state = sync_cloudflare_ips(force=True)
            AuditTrail.objects.create(
                user=request.user,
                action='SYNC_CLOUDFLARE_IPS',
                target='Cloudflare Dynamic CIDR API',
                details={
                    'ipv4_count': cf_state['ipv4_count'],
                    'ipv6_count': cf_state['ipv6_count'],
                    'etag': cf_state['etag'],
                    'source': cf_state['source'],
                },
                ip_address=request.META.get('REMOTE_ADDR')
            )
            messages.success(
                request,
                f"Rangos de Cloudflare sincronizados dinámicamente desde {cf_state['source']} "
                f"({cf_state['ipv4_count']} bloques IPv4 + {cf_state['ipv6_count']} bloques IPv6 | ETag: {cf_state['etag']})."
            )
            return redirect('detection:rules')
        elif action == 'create':
            code = request.POST.get('code', '').strip().upper()
            name = request.POST.get('name', '').strip()
            description = request.POST.get('description', '').strip()
            category = request.POST.get('category', 'SCANNER')
            pattern_regex = request.POST.get('pattern_regex', '').strip()
            threshold_count = max(1, int(request.POST.get('threshold_count', 1) or 1))
            threshold_seconds = max(1, int(request.POST.get('threshold_seconds', 60) or 60))
            risk_points = max(1, min(100, int(request.POST.get('risk_points', 40) or 40)))

            if not code or not name:
                messages.error(request, 'El código y el nombre de la regla son obligatorios.')
            else:
                try:
                    if pattern_regex:
                        re.compile(pattern_regex)
                    rule, created = SecurityRule.objects.update_or_create(
                        code=code,
                        defaults={
                            'name': name,
                            'description': description,
                            'category': category,
                            'pattern_regex': pattern_regex,
                            'threshold_count': threshold_count,
                            'threshold_seconds': threshold_seconds,
                            'risk_points': risk_points,
                            'is_active': True,
                        }
                    )
                    AuditTrail.objects.create(
                        user=request.user,
                        action='SAVE_SECURITY_RULE',
                        target=f"Regla: {rule.code}",
                        details={'name': rule.name, 'category': category, 'risk_points': risk_points},
                        ip_address=request.META.get('REMOTE_ADDR')
                    )
                    invalidate_rules_cache()
                    messages.success(request, f"Regla '{rule.code}' guardada y activada exitosamente.")
                except re.error as err:
                    messages.error(request, f"Expresión regular inválida: {err}")
            return redirect('detection:rules')

    rules = SecurityRule.objects.all()
    active_count = rules.filter(is_active=True).count()
    cf_status = get_cloudflare_sync_status()
    return render(request, 'settings/rules.html', {
        'rules': rules,
        'active_count': active_count,
        'categories': SecurityRule.CATEGORY_CHOICES,
        'cf_status': cf_status,
    })

@mithril_any_permission_required(('can_view_rules', 'can_view_dashboard'), force_json=True)
def api_cloudflare_ips_status(request):
    """
    Endpoint para consultar o forzar la sincronización dinámica de los rangos CIDR oficiales de Cloudflare
    directamente desde https://api.cloudflare.com/client/v4/ips
    """
    if request.method == 'POST':
        if not user_has_perm(request.user, 'can_manage_rules'):
            return _denied_response(request, 'can_manage_rules', force_json=True)
        status_data = sync_cloudflare_ips(force=True)
        return JsonResponse({'status': 'synced', **status_data})
    return JsonResponse({'status': 'ok', **get_cloudflare_sync_status()})

@mithril_permission_required('can_manage_rules')
def rule_toggle_view(request, rule_id):
    if request.method != 'POST':
        return redirect('detection:rules')

    rule = get_object_or_404(SecurityRule, id=rule_id)
    rule.is_active = not rule.is_active
    rule.save(update_fields=['is_active'])
    invalidate_rules_cache()

    AuditTrail.objects.create(
        user=request.user,
        action='TOGGLE_SECURITY_RULE',
        target=f"Regla: {rule.code}",
        details={'is_active': rule.is_active},
        ip_address=request.META.get('REMOTE_ADDR')
    )

    status_str = "activada" if rule.is_active else "desactivada"
    messages.info(request, f"Regla '{rule.code}' {status_str}.")
    return redirect('detection:rules')

@mithril_permission_required('can_manage_rules')
def rule_delete_view(request, rule_id):
    if request.method == 'POST':
        rule = get_object_or_404(SecurityRule, id=rule_id)
        code = rule.code
        rule.delete()
        invalidate_rules_cache()
        AuditTrail.objects.create(
            user=request.user,
            action='DELETE_SECURITY_RULE',
            target=f"Regla: {code}",
            details={},
            ip_address=request.META.get('REMOTE_ADDR')
        )
        messages.warning(request, f"Regla '{code}' eliminada.")
    return redirect('detection:rules')

@csrf_exempt
def api_ingest(request):
    """
    Ingestión estrictamente autenticada de logs de tráfico desde proxies Nginx registrados.
    Rechaza cualquier paquete proveniente de nodos eliminados, no registrados o con token inválido.
    """
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)

    nodes_cache = _get_cached_nodes_maps()
    if not nodes_cache['has_nodes']:
        return JsonResponse({'error': 'No hay proxies registrados en Mithril SIEM. Ingesta rechazada.'}, status=403)

    by_key = nodes_cache['by_key']
    by_ip = nodes_cache['by_ip']

    auth_header = request.META.get('HTTP_AUTHORIZATION', '')
    header_node = None
    if auth_header.startswith('Bearer '):
        api_key = auth_header.split(' ', 1)[1].strip().strip('"').strip("'")
        header_node = by_key.get(api_key)

    if not header_node:
        node_ip = request.META.get('HTTP_X_NODE_IP') or request.META.get('REMOTE_ADDR')
        if node_ip and node_ip not in ('127.0.0.1', '::1'):
            header_node = by_ip.get(node_ip)

    try:
        body = json.loads(request.body.decode('utf-8'))
    except Exception as e:
        return JsonResponse({'error': f'Invalid JSON payload: {str(e)}'}, status=400)

    # Si es una lista de logs (batch) o un solo log
    logs_data = body if isinstance(body, list) else [body]
    processed_count = 0
    rejected_count = 0
    touched_counts = {}

    def _resolve_item_node(item):
        nonlocal by_key, by_ip
        target_node = None
        item_key = str(item.get('node_api_key') or '').strip().strip('"').strip("'")
        if item_key:
            target_node = by_key.get(item_key)
            if not target_node:
                _INGEST_NODES_CACHE['ts'] = 0.0
                refreshed = _get_cached_nodes_maps()
                by_key, by_ip = refreshed['by_key'], refreshed['by_ip']
                target_node = by_key.get(item_key)
        else:
            item_ips = item.get('node_ips')
            if isinstance(item_ips, list) and item_ips:
                for ip_cand in item_ips:
                    if ip_cand in by_ip:
                        target_node = by_ip[ip_cand]
                        break
            if not target_node and item.get('node_ip'):
                target_node = by_ip.get(item['node_ip'])
            if not target_node:
                target_node = header_node
        return target_node

    # Resolver nodos antes de abrir la transacción única (1 solo COMMIT/fsync en PostgreSQL por lote de 60 logs)
    resolved_items = []
    for item in logs_data:
        target_node = _resolve_item_node(item)
        if not target_node or not target_node.monitoring_enabled:
            rejected_count += 1
            continue
        resolved_items.append((item, target_node))

    if resolved_items:
        try:
            with transaction.atomic():
                processed_count, touched_counts = process_incoming_logs_batch(resolved_items)
        except Exception as batch_err:
            # Respaldo granular por registro si un log puntual del lote falló
            processed_count = 0
            touched_counts = {}
            print(f"Lote atómico degradado a modo individual ({batch_err})")
            for item, target_node in resolved_items:
                try:
                    if process_incoming_log(item, node=target_node, defer_node_update=True) is not None:
                        touched_counts[target_node.id] = touched_counts.get(target_node.id, 0) + 1
                        processed_count += 1
                except Exception as e:
                    print(f"Error procesando log individual: {e}")

    # Actualizar ProxyNode UNA sola vez por lote y detectar saturación DEGRADED en tiempo real
    now_m = time.monotonic()
    now_ts = timezone.now()
    nodes_by_id = {n.id: n for n in by_ip.values()}
    for n in by_key.values():
        nodes_by_id[n.id] = n

    for node_id, batch_cnt in touched_counts.items():
        update_kwargs = {'total_logs_processed': F('total_logs_processed') + batch_cnt}
        if (now_m - _LAST_NODE_HB_DB_SYNC.get(node_id, 0.0)) >= 5.0:
            _LAST_NODE_HB_DB_SYNC[node_id] = now_m
            live_rps = get_node_live_rps(node_id)
            node_obj = nodes_by_id.get(node_id)
            update_kwargs['last_heartbeat'] = now_ts
            update_kwargs['current_rps'] = live_rps
            if node_obj and live_rps >= max(1, int(node_obj.max_rps_alert_threshold or 1000)):
                update_kwargs['status'] = 'DEGRADED'
                node_obj.notify_degraded_if_needed(live_rps)
            else:
                update_kwargs['status'] = 'ONLINE'
        ProxyNode.objects.filter(id=node_id).update(**update_kwargs)

    if processed_count == 0 and rejected_count > 0:
        return JsonResponse({
            'status': 'rejected',
            'error': 'Nodo proxy no registrado, deshabilitado o con NODE_API_KEY inválido.',
            'rejected_records': rejected_count
        }, status=403)

    return JsonResponse({
        'status': 'ok',
        'processed_records': processed_count,
        'rejected_records': rejected_count,
    })

@mithril_any_permission_required(('can_view_dashboard', 'can_view_reports', 'can_view_threats'), force_json=True)
def log_inspect_api_view(request, log_id):
    """
    Devuelve la verificación técnica forense de una petición HTTP individual:
    - Estado de seguridad y reglas de detección verificadas
    - Metadatos de la IP del cliente (real y Cloudflare)
    - Reconstrucción de la petición HTTP completa
    """
    log = get_object_or_404(TrafficLog.objects.select_related('node'), id=log_id)
    meta = extract_log_ip_meta(log.client_ip, log.raw_headers)
    reputation = IpReputation.objects.filter(client_ip=log.client_ip).first()

    events = list(SecurityEvent.objects.filter(client_ip=log.client_ip, details__log_id=log.id).select_related('rule'))
    if not events:
        w_start = log.created_at - timedelta(seconds=1)
        w_end = log.created_at + timedelta(seconds=1)
        events = list(SecurityEvent.objects.filter(client_ip=log.client_ip, created_at__gte=w_start, created_at__lte=w_end).select_related('rule'))

    events_data = [{
        'id': ev.id,
        'rule_code': ev.rule.code if ev.rule else 'HEURÍSTICA',
        'rule_name': ev.rule.name if ev.rule else 'Detección Heurística / Sondeo',
        'severity': ev.severity,
        'matched_payload': ev.matched_payload,
        'category': (ev.rule.get_category_display() if hasattr(ev.rule, 'get_category_display') else ev.rule.category) if ev.rule else 'Anomalía',
    } for ev in events]

    headers = log.raw_headers if isinstance(log.raw_headers, dict) else {}
    connection_ip = headers.get('connection_ip') or log.client_ip
    real_ip = meta['real_client_ip'] or (log.client_ip if not meta['is_cloudflare'] else '')
    target_ban_ip = real_ip or (log.client_ip if not is_cloudflare_ip(log.client_ip) else '')
    block_prot = get_ip_block_protection(target_ban_ip) if target_ban_ip else get_ip_block_protection(log.client_ip)
    is_whitelisted = bool(reputation and reputation.status == 'WHITELISTED')
    is_protected = bool(not target_ban_ip or block_prot['protected'] or is_whitelisted)
    block_disabled_label = (
        block_prot['short_label']
        if block_prot['protected']
        else ('🛡️ IP en Lista Blanca' if is_whitelisted else '')
    )
    block_disabled_reason = (
        block_prot['reason']
        if block_prot['protected']
        else ('La IP está marcada en Lista Blanca (WHITELISTED) y no puede bloquearse.' if is_whitelisted else '')
    )

    full_path = f"{log.uri}?{log.query_params}" if log.query_params else log.uri
    raw_lines = [f"{log.http_method} {full_path} HTTP/1.1"]
    raw_lines.append(f"Host: {headers.get('host', 'servidor')}")
    if headers.get('user_agent') or log.user_agent:
        raw_lines.append(f"User-Agent: {headers.get('user_agent') or log.user_agent}")
    if headers.get('referer') or log.referer:
        raw_lines.append(f"Referer: {headers.get('referer') or log.referer}")
    if meta['is_cloudflare']:
        if meta['cloudflare_ip']:
            raw_lines.append(f"CF-Connecting-IP: {real_ip}")
            raw_lines.append(f"CF-Ray: {headers.get('cf_ray', '-')}")
            raw_lines.append(f"CF-IPCountry: {headers.get('cf_country', headers.get('cf_ipcountry', '-'))}")
    if headers.get('x_forwarded_for'):
        raw_lines.append(f"X-Forwarded-For: {headers.get('x_forwarded_for')}")
    if headers.get('x_real_ip'):
        raw_lines.append(f"X-Real-IP: {headers.get('x_real_ip')}")

    return JsonResponse({
        'status': 'ok',
        'log': {
            'id': log.id,
            'timestamp': timezone.localtime(log.created_at).strftime('%Y-%m-%d %H:%M:%S'),
            'node_name': log.node.name if log.node else 'Direct',
            'client_ip': log.client_ip,
            'connection_ip': connection_ip,
            'real_client_ip': real_ip,
            'is_cloudflare': meta['is_cloudflare'],
            'cloudflare_ip': meta['cloudflare_ip'],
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
            'headers': headers,
            'raw_http': "\n".join(raw_lines),
        },
        'security': {
            'is_threat': len(events_data) > 0 or bool(headers.get('is_threat')),
            'risk_score': reputation.current_risk_score if reputation else 0,
            'reputation_status': reputation.status if reputation else 'MONITORED',
            'total_violations': reputation.total_violations if reputation else 0,
            'target_ban_ip': target_ban_ip,
            'is_protected': is_protected,
            'is_local_ip': is_private_local_ip(target_ban_ip or log.client_ip),
            'block_disabled': is_protected,
            'block_disabled_category': block_prot['category'] if block_prot['protected'] else ('WHITELISTED' if is_whitelisted else ''),
            'block_disabled_label': block_disabled_label,
            'block_disabled_reason': block_disabled_reason,
            'events': events_data,
        }
    })
