import csv
import html
import time
import urllib.parse
from datetime import timedelta
from django.core.cache import cache
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import F, Q
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.utils import timezone
from django.http import JsonResponse, HttpResponse
from django.views.decorators.csrf import csrf_exempt
from apps.core.permissions import mithril_permission_required, mithril_any_permission_required
from .models import BanCandidate, ActiveBan, IpReputation, NodeBanSync
from apps.nodes.models import ProxyNode
from apps.detection.models import SecurityEvent, SecurityRule, TrafficLog
from apps.detection.engine import (
    is_cloudflare_ip,
    extract_log_ip_meta,
    is_private_local_ip,
    is_own_infrastructure_ip,
    is_own_public_wan_ip,
    get_ip_block_protection,
    get_own_public_wan_ips,
    get_own_internal_infra_ips,
    resolve_geoip,
    sync_unbanned_threats_to_candidates,
    invalidate_reputation_cache,
)
from apps.reports.models import AuditTrail, DailyTopAttackerFact, SecurityDecisionFeedback
from apps.reports.warehouse import record_security_decision_feedback
from apps.notifications.services import (
    send_telegram_alert,
    sync_candidate_telegram_messages,
    build_revoke_keyboard,
)

def _build_request_dict(log_obj=None, fallback_details=None, client_ip='', node_name='Direct', created_at_str=''):
    """
    Construye un diccionario forense completo de una petición HTTP (con reconstrucción Raw HTTP)
    a partir de un objeto TrafficLog o de los detalles guardados en SecurityEvent.
    """
    if log_obj:
        method = log_obj.http_method or 'GET'
        uri = log_obj.uri or '/'
        query = log_obj.query_params or ''
        status_code = log_obj.status_code
        bytes_sent = log_obj.bytes_sent
        latency_ms = log_obj.latency_ms
        user_agent = log_obj.user_agent or ''
        referer = log_obj.referer or ''
        country_code = log_obj.country_code or ''
        country_name = log_obj.country_name or ''
        city = log_obj.city or ''
        headers = log_obj.raw_headers if isinstance(log_obj.raw_headers, dict) else {}
        node_str = log_obj.node.name if log_obj.node else node_name
        ts_str = timezone.localtime(log_obj.created_at).strftime('%Y-%m-%d %H:%M:%S')
        ip_str = log_obj.client_ip
        req_id = log_obj.id
    else:
        d = fallback_details or {}
        method = d.get('http_method', 'GET')
        uri = d.get('uri', '/')
        query = d.get('query_params', d.get('query', ''))
        status_code = d.get('status_code', 200)
        bytes_sent = d.get('bytes_sent', 0)
        latency_ms = d.get('latency_ms', 0.0)
        user_agent = d.get('user_agent', d.get('agent', ''))
        referer = d.get('referer', '')
        country_code = d.get('country_code', '')
        country_name = d.get('country_name', '')
        city = d.get('city', '')
        headers = d.get('headers', {}) if isinstance(d.get('headers'), dict) else {}
        node_str = d.get('node', node_name)
        ts_str = created_at_str
        ip_str = client_ip
        req_id = d.get('log_id', 0)

    full_path = f"{uri}?{query}" if query else uri
    try:
        decoded_once = urllib.parse.unquote_plus(full_path)
        decoded_path = urllib.parse.unquote_plus(decoded_once)
    except Exception:
        decoded_path = full_path

    # Extraer host si URI tiene formato [host]/path
    host_header = headers.get('Host') or headers.get('host') or ''
    request_target = full_path
    if full_path.startswith('[') and ']' in full_path:
        end_bracket = full_path.find(']')
        if not host_header:
            host_header = full_path[1:end_bracket]
        request_target = full_path[end_bracket + 1:] or '/'

    raw_lines = [f"{method} {request_target} HTTP/1.1"]
    if host_header:
        raw_lines.append(f"Host: {host_header}")
    raw_lines.append(f"X-Real-IP: {ip_str}")
    ip_meta = extract_log_ip_meta(ip_str, headers)
    if ip_meta['cloudflare_ip']:
        raw_lines.append(f"X-Cloudflare-Edge-IP: {ip_meta['cloudflare_ip']}")
    if ip_meta['real_client_ip']:
        raw_lines.append(f"CF-Connecting-IP: {ip_meta['real_client_ip']}")
    if user_agent:
        raw_lines.append(f"User-Agent: {user_agent}")
    if referer and referer != '-':
        raw_lines.append(f"Referer: {referer}")
    for hk, hv in headers.items():
        if hk.lower() not in ('host', 'user-agent', 'referer', 'x-real-ip') and hv:
            raw_lines.append(f"{hk}: {hv}")

    raw_lines.append("")
    raw_lines.append(f"# --- RESPUESTA NGINX ({node_str}) ---")
    raw_lines.append(f"HTTP/1.1 {status_code} | Bytes: {bytes_sent} | Latencia: {latency_ms} ms")
    if decoded_path != full_path:
        raw_lines.append(f"# --- PAYLOAD DECODIFICADO (ANTI-EVASIÓN) ---")
        raw_lines.append(decoded_path)

    cf_country_hdr = ip_meta.get('cf_country', '')
    if cf_country_hdr or not country_code or country_code in ('FR', 'JP', 'RU', 'CN', 'DE', 'GB', 'ES', 'NL', 'US'):
        re_geo = resolve_geoip(ip_meta['real_client_ip'] or ip_str, cf_country=cf_country_hdr, allow_network=False)
        if cf_country_hdr or is_own_public_wan_ip(ip_meta['real_client_ip'] or ip_str) or is_private_local_ip(ip_meta['real_client_ip'] or ip_str):
            country_code = re_geo['country_code']
            country_name = re_geo['country_name']
            city = re_geo['city']

    return {
        'id': req_id,
        'timestamp': ts_str,
        'client_ip': ip_str,
        'is_cloudflare': ip_meta['is_cloudflare'],
        'cloudflare_ip': ip_meta['cloudflare_ip'],
        'real_client_ip': ip_meta['real_client_ip'],
        'is_local_ip': ip_meta.get('is_local_ip', False),
        'is_own_public_ip': ip_meta.get('is_own_public_ip', False),
        'is_direct_public_ip': ip_meta.get('is_direct_public_ip', False),
        'cf_ray': ip_meta.get('cf_ray', ''),
        'cf_country': cf_country_hdr,
        'node': node_str,
        'http_method': method,
        'host': host_header or node_str,
        'uri': uri,
        'query_params': query,
        'full_path': full_path,
        'decoded_path': decoded_path,
        'status_code': status_code,
        'bytes_sent': bytes_sent,
        'latency_ms': latency_ms,
        'user_agent': user_agent or '(Sin User-Agent)',
        'referer': referer or '-',
        'country_code': country_code,
        'country_name': country_name or country_code or 'Desconocido',
        'city': city or '-',
        'headers': headers,
        'raw_http': "\n".join(raw_lines),
    }

def _resolve_candidate_cf_info(c):
    ev = c.trigger_event
    ev_details = ev.details if (ev and isinstance(ev.details, dict)) else {}
    meta = extract_log_ip_meta(c.client_ip, ev_details)
    if meta['is_cloudflare'] and not meta['real_client_ip']:
        recent_logs = TrafficLog.objects.filter(client_ip=c.client_ip).exclude(raw_headers={}).order_by('-created_at')[:15]
        for rl in recent_logs:
            sub = extract_log_ip_meta(rl.client_ip, rl.raw_headers)
            if sub['real_client_ip']:
                meta['real_client_ip'] = sub['real_client_ip']
                if not meta['cf_ray'] and sub.get('cf_ray'):
                    meta['cf_ray'] = sub['cf_ray']
                break
    c.is_cloudflare = meta['is_cloudflare']
    c.cloudflare_ip = meta['cloudflare_ip']
    c.real_client_ip = meta['real_client_ip']
    eff_ip = c.real_client_ip or c.client_ip
    c.is_local_ip = meta.get('is_local_ip', False) or is_private_local_ip(eff_ip)
    c.is_own_public_ip = meta.get('is_own_public_ip', False) or is_own_public_wan_ip(eff_ip)
    c.is_direct_public_ip = meta.get('is_direct_public_ip', (not c.is_cloudflare and not c.is_local_ip and not c.is_own_public_ip))
    c.cf_ray = meta.get('cf_ray', '')
    block_prot = get_ip_block_protection(eff_ip)
    c.block_disabled = bool(block_prot['protected'])
    c.block_disabled_category = block_prot['category']
    c.block_disabled_label = block_prot['short_label']
    c.block_disabled_reason = block_prot['reason']
    meta['is_local_ip'] = c.is_local_ip
    meta['is_own_public_ip'] = c.is_own_public_ip
    meta['block_disabled'] = c.block_disabled
    meta['block_disabled_category'] = c.block_disabled_category
    meta['block_disabled_label'] = c.block_disabled_label
    meta['block_disabled_reason'] = c.block_disabled_reason
    return meta

def _csv_safe(val):
    """Neutraliza fórmulas de hoja de cálculo (CSV Injection) al exportar campos de texto."""
    s = str(val if val is not None else '')
    if s and s[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + s
    return s


@mithril_permission_required('can_view_threats')
def candidates_list_view(request):
    sync_unbanned_threats_to_candidates(force=True)
    candidates = list(BanCandidate.objects.filter(status='PENDING').select_related('trigger_event', 'trigger_event__rule', 'trigger_event__node'))
    for c in candidates:
        _resolve_candidate_cf_info(c)
    dismissed_count = BanCandidate.objects.filter(status='DISMISSED').count()
    return render(request, 'mitigation/candidates.html', {
        'candidates': candidates,
        'dismissed_count': dismissed_count,
    })


@mithril_permission_required('can_view_threats')
def dismissed_candidates_list_view(request):
    """
    Historial completo y auditable de todos los candidatos descartados (falsos positivos / tráfico legítimo),
    cruzado con los snapshots permanentes de SecurityDecisionFeedback (sobreviven a la purga nocturna).
    Soporta búsqueda por IP, filtro por regla, canal (Web/Telegram), operador/texto y exportación CSV segura.
    """
    ip_q = request.GET.get('ip', '').strip()
    rule_q = request.GET.get('rule', '').strip()
    source_q = request.GET.get('source', '').strip().upper()
    text_q = request.GET.get('q', '').strip()

    qs = (
        BanCandidate.objects.filter(status='DISMISSED')
        .select_related('trigger_event', 'trigger_event__rule', 'trigger_event__node', 'reviewed_by')
        .order_by(F('reviewed_at').desc(nulls_last=True), '-created_at')
    )

    if ip_q:
        qs = qs.filter(client_ip__icontains=ip_q)
    if rule_q:
        qs = qs.filter(
            Q(trigger_event__rule__code=rule_q)
            | Q(feedback_records__rule_dim__code=rule_q)
        ).distinct()
    if source_q in ('WEB_UI', 'TELEGRAM_BOT'):
        if source_q == 'TELEGRAM_BOT':
            qs = qs.filter(feedback_records__decision_source='TELEGRAM_BOT').distinct()
        else:
            qs = qs.filter(
                Q(feedback_records__decision_source='WEB_UI')
                | (Q(feedback_records__isnull=True) & Q(reviewed_by__isnull=False))
            ).distinct()
    if text_q:
        qs = qs.filter(
            Q(client_ip__icontains=text_q)
            | Q(suggested_reason__icontains=text_q)
            | Q(reviewed_by__username__icontains=text_q)
            | Q(trigger_event__matched_payload__icontains=text_q)
            | Q(feedback_records__reviewer_label__icontains=text_q)
            | Q(feedback_records__operator_note__icontains=text_q)
            | Q(feedback_records__uri_path__icontains=text_q)
        ).distinct()

    def _enrich_dismissed_batch(items):
        cand_ids = [c.id for c in items]
        lookup_ips = set()
        for c in items:
            _resolve_candidate_cf_info(c)
            if c.client_ip:
                lookup_ips.add(c.client_ip)
            if c.real_client_ip:
                lookup_ips.add(c.real_client_ip)

        fb_by_cand = {}
        if cand_ids:
            for fb in (
                SecurityDecisionFeedback.objects.filter(
                    candidate_id__in=cand_ids,
                    decision_label='FALSE_POSITIVE',
                )
                .select_related('rule_dim', 'proxy', 'country', 'reviewer_user')
                .order_by('-created_at')
            ):
                if fb.candidate_id not in fb_by_cand:
                    fb_by_cand[fb.candidate_id] = fb

        active_ban_ips = set(
            ActiveBan.objects.filter(is_active=True, client_ip__in=list(lookup_ips)).values_list('client_ip', flat=True)
        ) if lookup_ips else set()

        for c in items:
            fb = fb_by_cand.get(c.id)
            c.feedback = fb
            c.is_currently_banned = (c.client_ip in active_ban_ips) or bool(c.real_client_ip and c.real_client_ip in active_ban_ips)

            ev = c.trigger_event
            ev_details = ev.details if (ev and isinstance(ev.details, dict)) else {}

            if fb and fb.reviewer_label:
                c.reviewer_display = fb.reviewer_label
            elif c.reviewed_by:
                c.reviewer_display = c.reviewed_by.username
            else:
                c.reviewer_display = 'Sistema'

            if fb and fb.decision_source == 'TELEGRAM_BOT':
                c.decision_source = 'TELEGRAM_BOT'
                c.decision_source_label = '✈️ Telegram'
            elif fb and fb.decision_source == 'WEB_UI':
                c.decision_source = 'WEB_UI'
                c.decision_source_label = '🌐 Panel Web'
            elif c.reviewed_by_id:
                c.decision_source = 'WEB_UI'
                c.decision_source_label = '🌐 Panel Web'
            else:
                c.decision_source = 'SYSTEM'
                c.decision_source_label = '⚙️ Sistema'

            c.display_rule_code = (
                ev.rule.code if (ev and ev.rule)
                else (fb.rule_dim.code if (fb and fb.rule_dim) else 'HEURÍSTICA')
            )
            c.display_rule_name = (
                ev.rule.name if (ev and ev.rule)
                else (fb.rule_dim.name if (fb and fb.rule_dim) else 'Heurística Global')
            )
            c.display_payload = (
                (ev.matched_payload if ev else '')
                or (fb.matched_payload if fb else '')
                or ''
            )
            c.display_uri = (
                ev_details.get('uri')
                or (f"[{fb.host_header}] {fb.uri_path}" if (fb and fb.host_header and not str(fb.uri_path or '').startswith('[')) else (fb.uri_path if fb else ''))
                or ''
            )
            c.display_method = ev_details.get('http_method') or (fb.http_method if fb else '')
            c.display_status = ev_details.get('status_code') if ev_details.get('status_code') is not None else (fb.status_code if (fb and fb.status_code) else None)
            c.display_node = (
                ev.node.name if (ev and ev.node)
                else (ev_details.get('node') or (fb.proxy.name if (fb and fb.proxy) else ''))
            )
            c.display_country = (
                ev_details.get('country_name')
                or (fb.country.name if (fb and fb.country) else '')
                or ('Red Interna (LAN)' if c.is_local_ip else '')
            )
            c.operator_note = (fb.operator_note if fb else '') or ''
        return items

    if request.GET.get('export', '').strip().lower() == 'csv':
        export_items = _enrich_dismissed_batch(list(qs[:5000]))
        resp = HttpResponse(content_type='text/csv; charset=utf-8')
        resp['Content-Disposition'] = f'attachment; filename="mithril_descartados_{timezone.localtime().strftime("%Y%m%d_%H%M")}.csv"'
        resp.write('\ufeff')
        writer = csv.writer(resp)
        writer.writerow([
            'ID', 'IP Cliente', 'Tipo Origen', 'País', 'Proxy', 'Score',
            'Regla', 'Nombre Regla', 'Método', 'URI', 'HTTP Status',
            'Payload / Evidencia', 'Motivo Sugerido', 'Descartado Por',
            'Canal', 'Nota Operador', 'Fecha Detección', 'Fecha Descarte',
        ])
        for c in export_items:
            origin_lbl = 'LAN' if c.is_local_ip else ('Cloudflare' if c.is_cloudflare else 'Directo')
            writer.writerow([
                c.id,
                _csv_safe(c.client_ip),
                origin_lbl,
                _csv_safe(c.display_country),
                _csv_safe(c.display_node),
                c.accumulated_score,
                _csv_safe(c.display_rule_code),
                _csv_safe(c.display_rule_name),
                _csv_safe(c.display_method),
                _csv_safe(c.display_uri),
                c.display_status if c.display_status is not None else '',
                _csv_safe(c.display_payload),
                _csv_safe(c.suggested_reason),
                _csv_safe(c.reviewer_display),
                _csv_safe(c.decision_source),
                _csv_safe(c.operator_note),
                timezone.localtime(c.created_at).strftime('%Y-%m-%d %H:%M:%S') if c.created_at else '',
                timezone.localtime(c.reviewed_at).strftime('%Y-%m-%d %H:%M:%S') if c.reviewed_at else '',
            ])
        return resp

    paginator = Paginator(qs, 25)
    page_obj = paginator.get_page(request.GET.get('page', 1))
    page_items = _enrich_dismissed_batch(list(page_obj.object_list))

    total_dismissed = BanCandidate.objects.filter(status='DISMISSED').count()
    unique_ips_dismissed = BanCandidate.objects.filter(status='DISMISSED').values('client_ip').distinct().count()
    telegram_dismissed_count = SecurityDecisionFeedback.objects.filter(
        decision_label='FALSE_POSITIVE', decision_source='TELEGRAM_BOT'
    ).count()
    web_dismissed_count = SecurityDecisionFeedback.objects.filter(
        decision_label='FALSE_POSITIVE', decision_source='WEB_UI'
    ).count()
    snapshots_count = SecurityDecisionFeedback.objects.filter(decision_label='FALSE_POSITIVE').count()
    available_rules = list(SecurityRule.objects.all().order_by('code').values('code', 'name'))

    return render(request, 'mitigation/dismissed.html', {
        'candidates': page_items,
        'page_obj': page_obj,
        'filtered_total': paginator.count,
        'total_dismissed': total_dismissed,
        'unique_ips_dismissed': unique_ips_dismissed,
        'telegram_dismissed_count': telegram_dismissed_count,
        'web_dismissed_count': web_dismissed_count,
        'snapshots_count': snapshots_count,
        'available_rules': available_rules,
        'filter_ip': ip_q,
        'filter_rule': rule_q,
        'filter_source': source_q,
        'filter_q': text_q,
    })

@mithril_any_permission_required(('can_view_threats', 'can_view_dashboard'), force_json=True)
def candidate_inspect_api_view(request, candidate_id):
    """
    Devuelve toda la evidencia forense de un Candidato a Bloqueo:
    - Qué intentó hacer (regla detonada, payload exacto, categoría)
    - Todos los campos de la petición HTTP que disparó la alerta + reconstrucción Raw HTTP
    - Historial de eventos de seguridad disparados por esta IP
    - Últimas 30 peticiones HTTP realizadas por esta IP
    """
    candidate = get_object_or_404(
        BanCandidate.objects.select_related('trigger_event', 'trigger_event__rule', 'trigger_event__node'),
        id=candidate_id
    )
    ip_str = candidate.client_ip
    reputation = IpReputation.objects.filter(client_ip=ip_str).first()

    events_qs = SecurityEvent.objects.filter(client_ip=ip_str).select_related('rule', 'node').order_by('-created_at')[:20]
    logs_qs = TrafficLog.objects.filter(client_ip=ip_str).select_related('node').order_by('-created_at')[:30]

    trigger_ev = candidate.trigger_event or (events_qs[0] if events_qs else None)

    # Buscar el TrafficLog exacto que disparó el evento o el más reciente de esa IP
    primary_log = None
    if trigger_ev and isinstance(trigger_ev.details, dict) and trigger_ev.details.get('log_id'):
        primary_log = TrafficLog.objects.filter(id=trigger_ev.details.get('log_id')).select_related('node').first()
    if not primary_log and logs_qs:
        primary_log = logs_qs[0]

    # Respaldo forense permanente desde SecurityDecisionFeedback si TrafficLog ya fue purgado
    fallback_details = dict(trigger_ev.details) if (trigger_ev and isinstance(trigger_ev.details, dict)) else {}
    fb_snap = (
        SecurityDecisionFeedback.objects.filter(candidate=candidate)
        .select_related('proxy', 'country', 'rule_dim')
        .order_by('-created_at')
        .first()
    )
    if fb_snap and not primary_log:
        fallback_details.setdefault('http_method', fb_snap.http_method or 'GET')
        fallback_details.setdefault('uri', fb_snap.uri_path or '/')
        fallback_details.setdefault('query_params', fb_snap.query_params or '')
        fallback_details.setdefault('status_code', fb_snap.status_code or 200)
        fallback_details.setdefault('bytes_sent', fb_snap.bytes_sent or 0)
        fallback_details.setdefault('latency_ms', fb_snap.latency_ms or 0.0)
        fallback_details.setdefault('user_agent', fb_snap.user_agent or '')
        fallback_details.setdefault('referer', fb_snap.referer or '')
        fallback_details.setdefault('headers', fb_snap.request_headers_snapshot or {})
        if fb_snap.host_header:
            fallback_details.setdefault('host', fb_snap.host_header)
        if fb_snap.country:
            fallback_details.setdefault('country_code', fb_snap.country.iso_code)
            fallback_details.setdefault('country_name', fb_snap.country.name)

    primary_request = _build_request_dict(
        log_obj=primary_log,
        fallback_details=fallback_details,
        client_ip=ip_str,
        node_name=(
            trigger_ev.node.name if (trigger_ev and trigger_ev.node)
            else (fb_snap.proxy.name if (fb_snap and fb_snap.proxy) else 'Direct')
        ),
        created_at_str=(
            timezone.localtime(trigger_ev.created_at).strftime('%Y-%m-%d %H:%M:%S')
            if trigger_ev
            else timezone.localtime(candidate.created_at).strftime('%Y-%m-%d %H:%M:%S')
        ),
    )

    trigger_summary = {
        'rule_code': trigger_ev.rule.code if (trigger_ev and trigger_ev.rule) else 'HEURÍSTICA',
        'rule_name': trigger_ev.rule.name if (trigger_ev and trigger_ev.rule) else 'Detección Heurística / Acumulación de Riesgo',
        'rule_description': trigger_ev.rule.description if (trigger_ev and trigger_ev.rule) else candidate.suggested_reason,
        'rule_category': trigger_ev.rule.get_category_display() if (trigger_ev and trigger_ev.rule) else 'Anomalía de Tráfico',
        'severity': trigger_ev.severity if trigger_ev else 'HIGH',
        'matched_payload': trigger_ev.matched_payload if trigger_ev else candidate.suggested_reason,
        'timestamp': timezone.localtime(trigger_ev.created_at).strftime('%Y-%m-%d %H:%M:%S') if trigger_ev else timezone.localtime(candidate.created_at).strftime('%Y-%m-%d %H:%M:%S'),
    }

    events_list = []
    for ev in events_qs:
        ev_details = ev.details if isinstance(ev.details, dict) else {}
        events_list.append({
            'id': ev.id,
            'timestamp': timezone.localtime(ev.created_at).strftime('%Y-%m-%d %H:%M:%S'),
            'rule_code': ev.rule.code if ev.rule else 'HEURISTIC',
            'rule_name': ev.rule.name if ev.rule else 'Heurística',
            'severity': ev.severity,
            'matched_payload': ev.matched_payload,
            'uri': ev_details.get('uri', primary_request['uri']),
            'query_params': ev_details.get('query_params', ev_details.get('query', '')),
            'http_method': ev_details.get('http_method', 'GET'),
            'status_code': ev_details.get('status_code', '-'),
            'user_agent': ev_details.get('user_agent', ev_details.get('agent', '')),
            'node': ev.node.name if ev.node else ev_details.get('node', 'Direct'),
        })

    recent_requests = [_build_request_dict(log_obj=l) for l in logs_qs]
    if not recent_requests:
        recent_requests = [primary_request]

    cand_cf = _resolve_candidate_cf_info(candidate)
    if not cand_cf['real_client_ip']:
        for req_item in recent_requests:
            if req_item.get('real_client_ip'):
                cand_cf['real_client_ip'] = req_item['real_client_ip']
                break

    eff_target_ip = cand_cf['real_client_ip'] or ip_str
    block_prot = get_ip_block_protection(eff_target_ip)
    is_whitelisted = bool(reputation and reputation.status == 'WHITELISTED')
    block_disabled = bool(block_prot['protected'] or is_whitelisted)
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

    return JsonResponse({
        'status': 'ok',
        'candidate': {
            'id': candidate.id,
            'client_ip': ip_str,
            'is_cloudflare': cand_cf['is_cloudflare'],
            'cloudflare_ip': cand_cf['cloudflare_ip'],
            'real_client_ip': cand_cf['real_client_ip'],
            'is_local_ip': is_private_local_ip(eff_target_ip),
            'is_own_public_ip': is_own_public_wan_ip(eff_target_ip),
            'block_disabled': block_disabled,
            'block_disabled_category': block_prot['category'] if block_prot['protected'] else ('WHITELISTED' if is_whitelisted else ''),
            'block_disabled_label': block_disabled_label,
            'block_disabled_reason': block_disabled_reason,
            'cf_ray': cand_cf.get('cf_ray') or primary_request.get('cf_ray', ''),
            'accumulated_score': candidate.accumulated_score,
            'suggested_reason': candidate.suggested_reason,
            'status': candidate.status,
            'created_at': timezone.localtime(candidate.created_at).strftime('%Y-%m-%d %H:%M:%S'),
            'total_violations': reputation.total_violations if reputation else len(events_list),
            'country_code': (reputation.country_code if reputation and reputation.country_code else primary_request['country_code']),
            'country_name': primary_request['country_name'],
            'city': primary_request['city'],
        },
        'trigger': trigger_summary,
        'primary_request': primary_request,
        'security_events': events_list,
        'recent_requests': recent_requests,
    })

@mithril_permission_required('can_block_ips')
def approve_candidate_view(request, candidate_id):
    if request.method != 'POST':
        return redirect('mitigation:candidates')

    candidate = get_object_or_404(BanCandidate, id=candidate_id)
    custom_target_ip = request.POST.get('target_ip', '').strip()
    ip_str = custom_target_ip if custom_target_ip else candidate.client_ip

    # REGLA CRÍTICA DE SEGURIDAD 1: Resolver IP real detrás de Cloudflare (nunca bloquear Edge CF)
    if is_cloudflare_ip(ip_str):
        cand_meta = _resolve_candidate_cf_info(candidate)
        real_ip = cand_meta.get('real_client_ip')
        if real_ip and not is_cloudflare_ip(real_ip):
            ip_str = real_ip

    # REGLA CRÍTICA DE SEGURIDAD 2: Inmunidad total para Cloudflare, Redes Locales/VPN e Infraestructura Propia
    block_prot = get_ip_block_protection(ip_str)
    if block_prot['protected']:
        msg = block_prot['reason']
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return JsonResponse({'status': 'error', 'message': msg}, status=400)
        messages.error(request, msg)
        referer = request.META.get('HTTP_REFERER')
        return redirect(referer) if referer else redirect('mitigation:candidates')

    if IpReputation.objects.filter(client_ip=ip_str, status='WHITELISTED').exists():
        msg = f"La IP {ip_str} está en Lista Blanca (WHITELISTED) y tiene inmunidad contra bloqueos."
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return JsonResponse({'status': 'error', 'message': msg}, status=400)
        messages.error(request, msg)
        referer = request.META.get('HTTP_REFERER')
        return redirect(referer) if referer else redirect('mitigation:candidates')

    duration_hours = int(request.POST.get('duration_hours', 24))

    expires_at = timezone.now() + timedelta(hours=duration_hours) if duration_hours > 0 else None

    # 1. Crear o reactivar ActiveBan
    ban, created = ActiveBan.objects.update_or_create(
        client_ip=ip_str,
        defaults={
            'reason': candidate.suggested_reason,
            'approved_by': request.user,
            'banned_at': timezone.now(),
            'expires_at': expires_at,
            'is_active': True,
            'revoked_at': None,
            'revoked_by': None,
        }
    )

    # 2. Actualizar Candidato
    candidate.status = 'APPROVED'
    candidate.reviewed_by = request.user
    candidate.reviewed_at = timezone.now()
    candidate.save(update_fields=['status', 'reviewed_by', 'reviewed_at'])

    # 3. Actualizar Reputación de la IP
    IpReputation.objects.filter(client_ip=ip_str).update(status='BANNED')
    invalidate_reputation_cache(ip_str)

    # 4. Crear registros de sincronización para cada proxy activo
    active_nodes = ProxyNode.objects.all()
    for node in active_nodes:
        NodeBanSync.objects.update_or_create(
            ban=ban,
            node=node,
            defaults={'is_synced': False}
        )

    # 5. Registrar en auditoría y dataset supervisado de aprendizaje (TRUE_POSITIVE)
    AuditTrail.objects.create(
        user=request.user,
        action='APPROVE_BAN',
        target=f"IP: {ip_str}",
        details={
            'candidate_id': candidate.id,
            'duration_hours': duration_hours,
            'reason': candidate.suggested_reason
        },
        ip_address=request.META.get('REMOTE_ADDR')
    )
    record_security_decision_feedback(
        decision_label='TRUE_POSITIVE',
        client_ip=ip_str,
        decision_source='WEB_UI',
        candidate=candidate,
        security_event=candidate.trigger_event,
        reviewer_user=request.user,
        reviewer_label=request.user.username,
        operator_note=candidate.suggested_reason,
        ban_duration_hours=duration_hours,
    )

    # 6. Notificar a Telegram y sincronizar botones del candidato en todos los chats (sin duplicar mensajes)
    dur_lbl = 'Permanente' if not expires_at else f'{duration_hours} horas'
    from apps.notifications.models import TelegramCandidateMessage
    had_candidate_msg = TelegramCandidateMessage.objects.filter(candidate_id=candidate.id).exists()
    if had_candidate_msg:
        sync_candidate_telegram_messages(
            candidate.id,
            f"✅ <b>BLOQUEADO ({html.escape(dur_lbl)})</b> desde Panel Web por <b>{html.escape(request.user.username)}</b>",
            reply_markup=build_revoke_keyboard(ban.id),
        )
    else:
        send_telegram_alert(
            title="🛑 Bloqueo de IP Aprobado por Operador",
            message=(
                f"IP: {ip_str}\n"
                f"Operador: {request.user.username}\n"
                f"Duración: {dur_lbl}\n"
                f"Motivo: {candidate.suggested_reason}\n"
                f"Distribuyendo orden de bloqueo a {active_nodes.count()} proxies Nginx..."
            ),
            severity='HIGH',
            event_type='ban_action',
        )

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return JsonResponse({'status': 'ok', 'action': 'approved', 'client_ip': ip_str})

    messages.success(request, f"IP {ip_str} bloqueada exitosamente. Se ha ordenado el bloqueo a todos los proxies.")
    referer = request.META.get('HTTP_REFERER')
    return redirect(referer) if referer else redirect('mitigation:candidates')

@mithril_permission_required('can_block_ips')
def dismiss_candidate_view(request, candidate_id):
    if request.method != 'POST':
        return redirect('mitigation:candidates')

    candidate = get_object_or_404(BanCandidate, id=candidate_id)
    candidate.status = 'DISMISSED'
    candidate.reviewed_by = request.user
    candidate.reviewed_at = timezone.now()
    candidate.save(update_fields=['status', 'reviewed_by', 'reviewed_at'])

    # Bajar puntaje de riesgo para no alertar de inmediato
    IpReputation.objects.filter(client_ip=candidate.client_ip).update(current_risk_score=20, status='MONITORED')
    invalidate_reputation_cache(candidate.client_ip)

    AuditTrail.objects.create(
        user=request.user,
        action='DISMISS_CANDIDATE',
        target=f"IP: {candidate.client_ip}",
        details={'candidate_id': candidate.id},
        ip_address=request.META.get('REMOTE_ADDR')
    )
    record_security_decision_feedback(
        decision_label='FALSE_POSITIVE',
        client_ip=candidate.client_ip,
        decision_source='WEB_UI',
        candidate=candidate,
        security_event=candidate.trigger_event,
        reviewer_user=request.user,
        reviewer_label=request.user.username,
        operator_note=request.POST.get('dismiss_reason', '').strip() or f"Descartado como tráfico legítimo / falso positivo ({candidate.suggested_reason})",
    )
    sync_candidate_telegram_messages(
        candidate.id,
        f"🗑️ <b>DESCARTADO</b> desde Panel Web por <b>{html.escape(request.user.username)}</b>",
        reply_markup={'inline_keyboard': []},
    )

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return JsonResponse({'status': 'ok', 'action': 'dismissed', 'client_ip': candidate.client_ip})

    messages.info(request, f"Candidato {candidate.client_ip} descartado.")
    referer = request.META.get('HTTP_REFERER')
    return redirect(referer) if referer else redirect('mitigation:candidates')

@mithril_permission_required('can_block_ips')
def manual_ban_ip_view(request):
    """
    Permite al operador bloquear directamente cualquier IP atacante desde el modal de
    inspección del Live Feed o desde el Mapa Táctico 2D, aplicando las mismas reglas de
    inmunidad para Cloudflare y la propia infraestructura.
    """
    if request.method != 'POST':
        return redirect('mitigation:active_bans')

    ip_str = (request.POST.get('client_ip') or request.POST.get('target_ip') or '').strip()
    log_id = request.POST.get('log_id', '').strip()
    reason = (request.POST.get('reason') or '').strip()

    if log_id and log_id.isdigit():
        log_obj = TrafficLog.objects.filter(id=int(log_id)).first()
        if log_obj:
            meta = extract_log_ip_meta(log_obj.client_ip, log_obj.raw_headers)
            real_ip = meta.get('real_client_ip') or (log_obj.client_ip if not is_cloudflare_ip(log_obj.client_ip) else '')
            if real_ip:
                ip_str = real_ip
            if not reason:
                reason = f"Bloqueo directo por operador desde inspección de petición #{log_obj.id} ({log_obj.http_method} {log_obj.uri} -> HTTP {log_obj.status_code})."

    block_prot = get_ip_block_protection(ip_str)
    if block_prot['protected']:
        msg = block_prot['reason']
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return JsonResponse({'status': 'error', 'message': msg}, status=400)
        messages.error(request, msg)
        return redirect(request.META.get('HTTP_REFERER') or 'mitigation:active_bans')

    if IpReputation.objects.filter(client_ip=ip_str, status='WHITELISTED').exists():
        msg = f"La IP {ip_str} está en Lista Blanca (WHITELISTED) y tiene inmunidad contra bloqueos."
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return JsonResponse({'status': 'error', 'message': msg}, status=400)
        messages.error(request, msg)
        return redirect(request.META.get('HTTP_REFERER') or 'mitigation:active_bans')

    try:
        duration_hours = int(request.POST.get('duration_hours', 24))
    except ValueError:
        duration_hours = 24
    expires_at = timezone.now() + timedelta(hours=duration_hours) if duration_hours > 0 else None

    if not reason:
        reason = f"Bloqueo táctico manual ejecutado por operador ({request.user.username})."

    ban, _ = ActiveBan.objects.update_or_create(
        client_ip=ip_str,
        defaults={
            'reason': reason,
            'approved_by': request.user,
            'banned_at': timezone.now(),
            'expires_at': expires_at,
            'is_active': True,
            'revoked_at': None,
            'revoked_by': None,
        }
    )

    BanCandidate.objects.filter(client_ip=ip_str, status='PENDING').update(
        status='APPROVED',
        reviewed_by=request.user,
        reviewed_at=timezone.now(),
    )
    IpReputation.objects.update_or_create(
        client_ip=ip_str,
        defaults={'status': 'BANNED', 'current_risk_score': 100}
    )
    invalidate_reputation_cache(ip_str)

    active_nodes = ProxyNode.objects.all()
    for node in active_nodes:
        NodeBanSync.objects.update_or_create(
            ban=ban,
            node=node,
            defaults={'is_synced': False}
        )

    AuditTrail.objects.create(
        user=request.user,
        action='MANUAL_BAN_IP',
        target=f"IP: {ip_str}",
        details={'duration_hours': duration_hours, 'reason': reason, 'log_id': log_id},
        ip_address=request.META.get('REMOTE_ADDR')
    )
    record_security_decision_feedback(
        decision_label='TRUE_POSITIVE',
        client_ip=ip_str,
        decision_source='MANUAL_BAN',
        log_obj=TrafficLog.objects.filter(id=int(log_id)).first() if (log_id and log_id.isdigit()) else None,
        reviewer_user=request.user,
        reviewer_label=request.user.username,
        operator_note=reason,
        ban_duration_hours=duration_hours,
    )

    send_telegram_alert(
        title="🛑 Bloqueo Directo de IP Ejecutado",
        message=(
            f"IP: {ip_str}\n"
            f"Operador: {request.user.username}\n"
            f"Duración: {'Permanente' if not expires_at else f'{duration_hours} horas'}\n"
            f"Motivo: {reason}\n"
            f"Sincronizando bloqueo en {active_nodes.count()} proxies Nginx..."
        ),
        severity='HIGH',
        event_type='ban_action',
    )

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return JsonResponse({'status': 'ok', 'action': 'banned', 'client_ip': ip_str})

    messages.success(request, f"IP {ip_str} bloqueada exitosamente en todos los proxies.")
    referer = request.META.get('HTTP_REFERER')
    return redirect(referer) if referer else redirect('mitigation:active_bans')

_EMERGENCY_FLUSH_CACHE_KEY = 'mithril:emergency_flush_state:v1'
_NODE_BAN_SYNC_CACHE_PREFIX = 'mithril:node_ban_sync_state:v1:'


def _build_proxy_flush_status():
    """
    Construye el estado en vivo de la última orden de liberación masiva y la sincronización
    confirmada por cada servidor proxy registrado (sin migraciones de BD).
    """
    try:
        flush_state = cache.get(_EMERGENCY_FLUSH_CACHE_KEY)
    except Exception:
        flush_state = None

    if not flush_state:
        cutoff = timezone.now() - timedelta(hours=24)
        last_audit = (
            AuditTrail.objects.filter(action='REVOKE_ALL_BANS', created_at__gte=cutoff)
            .select_related('user')
            .order_by('-created_at')
            .first()
        )
        if last_audit:
            det = last_audit.details if isinstance(last_audit.details, dict) else {}
            flush_state = {
                'requested_epoch': float(det.get('flush_epoch') or last_audit.created_at.timestamp()),
                'requested_at_str': timezone.localtime(last_audit.created_at).strftime('%Y-%m-%d %H:%M:%S'),
                'operator': last_audit.user.username if last_audit.user else 'Operador',
                'reason': str(det.get('reason') or ''),
                'revoked_count': int(det.get('revoked_count') or 0),
                'mode': 'REVOKE_ALL' if int(det.get('revoked_count') or 0) > 0 else 'FORCE_FLUSH',
            }

    req_epoch = float(flush_state.get('requested_epoch', 0.0)) if isinstance(flush_state, dict) else 0.0
    nodes_qs = list(ProxyNode.objects.all().order_by('name'))
    node_rows = []
    all_synced = True
    now_ts = timezone.now()

    for n in nodes_qs:
        try:
            nsync = cache.get(f"{_NODE_BAN_SYNC_CACHE_PREFIX}{n.id}")
        except Exception:
            nsync = None
        nsync = nsync if isinstance(nsync, dict) else {}
        synced_epoch = float(nsync.get('synced_epoch') or 0.0)
        synced_at_str = str(nsync.get('synced_at_str') or '')
        ban_count = nsync.get('ban_count')
        is_online = bool(
            n.status in ('ONLINE', 'DEGRADED')
            and n.last_heartbeat
            and (now_ts - n.last_heartbeat) <= timedelta(minutes=3)
        )
        synced_after_flush = bool(req_epoch > 0.0 and synced_epoch >= req_epoch)
        if req_epoch > 0.0 and not synced_after_flush:
            all_synced = False

        if synced_after_flush and ban_count == 0:
            state_badge = 'CLEAN'
            state_label = '✅ Limpio (0 bloqueos)'
        elif synced_after_flush:
            state_badge = 'SYNCED'
            state_label = f'✅ Sincronizado ({ban_count} activos)'
        elif req_epoch > 0.0:
            state_badge = 'PENDING' if is_online else 'OFFLINE'
            state_label = '⏳ Esperando sync (~15s)' if is_online else '⚠️ Proxy sin heartbeat'
        else:
            state_badge = 'ONLINE' if is_online else 'OFFLINE'
            state_label = '🟢 Conectado' if is_online else '⚪ Sin heartbeat reciente'

        node_rows.append({
            'id': n.id,
            'name': n.name,
            'ip_address': n.ip_address,
            'is_online': is_online,
            'synced_after_flush': synced_after_flush,
            'synced_at': synced_at_str or (timezone.localtime(n.last_heartbeat).strftime('%H:%M:%S') if n.last_heartbeat else '-'),
            'ban_count': ban_count,
            'state_badge': state_badge,
            'state_label': state_label,
        })

    return {
        'flush': flush_state,
        'nodes': node_rows,
        'all_synced': all_synced if (flush_state and node_rows) else False,
        'active_bans_count': ActiveBan.objects.filter(is_active=True).count(),
    }


@mithril_permission_required('can_view_threats')
def active_bans_list_view(request):
    # Expirar automáticamente bloqueos cuyo tiempo haya concluido
    ActiveBan.objects.filter(is_active=True, expires_at__isnull=False, expires_at__lte=timezone.now()).update(is_active=False)
    bans = list(ActiveBan.objects.filter(is_active=True).select_related('approved_by').prefetch_related('sync_records', 'sync_records__node'))
    total_repelled = 0
    for b in bans:
        b.is_cloudflare = is_cloudflare_ip(b.client_ip)
        total_repelled += (b.blocked_attempts or 0)
    flush_status = _build_proxy_flush_status()
    return render(request, 'mitigation/active_bans.html', {
        'bans': bans,
        'total_repelled': total_repelled,
        'flush_status': flush_status,
        'proxy_nodes_count': len(flush_status['nodes']),
    })

@mithril_permission_required('can_view_threats', force_json=True)
def ban_inspect_api_view(request, ban_id):
    """
    Devuelve el dossier forense completo de una IP bloqueada para analizar TODO lo que intentó:
    - Datos del bloqueo activo, motivo, operador y contadores de intentos repelidos por cada proxy
    - Regla/evidencia detonante y captura Raw HTTP interactiva
    - Todos los SecurityEvent históricos de la IP (nunca purgados)
    - Peticiones HTTP en TrafficLog (y reconstrucción desde Archivo Forense si ya hubo purga nocturna)
    - Snapshots permanentes de SecurityDecisionFeedback, actividad histórica diaria (Data Warehouse) y AuditTrail
    """
    ban = get_object_or_404(
        ActiveBan.objects.select_related('approved_by', 'revoked_by').prefetch_related('sync_records', 'sync_records__node'),
        id=ban_id,
    )
    ip_str = ban.client_ip
    reputation = IpReputation.objects.filter(client_ip=ip_str).first()

    # 1. Eventos de seguridad (permanentes, nunca purgados)
    events_base_qs = SecurityEvent.objects.filter(client_ip=ip_str).select_related('rule', 'node').order_by('-created_at')
    total_security_events = events_base_qs.count()
    events_objs = list(events_base_qs[:120])

    # 2. TrafficLog vivo por índice compuesto (client_ip, created_at)
    logs_base_qs = TrafficLog.objects.filter(client_ip=ip_str).select_related('node').order_by('-id')
    total_traffic_logs_live = logs_base_qs.count()
    logs_objs = list(logs_base_qs[:150])
    logs_by_id = {l.id: l for l in logs_objs}

    # Recuperar por PK cualquier TrafficLog referenciado por SecurityEvent que aún exista y no esté en los 150 más recientes
    missing_log_ids = []
    for ev in events_objs:
        if isinstance(ev.details, dict) and ev.details.get('log_id'):
            lid = ev.details.get('log_id')
            if isinstance(lid, int) and lid not in logs_by_id:
                missing_log_ids.append(lid)
    if missing_log_ids:
        for extra_log in TrafficLog.objects.filter(id__in=missing_log_ids[:40]).select_related('node'):
            logs_by_id[extra_log.id] = extra_log

    # 3. Snapshots permanentes de SecurityDecisionFeedback (sobreviven a la purga nocturna)
    feedback_objs = list(
        SecurityDecisionFeedback.objects.filter(client_ip=ip_str)
        .select_related('rule_dim', 'proxy', 'country', 'reviewer_user')
        .order_by('-created_at')[:30]
    )

    # 4. Historial diario consolidado (Data Warehouse)
    hist_days_objs = list(
        DailyTopAttackerFact.objects.filter(client_ip=ip_str)
        .select_related('country')
        .order_by('-calendar_day_id')[:60]
    )
    historical_days = []
    hist_total_reqs = 0
    hist_total_errs = 0
    hist_total_events = 0
    for hd in hist_days_objs:
        hist_total_reqs += int(hd.total_requests or 0)
        hist_total_errs += int(hd.error_requests or 0)
        hist_total_events += int(hd.security_events_count or 0)
        historical_days.append({
            'date': hd.calendar_day_id.isoformat(),
            'total_requests': int(hd.total_requests or 0),
            'error_requests': int(hd.error_requests or 0),
            'security_events_count': int(hd.security_events_count or 0),
            'max_risk_score': int(hd.max_risk_score or 0),
            'was_banned': bool(hd.was_banned),
            'country_code': hd.country_id or '',
            'country_name': hd.country.name if hd.country else '',
        })

    # 5. Historial de candidatos y auditoría de operadores
    candidates_objs = list(
        BanCandidate.objects.filter(client_ip=ip_str)
        .select_related('trigger_event', 'trigger_event__rule', 'reviewed_by')
        .order_by('-created_at')[:20]
    )
    audit_objs = list(
        AuditTrail.objects.filter(target__icontains=ip_str)
        .select_related('user')
        .order_by('-created_at')[:40]
    )

    # Construir lista de peticiones forenses (TrafficLog vivo + reconstrucción desde SecurityEvent / Snapshot si hubo purga)
    all_requests = []
    seen_req_keys = set()

    for l in logs_objs:
        rd = _build_request_dict(log_obj=l)
        rd['source'] = 'LIVE_LOG'
        rd['is_threat_row'] = bool(isinstance(l.raw_headers, dict) and l.raw_headers.get('is_threat'))
        all_requests.append(rd)
        seen_req_keys.add(('log', l.id))

    events_list = []
    for ev in events_objs:
        ev_details = ev.details if isinstance(ev.details, dict) else {}
        ev_ts = timezone.localtime(ev.created_at).strftime('%Y-%m-%d %H:%M:%S')
        matched_log = logs_by_id.get(ev_details.get('log_id'))
        ev_req = _build_request_dict(
            log_obj=matched_log,
            fallback_details=ev_details,
            client_ip=ip_str,
            node_name=ev.node.name if ev.node else ev_details.get('node', 'Direct'),
            created_at_str=ev_ts,
        )
        ev_req['source'] = 'LIVE_LOG' if matched_log else 'SECURITY_EVENT'
        ev_req['is_threat_row'] = True
        events_list.append({
            'id': ev.id,
            'timestamp': ev_ts,
            'rule_code': ev.rule.code if ev.rule else 'HEURISTIC',
            'rule_name': ev.rule.name if ev.rule else 'Detección Heurística',
            'rule_description': ev.rule.description if ev.rule else '',
            'severity': ev.severity,
            'matched_payload': ev.matched_payload,
            'uri': ev_req['uri'],
            'query_params': ev_req['query_params'],
            'full_path': ev_req['full_path'],
            'http_method': ev_req['http_method'],
            'status_code': ev_req['status_code'],
            'user_agent': ev_req['user_agent'],
            'node': ev_req['node'],
            'request_obj': ev_req,
        })
        # Si el log original ya fue purgado o no estaba en los últimos 150, incluir la evidencia del evento en la secuencia HTTP
        ev_key = ('log', matched_log.id) if matched_log else ('ev', ev.id)
        if ev_key not in seen_req_keys:
            seen_req_keys.add(ev_key)
            all_requests.append(ev_req)

    feedback_snapshots = []
    for fb in feedback_objs:
        fb_ts = timezone.localtime(fb.created_at).strftime('%Y-%m-%d %H:%M:%S')
        fb_hdrs = fb.request_headers_snapshot if isinstance(fb.request_headers_snapshot, dict) else {}
        fb_fallback = {
            'http_method': fb.http_method or 'GET',
            'uri': fb.uri_path or '/',
            'query_params': fb.query_params or '',
            'status_code': fb.status_code or 0,
            'bytes_sent': fb.bytes_sent or 0,
            'latency_ms': fb.latency_ms or 0.0,
            'user_agent': fb.user_agent or '',
            'referer': fb.referer or '',
            'country_code': fb.country_id or '',
            'country_name': fb.country.name if fb.country else '',
            'headers': fb_hdrs,
            'node': fb.proxy.name if fb.proxy else 'Direct',
        }
        fb_req = _build_request_dict(
            log_obj=None,
            fallback_details=fb_fallback,
            client_ip=ip_str,
            node_name=fb.proxy.name if fb.proxy else 'Direct',
            created_at_str=fb_ts,
        )
        fb_req['source'] = 'ML_SNAPSHOT'
        fb_req['is_threat_row'] = (fb.decision_label == 'TRUE_POSITIVE')
        feedback_snapshots.append({
            'id': fb.id,
            'timestamp': fb_ts,
            'decision_label': fb.decision_label,
            'decision_source': fb.get_decision_source_display(),
            'reviewer': fb.reviewer_label or (fb.reviewer_user.username if fb.reviewer_user else 'Sistema'),
            'operator_note': fb.operator_note or '',
            'rule_code': fb.rule_dim.code if fb.rule_dim else 'MANUAL',
            'http_method': fb.http_method or 'GET',
            'uri_path': fb.uri_path or '/',
            'query_params': fb.query_params or '',
            'status_code': fb.status_code,
            'matched_payload': fb.matched_payload or '',
            'recent_uris_sample': fb.recent_uris_sample if isinstance(fb.recent_uris_sample, list) else [],
            'request_obj': fb_req,
        })
        if total_traffic_logs_live == 0 and not events_list:
            all_requests.append(fb_req)

    # Ordenar secuencia HTTP por timestamp descendente
    all_requests.sort(key=lambda r: r.get('timestamp') or '', reverse=True)

    # Petición principal (preferir la del evento detonante más reciente; si no hay eventos, el snapshot o log más reciente)
    trigger_ev = events_objs[0] if events_objs else None
    if not trigger_ev and candidates_objs and candidates_objs[0].trigger_event:
        trigger_ev = candidates_objs[0].trigger_event

    if events_list:
        primary_request = events_list[0]['request_obj']
    elif all_requests:
        primary_request = all_requests[0]
    elif feedback_snapshots:
        primary_request = feedback_snapshots[0]['request_obj']
    else:
        geo_fb = resolve_geoip(ip_str, allow_network=False)
        primary_request = _build_request_dict(
            log_obj=None,
            fallback_details={
                'country_code': geo_fb.get('country_code', ''),
                'country_name': geo_fb.get('country_name', ''),
                'city': geo_fb.get('city', ''),
            },
            client_ip=ip_str,
            created_at_str=timezone.localtime(ban.banned_at).strftime('%Y-%m-%d %H:%M:%S'),
        )

    trigger_summary = {
        'rule_code': trigger_ev.rule.code if (trigger_ev and trigger_ev.rule) else 'BLOQUEO',
        'rule_name': trigger_ev.rule.name if (trigger_ev and trigger_ev.rule) else 'Bloqueo Activo de Seguridad',
        'rule_description': trigger_ev.rule.description if (trigger_ev and trigger_ev.rule) else ban.reason,
        'severity': trigger_ev.severity if trigger_ev else 'CRITICAL',
        'matched_payload': trigger_ev.matched_payload if trigger_ev else ban.reason,
        'timestamp': timezone.localtime(trigger_ev.created_at).strftime('%Y-%m-%d %H:%M:%S') if trigger_ev else timezone.localtime(ban.banned_at).strftime('%Y-%m-%d %H:%M:%S'),
    }

    # Analítica resumida sobre todo lo capturado para esta IP
    method_counts = {}
    status_counts = {}
    rule_counts = {}
    unique_uris = set()
    user_agents = []
    seen_uas = set()
    nodes_seen = set()

    for r in all_requests:
        m_val = r.get('http_method') or 'GET'
        method_counts[m_val] = method_counts.get(m_val, 0) + 1
        sc_val = str(r.get('status_code') or '-')
        status_counts[sc_val] = status_counts.get(sc_val, 0) + 1
        if r.get('full_path'):
            unique_uris.add(r['full_path'])
        ua_val = (r.get('user_agent') or '').strip()
        if ua_val and ua_val != '(Sin User-Agent)' and ua_val not in seen_uas:
            seen_uas.add(ua_val)
            user_agents.append(ua_val)
        if r.get('node'):
            nodes_seen.add(r['node'])

    for ev in events_list:
        rc = ev['rule_code']
        rule_counts[rc] = rule_counts.get(rc, 0) + 1

    # Resolver GeoIP final limpio
    geo_resolved = resolve_geoip(ip_str, allow_network=False)
    country_code = (
        (reputation.country_code if (reputation and reputation.country_code) else '')
        or primary_request.get('country_code')
        or geo_resolved.get('country_code', '')
    )
    country_name = primary_request.get('country_name') or geo_resolved.get('country_name') or country_code or 'Desconocido'
    city_name = primary_request.get('city') or geo_resolved.get('city') or '-'

    sync_list = []
    for sr in ban.sync_records.all():
        sync_list.append({
            'node_name': sr.node.name,
            'node_ip': sr.node.ip_address,
            'is_synced': sr.is_synced,
            'synced_at': timezone.localtime(sr.synced_at).strftime('%Y-%m-%d %H:%M:%S') if sr.synced_at else '-',
            'blocked_hits': int(sr.blocked_hits or 0),
            'last_blocked_at': timezone.localtime(sr.last_blocked_at).strftime('%Y-%m-%d %H:%M:%S') if sr.last_blocked_at else '-',
        })

    audit_list = []
    for a in audit_objs:
        audit_list.append({
            'id': a.id,
            'timestamp': timezone.localtime(a.created_at).strftime('%Y-%m-%d %H:%M:%S'),
            'user': a.user.username if a.user else 'Sistema',
            'action': a.action,
            'target': a.target,
            'details': a.details if isinstance(a.details, dict) else {},
            'ip_address': a.ip_address or '-',
        })

    return JsonResponse({
        'status': 'ok',
        'ban': {
            'id': ban.id,
            'client_ip': ip_str,
            'reason': ban.reason,
            'approved_by': ban.approved_by.username if ban.approved_by else 'Sistema',
            'banned_at': timezone.localtime(ban.banned_at).strftime('%Y-%m-%d %H:%M:%S'),
            'expires_at': timezone.localtime(ban.expires_at).strftime('%Y-%m-%d %H:%M:%S') if ban.expires_at else 'PERMANENTE',
            'is_permanent': ban.expires_at is None,
            'is_active': ban.is_active,
            'blocked_attempts': int(ban.blocked_attempts or 0),
            'last_blocked_attempt_at': timezone.localtime(ban.last_blocked_attempt_at).strftime('%Y-%m-%d %H:%M:%S') if ban.last_blocked_attempt_at else '-',
            'is_cloudflare': is_cloudflare_ip(ip_str),
            'is_local_ip': is_private_local_ip(ip_str),
            'country_code': country_code,
            'country_name': country_name,
            'city': city_name,
            'risk_score': reputation.current_risk_score if reputation else 100,
            'total_violations': reputation.total_violations if reputation else total_security_events,
            'reputation_status': reputation.status if reputation else 'BANNED',
            'first_seen_at': timezone.localtime(reputation.first_seen_at).strftime('%Y-%m-%d %H:%M:%S') if (reputation and reputation.first_seen_at) else '-',
            'last_seen_at': timezone.localtime(reputation.last_seen_at).strftime('%Y-%m-%d %H:%M:%S') if (reputation and reputation.last_seen_at) else '-',
            'sync_records': sync_list,
        },
        'trigger': trigger_summary,
        'primary_request': primary_request,
        'stats': {
            'total_traffic_logs_live': total_traffic_logs_live,
            'shown_requests_count': len(all_requests),
            'total_security_events': total_security_events,
            'unique_uris_count': len(unique_uris),
            'historical_days_count': len(historical_days),
            'historical_total_requests': hist_total_reqs,
            'historical_error_requests': hist_total_errs,
            'historical_security_events': hist_total_events,
            'methods_breakdown': sorted(method_counts.items(), key=lambda x: -x[1])[:8],
            'status_breakdown': sorted(status_counts.items(), key=lambda x: -x[1])[:8],
            'rules_breakdown': sorted(rule_counts.items(), key=lambda x: -x[1])[:10],
            'user_agents_seen': user_agents[:8],
            'nodes_seen': sorted(nodes_seen),
            'was_purged_from_raw': bool(total_traffic_logs_live == 0 and (total_security_events > 0 or len(historical_days) > 0 or len(feedback_snapshots) > 0)),
        },
        'security_events': events_list,
        'recent_requests': all_requests,
        'feedback_snapshots': feedback_snapshots,
        'historical_days': historical_days,
        'audit_records': audit_list,
    })

@mithril_permission_required('can_revoke_bans')
def revoke_ban_view(request, ban_id):
    if request.method != 'POST':
        return redirect('mitigation:active_bans')

    ban = get_object_or_404(ActiveBan, id=ban_id)
    ban.is_active = False
    ban.revoked_at = timezone.now()
    ban.revoked_by = request.user
    ban.save(update_fields=['is_active', 'revoked_at', 'revoked_by'])

    IpReputation.objects.filter(client_ip=ban.client_ip).update(status='MONITORED', current_risk_score=0)
    invalidate_reputation_cache(ban.client_ip)

    # Notificar a los proxies para que remuevan la IP
    NodeBanSync.objects.filter(ban=ban).update(is_synced=False)

    AuditTrail.objects.create(
        user=request.user,
        action='REVOKE_BAN',
        target=f"IP: {ban.client_ip}",
        details={'ban_id': ban.id},
        ip_address=request.META.get('REMOTE_ADDR')
    )
    record_security_decision_feedback(
        decision_label='REVOKED_FALSE_POSITIVE',
        client_ip=ban.client_ip,
        decision_source='WEB_UI',
        reviewer_user=request.user,
        reviewer_label=request.user.username,
        operator_note=f"Bloqueo revocado manualmente por {request.user.username} (Motivo original: {ban.reason[:200]})",
    )

    send_telegram_alert(
        title="✅ Bloqueo de IP Revocado",
        message=(
            f"IP liberada: {ban.client_ip}\n"
            f"Operador: {request.user.username}\n"
            f"Acción: Retirando regla del firewall en todos los proxies."
        ),
        severity='MEDIUM',
        event_type='ban_action',
    )

    messages.warning(request, f"Bloqueo para la IP {ban.client_ip} ha sido revocado.")
    return redirect('mitigation:active_bans')


@mithril_permission_required('can_revoke_bans')
def revoke_all_bans_view(request):
    """
    Módulo de liberación masiva de emergencia:
    - Revoca atómicamente todos los bloqueos activos en BD (ActiveBan) y restablece reputación BANNED -> MONITORED.
    - Emite una orden global force_flush para que TODOS los servidores proxy limpien Fail2ban, ipset y MITHRIL_REALIP
      (incluso si en BD ya figuraban 0 bloqueos y quedara alguna regla residual en un nodo).
    - Exige permiso can_revoke_bans, palabra de confirmación explícita ('LIBERAR') y motivo obligatorio auditable.
    """
    if request.method != 'POST':
        return redirect('mitigation:active_bans')

    is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    confirm_word = (request.POST.get('confirm_word') or '').strip().upper()
    reason = (request.POST.get('reason') or '').strip()[:400]

    if confirm_word != 'LIBERAR':
        msg = "Confirmación inválida. Debes escribir exactamente la palabra LIBERAR para ejecutar la liberación total."
        if is_ajax:
            return JsonResponse({'status': 'error', 'message': msg}, status=400)
        messages.error(request, msg)
        return redirect('mitigation:active_bans')

    if len(reason) < 3:
        msg = "Debes indicar un motivo operativo (mínimo 3 caracteres) para auditar la liberación total."
        if is_ajax:
            return JsonResponse({'status': 'error', 'message': msg}, status=400)
        messages.error(request, msg)
        return redirect('mitigation:active_bans')

    now_ts = timezone.now()
    flush_epoch = time.time()

    with transaction.atomic():
        active_qs = ActiveBan.objects.select_for_update().filter(is_active=True)
        revoked_bans_meta = list(active_qs.values_list('id', 'client_ip', 'reason'))
        revoked_ids = [row[0] for row in revoked_bans_meta]
        revoked_ips = [row[1] for row in revoked_bans_meta]
        revoked_count = len(revoked_ips)

        if revoked_ids:
            ActiveBan.objects.filter(id__in=revoked_ids).update(
                is_active=False,
                revoked_at=now_ts,
                revoked_by=request.user,
            )
            NodeBanSync.objects.filter(ban_id__in=revoked_ids).update(is_synced=False)

        # Restablecer reputaciones marcadas como BANNED (incluye cualquier desincronización histórica)
        IpReputation.objects.filter(status='BANNED').update(status='MONITORED', current_risk_score=0)

    for ip_s in revoked_ips:
        invalidate_reputation_cache(ip_s)

    flush_state = {
        'requested_epoch': flush_epoch,
        'requested_at_str': timezone.localtime(now_ts).strftime('%Y-%m-%d %H:%M:%S'),
        'operator': request.user.username,
        'reason': reason,
        'revoked_count': revoked_count,
        'mode': 'REVOKE_ALL' if revoked_count > 0 else 'FORCE_FLUSH',
    }
    try:
        cache.set(_EMERGENCY_FLUSH_CACHE_KEY, flush_state, timeout=86400)
    except Exception:
        pass

    AuditTrail.objects.create(
        user=request.user,
        action='REVOKE_ALL_BANS',
        target=f"TODOS LOS SERVIDORES ({revoked_count} IPs)",
        details={
            'revoked_count': revoked_count,
            'revoked_ips_sample': revoked_ips[:50],
            'reason': reason,
            'force_flush': True,
            'flush_epoch': flush_epoch,
        },
        ip_address=request.META.get('REMOTE_ADDR'),
    )

    # Registrar snapshots de decisión para aprendizaje IA (acotado para mantener respuesta inmediata)
    for _, ip_s, orig_reason in revoked_bans_meta[:30]:
        try:
            record_security_decision_feedback(
                decision_label='REVOKED_FALSE_POSITIVE',
                client_ip=ip_s,
                decision_source='WEB_UI',
                reviewer_user=request.user,
                reviewer_label=request.user.username,
                operator_note=f"Liberación masiva de emergencia ({reason[:180]}) | Motivo original: {str(orig_reason or '')[:140]}",
            )
        except Exception:
            pass

    proxy_count = ProxyNode.objects.count()
    action_desc = (
        f"Se revocaron {revoked_count} bloqueo(s) activo(s) y se ordenó limpieza total de Fail2ban/ipset/MITHRIL_REALIP."
        if revoked_count > 0
        else "Se ordenó limpieza forzada de Fail2ban/ipset/MITHRIL_REALIP (0 bloqueos activos en BD)."
    )
    send_telegram_alert(
        title="🧹 LIBERACIÓN TOTAL DE BLOQUEOS EJECUTADA",
        message=(
            f"Operador: {request.user.username}\n"
            f"IPs liberadas: {revoked_count}\n"
            f"Servidores proxy alcanzados: {proxy_count}\n"
            f"Motivo: {reason}\n"
            f"Acción: {action_desc}"
        ),
        severity='HIGH',
        event_type='ban_action',
    )

    if is_ajax:
        return JsonResponse({
            'status': 'ok',
            'revoked_count': revoked_count,
            'flush_status': _build_proxy_flush_status(),
        })

    messages.warning(
        request,
        f"🧹 Liberación total ordenada: {revoked_count} IP(s) revocada(s). Los {proxy_count} servidor(es) proxy limpiarán Fail2ban/ipset/MITHRIL_REALIP en ~15 segundos.",
    )
    return redirect('mitigation:active_bans')


@mithril_permission_required('can_view_threats', force_json=True)
def flush_status_api_view(request):
    """Devuelve el estado en vivo de sincronización/limpieza de bloqueos por cada servidor proxy."""
    return JsonResponse({
        'status': 'ok',
        **_build_proxy_flush_status(),
    })


@csrf_exempt
def api_node_sync_bans(request):
    """
    Invocado por el agente de Mithril en cada proxy Nginx para obtener
    la lista de IPs bloqueadas activas que debe aplicar en su iptables/ipset local
    """
    auth_header = request.META.get('HTTP_AUTHORIZATION', '')
    if not auth_header.startswith('Bearer '):
        return JsonResponse({'error': 'Unauthorized'}, status=401)

    api_key = auth_header.split(' ', 1)[1].strip().strip('"').strip("'")
    node = ProxyNode.objects.filter(api_key=api_key).first()
    if not node:
        remote_ip = request.META.get('HTTP_X_FORWARDED_FOR', '').split(',')[0].strip() or request.META.get('REMOTE_ADDR', '')
        if remote_ip:
            node = ProxyNode.objects.filter(ip_address=remote_ip).first()
        if not node and ProxyNode.objects.count() == 1:
            node = ProxyNode.objects.first()
        if node and api_key and not ProxyNode.objects.filter(api_key=api_key).exclude(id=node.id).exists():
            node.api_key = api_key
            node.save(update_fields=['api_key'])
    if not node:
        return JsonResponse({'error': 'Invalid node API key'}, status=403)

    # Expirar automáticamente bloqueos vencidos antes de enviar la lista al bouncer
    ActiveBan.objects.filter(is_active=True, expires_at__isnull=False, expires_at__lte=timezone.now()).update(is_active=False)
    active_bans = ActiveBan.objects.filter(is_active=True)
    # Filtro de seguridad absoluto: jamás sincronizar Cloudflare, redes locales/VPN ni infraestructura propia
    ban_ips = [b.client_ip for b in active_bans if not get_ip_block_protection(b.client_ip)['protected']]
    protected_ips = sorted(get_own_public_wan_ips() | get_own_internal_infra_ips())

    # Verificar si existe una orden de limpieza masiva pendiente para este proxy
    now_ts = timezone.now()
    now_epoch = time.time()
    try:
        flush_state = cache.get(_EMERGENCY_FLUSH_CACHE_KEY)
        prev_sync = cache.get(f"{_NODE_BAN_SYNC_CACHE_PREFIX}{node.id}") or {}
    except Exception:
        flush_state = None
        prev_sync = {}

    flush_epoch = float(flush_state.get('requested_epoch') or 0.0) if isinstance(flush_state, dict) else 0.0
    prev_synced_epoch = float(prev_sync.get('synced_epoch') or 0.0) if isinstance(prev_sync, dict) else 0.0
    force_flush = bool(len(ban_ips) == 0 or (flush_epoch > 0.0 and prev_synced_epoch < flush_epoch))

    try:
        cache.set(
            f"{_NODE_BAN_SYNC_CACHE_PREFIX}{node.id}",
            {
                'synced_epoch': now_epoch,
                'synced_at_str': timezone.localtime(now_ts).strftime('%H:%M:%S'),
                'ban_count': len(ban_ips),
                'force_flush_sent': force_flush,
            },
            timeout=86400,
        )
    except Exception:
        pass

    # Confirmar sincronización para este nodo en cada bloqueo activo
    for b in active_bans:
        NodeBanSync.objects.update_or_create(
            ban=b,
            node=node,
            defaults={'is_synced': True, 'synced_at': now_ts}
        )

    return JsonResponse({
        'status': 'ok',
        'node': node.name,
        'count': len(ban_ips),
        'banned_ips': ban_ips,
        'protected_ips': protected_ips,
        'force_flush': force_flush,
        'flush_epoch': flush_epoch,
    })
