import time
from contextlib import contextmanager
from datetime import datetime, date, time as dt_time, timedelta
from django.conf import settings
from django.db import connection, transaction
from django.db.models import Count, Sum
from django.utils import timezone
from apps.nodes.models import ProxyNode
from apps.detection.models import TrafficLog, SecurityRule, SecurityEvent
from apps.mitigation.models import BanCandidate, ActiveBan, IpReputation, NodeBanSync
from .models import (
    AuditTrail,
    DimCalendarDay,
    DimCountry,
    DimProxy,
    DimSecurityRule,
    DailyRollupBatch,
    DailyNodeTrafficFact,
    DailyHourlyTrafficFact,
    DailyCountryTrafficFact,
    DailySecurityRuleFact,
    DailyTopAttackerFact,
    DailyTopUriFact,
)


COUNTRY_FALLBACK_NAMES = {
    'LAN': 'Red Interna (LAN)',
    'CF': 'Cloudflare Edge',
    'XX': 'Desconocido',
}


def get_local_day_bounds(target_date):
    """Devuelve (inicio_dia, fin_dia) aware en la zona horaria local real del servidor."""
    tz = timezone.get_current_timezone()
    start_dt = timezone.make_aware(datetime.combine(target_date, dt_time.min), tz)
    end_dt = start_dt + timedelta(days=1)
    return start_dt, end_dt


def get_or_create_calendar_day(target_date):
    """Crea o recupera el registro normalizado en DimCalendarDay para target_date."""
    iso_cal = target_date.isocalendar()
    quarter = ((target_date.month - 1) // 3) + 1
    obj, _ = DimCalendarDay.objects.get_or_create(
        date=target_date,
        defaults={
            'year': target_date.year,
            'quarter': quarter,
            'month': target_date.month,
            'week_iso': int(iso_cal[1]),
            'day_of_month': target_date.day,
            'day_of_week': int(iso_cal[2]),
            'is_weekend': int(iso_cal[2]) >= 6,
        },
    )
    return obj


def get_or_create_country_dim(raw_code, raw_name='', cache_map=None):
    code = str(raw_code or '').strip().upper()[:8] or 'XX'
    if cache_map is not None and code in cache_map:
        return cache_map[code]

    clean_name = str(raw_name or '').strip()[:64]
    if not clean_name or clean_name == '-':
        clean_name = COUNTRY_FALLBACK_NAMES.get(code, code)

    obj, created = DimCountry.objects.get_or_create(code=code, defaults={'name': clean_name})
    if not created and obj.name in ('', 'XX', code) and clean_name not in ('', code):
        obj.name = clean_name
        obj.save(update_fields=['name'])

    if cache_map is not None:
        cache_map[code] = obj
    return obj


def get_or_create_proxy_dim(node_id, nodes_by_id=None, cache_map=None):
    uid_key = str(node_id) if node_id else 'direct'
    if cache_map is not None and uid_key in cache_map:
        return cache_map[uid_key]

    node_obj = None
    if node_id:
        if nodes_by_id is not None:
            node_obj = nodes_by_id.get(str(node_id))
        else:
            node_obj = ProxyNode.objects.filter(id=node_id).first()

    if node_obj:
        obj, created = DimProxy.objects.get_or_create(
            node_uid=str(node_obj.id),
            defaults={
                'proxy_node': node_obj,
                'name': node_obj.name[:64],
                'ip_address': str(node_obj.ip_address or '')[:64],
                'location_label': str(node_obj.location_label or '')[:64],
            },
        )
        upd_fields = []
        if obj.proxy_node_id != node_obj.id:
            obj.proxy_node = node_obj
            upd_fields.append('proxy_node')
        if obj.name != node_obj.name[:64]:
            obj.name = node_obj.name[:64]
            upd_fields.append('name')
        if obj.ip_address != str(node_obj.ip_address or '')[:64]:
            obj.ip_address = str(node_obj.ip_address or '')[:64]
            upd_fields.append('ip_address')
        if obj.location_label != str(node_obj.location_label or '')[:64]:
            obj.location_label = str(node_obj.location_label or '')[:64]
            upd_fields.append('location_label')
        if upd_fields:
            obj.save(update_fields=upd_fields)
    else:
        obj, _ = DimProxy.objects.get_or_create(
            node_uid='direct',
            defaults={
                'proxy_node': None,
                'name': 'Directo / Sin Nodo',
                'ip_address': '',
                'location_label': '',
            },
        )

    if cache_map is not None:
        cache_map[uid_key] = obj
    return obj


def get_or_create_rule_dim(rule_id, rules_by_id=None, cache_map=None):
    cache_key = str(rule_id) if rule_id else 'HEURISTIC'
    if cache_map is not None and cache_key in cache_map:
        return cache_map[cache_key]

    rule_obj = None
    if rule_id:
        if rules_by_id is not None:
            rule_obj = rules_by_id.get(rule_id)
        else:
            rule_obj = SecurityRule.objects.filter(id=rule_id).first()

    if rule_obj:
        obj, _ = DimSecurityRule.objects.get_or_create(
            code=rule_obj.code[:32],
            defaults={
                'security_rule': rule_obj,
                'name': rule_obj.name[:128],
                'category': rule_obj.category[:32],
            },
        )
        upd_fields = []
        if obj.security_rule_id != rule_obj.id:
            obj.security_rule = rule_obj
            upd_fields.append('security_rule')
        if obj.name != rule_obj.name[:128]:
            obj.name = rule_obj.name[:128]
            upd_fields.append('name')
        if obj.category != rule_obj.category[:32]:
            obj.category = rule_obj.category[:32]
            upd_fields.append('category')
        if upd_fields:
            obj.save(update_fields=upd_fields)
    else:
        obj, _ = DimSecurityRule.objects.get_or_create(
            code='HEURISTIC',
            defaults={
                'security_rule': None,
                'name': 'Detección Heurística / Acumulación de Riesgo',
                'category': 'ANOMALY',
            },
        )

    if cache_map is not None:
        cache_map[cache_key] = obj
    return obj


def _is_postgres():
    return connection.vendor == 'postgresql'


@contextmanager
def _unlimited_statement_timeout():
    """
    Desactiva temporalmente statement_timeout a nivel de sesión en PostgreSQL para procesos ETL/purga
    y restaura el valor anterior (15000ms) al finalizar, evitando timeouts en tablas multi-millón.
    """
    if not _is_postgres():
        yield
        return
    prev_timeout = '15000'
    try:
        with connection.cursor() as cur:
            cur.execute("SHOW statement_timeout")
            row = cur.fetchone()
            if row and row[0]:
                prev_timeout = str(row[0])
            cur.execute("SET statement_timeout = '0'")
        yield
    finally:
        try:
            with connection.cursor() as cur:
                cur.execute("SET statement_timeout = %s", [prev_timeout])
        except Exception:
            pass


def discover_unclosed_dates(include_today=False):
    """
    Descubre todas las fechas locales presentes en TrafficLog o SecurityEvent en O(1) ms
    usando los índices B-tree de created_at (MIN/MAX + exists por día), evitando full-table scans.
    """
    today_local = timezone.localdate()
    max_allowed = today_local if include_today else (today_local - timedelta(days=1))
    min_dt = None
    max_dt = None

    with _unlimited_statement_timeout():
        for model_cls in (TrafficLog, SecurityEvent):
            first_dt = model_cls.objects.order_by('created_at').values_list('created_at', flat=True).first()
            last_dt = model_cls.objects.order_by('-created_at').values_list('created_at', flat=True).first()
            if first_dt and (min_dt is None or first_dt < min_dt):
                min_dt = first_dt
            if last_dt and (max_dt is None or last_dt > max_dt):
                max_dt = last_dt

        if min_dt is None or max_dt is None:
            return []

        start_d = timezone.localtime(min_dt).date()
        end_d = min(timezone.localtime(max_dt).date(), max_allowed)
        if start_d > end_d:
            return []

        found_dates = []
        cur_d = start_d
        while cur_d <= end_d:
            d_start, d_end = get_local_day_bounds(cur_d)
            if (
                TrafficLog.objects.filter(created_at__gte=d_start, created_at__lt=d_end).exists()
                or SecurityEvent.objects.filter(created_at__gte=d_start, created_at__lt=d_end).exists()
            ):
                found_dates.append(cur_d)
            cur_d += timedelta(days=1)

    return found_dates


def consolidate_day(target_date, triggered_by='celery_beat'):
    """
    Ejecuta el ETL relacional completo para un día calendario (hora local):
    consolida las 6 tablas de hechos (Nodo, Hora, País, Regla, Top Atacantes, Top URIs)
    de forma idempotente y atómica dentro de PostgreSQL sin cargar millones de filas en RAM.
    """
    t0 = time.monotonic()
    cal_day = get_or_create_calendar_day(target_date)
    day_start, day_end = get_local_day_bounds(target_date)
    tz_name = str(settings.TIME_ZONE or 'UTC')

    batch, _ = DailyRollupBatch.objects.get_or_create(calendar_day=cal_day)
    batch.status = 'RUNNING'
    batch.started_at = timezone.now()
    batch.triggered_by = str(triggered_by or 'celery_beat')[:64]
    batch.error_message = ''
    batch.save(update_fields=['status', 'started_at', 'triggered_by', 'error_message'])

    nodes_by_id = {str(n.id): n for n in ProxyNode.objects.all()}
    rules_by_id = {r.id: r for r in SecurityRule.objects.all()}
    proxy_dim_cache = {}
    country_dim_cache = {}
    rule_dim_cache = {}

    try:
        with transaction.atomic():
            if _is_postgres():
                with connection.cursor() as cur:
                    # El worker ETL puede procesar 2M+ filas en 1 pasada sin ser cortado por el timeout web de 15s
                    cur.execute("SET LOCAL statement_timeout = '0'")

                    # 1. Hechos diarios por Nodo Proxy (1 sola pasada agregada en PostgreSQL)
                    cur.execute(
                        """
                        SELECT
                            node_id,
                            COUNT(*)::bigint AS total_reqs,
                            COUNT(DISTINCT client_ip)::int AS unique_ips,
                            COALESCE(SUM(bytes_sent), 0)::bigint AS total_bytes,
                            COALESCE(AVG(latency_ms), 0.0)::double precision AS avg_lat,
                            COALESCE(MAX(latency_ms), 0.0)::double precision AS max_lat,
                            COUNT(*) FILTER (WHERE status_code >= 200 AND status_code < 300)::bigint AS s2xx,
                            COUNT(*) FILTER (WHERE status_code >= 300 AND status_code < 400)::bigint AS s3xx,
                            COUNT(*) FILTER (WHERE status_code >= 400 AND status_code < 500)::bigint AS s4xx,
                            COUNT(*) FILTER (WHERE status_code >= 500)::bigint AS s5xx,
                            COUNT(*) FILTER (WHERE (raw_headers->>'is_cloudflare') = 'true')::bigint AS cf_reqs,
                            COUNT(*) FILTER (WHERE (raw_headers->>'is_local_ip') = 'true' OR country_code = 'LAN')::bigint AS lan_reqs,
                            COUNT(*) FILTER (WHERE (raw_headers->>'is_direct_public_ip') = 'true')::bigint AS direct_reqs,
                            COUNT(*) FILTER (WHERE (raw_headers->>'is_threat') = 'true')::bigint AS threat_reqs
                        FROM detection_trafficlog
                        WHERE created_at >= %s AND created_at < %s
                        GROUP BY node_id
                        """,
                        [day_start, day_end],
                    )
                    node_rows = cur.fetchall()

                    # 2. Hechos horarios (0..23 hora local) por Nodo Proxy
                    cur.execute(
                        """
                        SELECT
                            node_id,
                            EXTRACT(HOUR FROM (created_at AT TIME ZONE %s))::int AS hr,
                            COUNT(*)::bigint AS total_reqs,
                            COUNT(DISTINCT client_ip)::int AS unique_ips,
                            COUNT(*) FILTER (WHERE status_code >= 400)::bigint AS errs,
                            COUNT(*) FILTER (WHERE (raw_headers->>'is_threat') = 'true')::bigint AS threats,
                            COALESCE(SUM(bytes_sent), 0)::bigint AS total_bytes
                        FROM detection_trafficlog
                        WHERE created_at >= %s AND created_at < %s
                        GROUP BY node_id, hr
                        """,
                        [tz_name, day_start, day_end],
                    )
                    hourly_rows = cur.fetchall()

                    # 3. Hechos diarios por País y Nodo Proxy
                    cur.execute(
                        """
                        SELECT
                            node_id,
                            COALESCE(NULLIF(UPPER(TRIM(country_code)), ''), 'XX') AS cc,
                            MAX(COALESCE(NULLIF(TRIM(country_name), ''), '')) AS cname,
                            COUNT(*)::bigint AS total_reqs,
                            COUNT(DISTINCT client_ip)::int AS unique_ips,
                            COUNT(*) FILTER (WHERE (raw_headers->>'is_threat') = 'true')::bigint AS threats,
                            COALESCE(SUM(bytes_sent), 0)::bigint AS total_bytes
                        FROM detection_trafficlog
                        WHERE created_at >= %s AND created_at < %s
                        GROUP BY node_id, cc
                        """,
                        [day_start, day_end],
                    )
                    country_rows = cur.fetchall()

                    # 4. Top 50 IPs más activas / con errores del día
                    cur.execute(
                        """
                        SELECT
                            host(client_ip) AS ip_txt,
                            MAX(COALESCE(NULLIF(UPPER(TRIM(country_code)), ''), 'XX')) AS cc,
                            MAX(COALESCE(NULLIF(TRIM(country_name), ''), '')) AS cname,
                            COUNT(*)::bigint AS total_reqs,
                            COUNT(*) FILTER (WHERE status_code >= 400)::bigint AS err_reqs,
                            COUNT(*) FILTER (WHERE (raw_headers->>'is_threat') = 'true')::bigint AS threat_reqs
                        FROM detection_trafficlog
                        WHERE created_at >= %s AND created_at < %s
                        GROUP BY host(client_ip)
                        ORDER BY threat_reqs DESC, err_reqs DESC, total_reqs DESC
                        LIMIT 50
                        """,
                        [day_start, day_end],
                    )
                    top_ip_rows = cur.fetchall()

                    # 5. Top 50 rutas URI más consultadas / atacadas por Proxy
                    cur.execute(
                        """
                        SELECT
                            node_id,
                            UPPER(COALESCE(NULLIF(TRIM(http_method), ''), 'GET')) AS mth,
                            LEFT(SPLIT_PART(COALESCE(uri, '/'), '?', 1), 255) AS upath,
                            COUNT(*)::bigint AS total_reqs,
                            COUNT(*) FILTER (WHERE status_code >= 400)::bigint AS err_reqs,
                            COUNT(*) FILTER (WHERE (raw_headers->>'is_threat') = 'true')::bigint AS threat_reqs
                        FROM detection_trafficlog
                        WHERE created_at >= %s AND created_at < %s
                        GROUP BY node_id, mth, upath
                        ORDER BY threat_reqs DESC, err_reqs DESC, total_reqs DESC
                        LIMIT 50
                        """,
                        [day_start, day_end],
                    )
                    top_uri_rows = cur.fetchall()
            else:
                # Respaldo compatible con SQLite para entornos de desarrollo local sin PostgreSQL
                day_logs = list(TrafficLog.objects.filter(created_at__gte=day_start, created_at__lt=day_end))
                node_agg, hour_agg, country_agg, ip_agg, uri_agg = {}, {}, {}, {}, {}
                for lg in day_logs:
                    nid = lg.node_id
                    hdrs = lg.raw_headers if isinstance(lg.raw_headers, dict) else {}
                    is_cf = bool(hdrs.get('is_cloudflare'))
                    is_lan = bool(hdrs.get('is_local_ip')) or lg.country_code == 'LAN'
                    is_dir = bool(hdrs.get('is_direct_public_ip'))
                    is_thr = bool(hdrs.get('is_threat'))
                    st = int(lg.status_code or 200)
                    b_sent = int(lg.bytes_sent or 0)
                    lat = float(lg.latency_ms or 0.0)

                    na = node_agg.setdefault(nid, [0, set(), 0, 0.0, 0.0, 0, 0, 0, 0, 0, 0, 0, 0])
                    na[0] += 1
                    na[1].add(lg.client_ip)
                    na[2] += b_sent
                    na[3] += lat
                    na[4] = max(na[4], lat)
                    if 200 <= st < 300:
                        na[5] += 1
                    elif 300 <= st < 400:
                        na[6] += 1
                    elif 400 <= st < 500:
                        na[7] += 1
                    elif st >= 500:
                        na[8] += 1
                    na[9] += 1 if is_cf else 0
                    na[10] += 1 if is_lan else 0
                    na[11] += 1 if is_dir else 0
                    na[12] += 1 if is_thr else 0

                    hr = timezone.localtime(lg.created_at).hour
                    ha = hour_agg.setdefault((nid, hr), [0, set(), 0, 0, 0])
                    ha[0] += 1
                    ha[1].add(lg.client_ip)
                    ha[2] += 1 if st >= 400 else 0
                    ha[3] += 1 if is_thr else 0
                    ha[4] += b_sent

                    cc = (lg.country_code or 'XX').strip().upper()[:8] or 'XX'
                    ca = country_agg.setdefault((nid, cc), [lg.country_name or '', 0, set(), 0, 0])
                    ca[1] += 1
                    ca[2].add(lg.client_ip)
                    ca[3] += 1 if is_thr else 0
                    ca[4] += b_sent

                    ia = ip_agg.setdefault(lg.client_ip, [cc, lg.country_name or '', 0, 0, 0])
                    ia[2] += 1
                    ia[3] += 1 if st >= 400 else 0
                    ia[4] += 1 if is_thr else 0

                    up = str(lg.uri or '/').split('?', 1)[0][:255]
                    ua_k = (nid, (lg.http_method or 'GET').upper()[:10], up)
                    ua_v = uri_agg.setdefault(ua_k, [0, 0, 0])
                    ua_v[0] += 1
                    ua_v[1] += 1 if st >= 400 else 0
                    ua_v[2] += 1 if is_thr else 0

                node_rows = [
                    (nid, v[0], len(v[1]), v[2], (v[3] / v[0] if v[0] else 0.0), v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12])
                    for nid, v in node_agg.items()
                ]
                hourly_rows = [(nid, hr, v[0], len(v[1]), v[2], v[3], v[4]) for (nid, hr), v in hour_agg.items()]
                country_rows = [(nid, cc, v[0], v[1], len(v[2]), v[3], v[4]) for (nid, cc), v in country_agg.items()]
                top_ip_rows = sorted(
                    [(ip, v[0], v[1], v[2], v[3], v[4]) for ip, v in ip_agg.items()],
                    key=lambda x: (-x[5], -x[4], -x[3]),
                )[:50]
                top_uri_rows = sorted(
                    [(nid, mth, up, v[0], v[1], v[2]) for (nid, mth, up), v in uri_agg.items()],
                    key=lambda x: (-x[5], -x[4], -x[3]),
                )[:50]

            # 6. Eventos de Seguridad del día (SecurityEvent se conserva siempre; aquí lo resumimos en hechos)
            ev_qs = SecurityEvent.objects.filter(created_at__gte=day_start, created_at__lt=day_end)
            ev_by_node = {
                str(r['node_id']) if r['node_id'] else 'direct': r['cnt']
                for r in ev_qs.values('node_id').annotate(cnt=Count('id'))
            }
            ev_by_rule_rows = list(
                ev_qs.values('rule_id', 'node_id', 'severity').annotate(
                    cnt=Count('id'),
                    uniq_ips=Count('client_ip', distinct=True),
                )
            )
            ev_by_ip = {
                r['client_ip']: r['cnt']
                for r in ev_qs.values('client_ip').annotate(cnt=Count('id'))
            }

            # Candidatos y bloqueos del día
            cand_by_node = {}
            for c_row in (
                BanCandidate.objects.filter(created_at__gte=day_start, created_at__lt=day_end)
                .values('trigger_event__node_id')
                .annotate(cnt=Count('id'))
            ):
                k = str(c_row['trigger_event__node_id']) if c_row['trigger_event__node_id'] else 'direct'
                cand_by_node[k] = c_row['cnt']

            bans_day_qs = ActiveBan.objects.filter(banned_at__gte=day_start, banned_at__lt=day_end)
            bans_created_total = bans_day_qs.count()
            banned_ips_set = set(ActiveBan.objects.filter(is_active=True).values_list('client_ip', flat=True))
            banned_ips_set.update(bans_day_qs.values_list('client_ip', flat=True))

            blocked_by_node = {
                str(r['node_id']): int(r['hits'] or 0)
                for r in NodeBanSync.objects.filter(last_blocked_at__gte=day_start, last_blocked_at__lt=day_end)
                .values('node_id')
                .annotate(hits=Sum('blocked_hits'))
            }

            # Limpiar hechos previos de este día para garantizar 100% idempotencia
            DailyNodeTrafficFact.objects.filter(calendar_day=cal_day).delete()
            DailyHourlyTrafficFact.objects.filter(calendar_day=cal_day).delete()
            DailyCountryTrafficFact.objects.filter(calendar_day=cal_day).delete()
            DailySecurityRuleFact.objects.filter(calendar_day=cal_day).delete()
            DailyTopAttackerFact.objects.filter(calendar_day=cal_day).delete()
            DailyTopUriFact.objects.filter(calendar_day=cal_day).delete()

            # Insertar Hechos por Nodo Proxy
            node_facts = []
            seen_proxy_uids = set()
            raw_total_processed = 0
            for row in node_rows:
                nid, tot, uips, tbytes, avgl, maxl, s2, s3, s4, s5, cf_r, lan_r, dir_r, thr_r = row
                raw_total_processed += int(tot or 0)
                p_dim = get_or_create_proxy_dim(nid, nodes_by_id, proxy_dim_cache)
                uid_k = str(nid) if nid else 'direct'
                seen_proxy_uids.add(uid_k)
                node_facts.append(
                    DailyNodeTrafficFact(
                        calendar_day=cal_day,
                        proxy=p_dim,
                        total_requests=int(tot or 0),
                        unique_ips=int(uips or 0),
                        total_bytes_sent=int(tbytes or 0),
                        avg_latency_ms=round(float(avgl or 0.0), 2),
                        max_latency_ms=round(float(maxl or 0.0), 2),
                        status_2xx=int(s2 or 0),
                        status_3xx=int(s3 or 0),
                        status_4xx=int(s4 or 0),
                        status_5xx=int(s5 or 0),
                        cloudflare_requests=int(cf_r or 0),
                        lan_requests=int(lan_r or 0),
                        direct_public_requests=int(dir_r or 0),
                        threat_requests=int(thr_r or 0),
                        security_events_count=int(ev_by_node.get(uid_k, 0)),
                        ban_candidates_count=int(cand_by_node.get(uid_k, 0)),
                        bans_created_count=bans_created_total if len(node_facts) == 0 else 0,
                        blocked_attempts_count=int(blocked_by_node.get(uid_k, 0)),
                    )
                )

            # Si hubo eventos de seguridad en nodos sin tráfico crudo (ej. re-consolidación post-purga), conservarlos
            for uid_k, ev_cnt in ev_by_node.items():
                if uid_k not in seen_proxy_uids:
                    nid_val = None if uid_k == 'direct' else uid_k
                    p_dim = get_or_create_proxy_dim(nid_val, nodes_by_id, proxy_dim_cache)
                    node_facts.append(
                        DailyNodeTrafficFact(
                            calendar_day=cal_day,
                            proxy=p_dim,
                            security_events_count=int(ev_cnt),
                            ban_candidates_count=int(cand_by_node.get(uid_k, 0)),
                            bans_created_count=bans_created_total if len(node_facts) == 0 else 0,
                            blocked_attempts_count=int(blocked_by_node.get(uid_k, 0)),
                        )
                    )
            if node_facts:
                DailyNodeTrafficFact.objects.bulk_create(node_facts)

            # Insertar Hechos Horarios
            hourly_facts = []
            for nid, hr, tot, uips, errs, threats, tbytes in hourly_rows:
                p_dim = get_or_create_proxy_dim(nid, nodes_by_id, proxy_dim_cache)
                hourly_facts.append(
                    DailyHourlyTrafficFact(
                        calendar_day=cal_day,
                        proxy=p_dim,
                        hour=max(0, min(23, int(hr or 0))),
                        total_requests=int(tot or 0),
                        unique_ips=int(uips or 0),
                        error_4xx_5xx=int(errs or 0),
                        threat_requests=int(threats or 0),
                        bytes_sent=int(tbytes or 0),
                    )
                )
            if hourly_facts:
                DailyHourlyTrafficFact.objects.bulk_create(hourly_facts)

            # Insertar Hechos Geográficos por País
            country_facts = []
            for nid, cc, cname, tot, uips, threats, tbytes in country_rows:
                p_dim = get_or_create_proxy_dim(nid, nodes_by_id, proxy_dim_cache)
                c_dim = get_or_create_country_dim(cc, cname, country_dim_cache)
                country_facts.append(
                    DailyCountryTrafficFact(
                        calendar_day=cal_day,
                        country=c_dim,
                        proxy=p_dim,
                        total_requests=int(tot or 0),
                        unique_ips=int(uips or 0),
                        threat_requests=int(threats or 0),
                        bytes_sent=int(tbytes or 0),
                    )
                )
            if country_facts:
                DailyCountryTrafficFact.objects.bulk_create(country_facts)

            # Insertar Hechos de Reglas de Seguridad
            rule_facts = []
            for r in ev_by_rule_rows:
                r_dim = get_or_create_rule_dim(r['rule_id'], rules_by_id, rule_dim_cache)
                p_dim = get_or_create_proxy_dim(r['node_id'], nodes_by_id, proxy_dim_cache)
                rule_facts.append(
                    DailySecurityRuleFact(
                        calendar_day=cal_day,
                        rule_dim=r_dim,
                        proxy=p_dim,
                        severity=str(r['severity'] or 'HIGH')[:16],
                        events_count=int(r['cnt'] or 0),
                        unique_attacker_ips=int(r['uniq_ips'] or 0),
                    )
                )
            if rule_facts:
                DailySecurityRuleFact.objects.bulk_create(rule_facts)

            # Insertar Hechos Top IPs Atacantes (combinando top tráfico/errores + IPs con SecurityEvent del día)
            attacker_map = {}
            for ip_txt, cc, cname, tot, err_r, thr_r in top_ip_rows:
                if not ip_txt:
                    continue
                attacker_map[ip_txt] = {
                    'cc': cc,
                    'cname': cname,
                    'total_requests': int(tot or 0),
                    'error_requests': int(err_r or 0),
                    'events': int(ev_by_ip.get(ip_txt, 0)),
                }
            for ev_ip, ev_cnt in sorted(ev_by_ip.items(), key=lambda x: -x[1])[:50]:
                if ev_ip not in attacker_map:
                    attacker_map[ev_ip] = {
                        'cc': 'XX',
                        'cname': 'Desconocido',
                        'total_requests': int(ev_cnt),
                        'error_requests': int(ev_cnt),
                        'events': int(ev_cnt),
                    }

            top_ips_sorted = sorted(
                attacker_map.items(),
                key=lambda x: (-x[1]['events'], -x[1]['error_requests'], -x[1]['total_requests']),
            )[:50]
            rep_scores = {
                r['client_ip']: (r['current_risk_score'] or 0, r['country_code'] or '')
                for r in IpReputation.objects.filter(client_ip__in=[ip for ip, _ in top_ips_sorted]).values(
                    'client_ip', 'current_risk_score', 'country_code'
                )
            }
            attacker_facts = []
            for ip_txt, info in top_ips_sorted:
                score_val, rep_cc = rep_scores.get(ip_txt, (0, ''))
                cc_eff = info['cc'] if info['cc'] != 'XX' else (rep_cc or 'XX')
                c_dim = get_or_create_country_dim(cc_eff, info['cname'], country_dim_cache)
                attacker_facts.append(
                    DailyTopAttackerFact(
                        calendar_day=cal_day,
                        country=c_dim,
                        client_ip=ip_txt,
                        total_requests=info['total_requests'],
                        error_requests=info['error_requests'],
                        security_events_count=info['events'],
                        max_risk_score=min(100, max(0, int(score_val or 0))),
                        was_banned=(ip_txt in banned_ips_set),
                    )
                )
            if attacker_facts:
                DailyTopAttackerFact.objects.bulk_create(attacker_facts)

            # Insertar Hechos Top URIs
            uri_facts = []
            seen_uri_keys = set()
            for nid, mth, upath, tot, err_r, thr_r in top_uri_rows:
                p_dim = get_or_create_proxy_dim(nid, nodes_by_id, proxy_dim_cache)
                clean_mth = str(mth or 'GET').upper()[:10]
                clean_up = (str(upath or '/').strip() or '/')[:255]
                uk = (p_dim.id, clean_mth, clean_up)
                if uk in seen_uri_keys:
                    continue
                seen_uri_keys.add(uk)
                uri_facts.append(
                    DailyTopUriFact(
                        calendar_day=cal_day,
                        proxy=p_dim,
                        http_method=clean_mth,
                        uri_path=clean_up,
                        total_requests=int(tot or 0),
                        error_requests=int(err_r or 0),
                        threat_requests=int(thr_r or 0),
                    )
                )
            if uri_facts:
                DailyTopUriFact.objects.bulk_create(uri_facts)

            total_facts = (
                len(node_facts)
                + len(hourly_facts)
                + len(country_facts)
                + len(rule_facts)
                + len(attacker_facts)
                + len(uri_facts)
            )
            elapsed = round(time.monotonic() - t0, 3)

            batch.status = 'COMPLETED'
            batch.raw_rows_processed = raw_total_processed
            batch.facts_generated = total_facts
            batch.completed_at = timezone.now()
            batch.duration_seconds = elapsed
            batch.error_message = ''
            batch.save(
                update_fields=[
                    'status',
                    'raw_rows_processed',
                    'facts_generated',
                    'completed_at',
                    'duration_seconds',
                    'error_message',
                ]
            )
            return batch
    except Exception as exc:
        batch.status = 'FAILED'
        batch.error_message = str(exc)[:1000]
        batch.duration_seconds = round(time.monotonic() - t0, 3)
        batch.save(update_fields=['status', 'error_message', 'duration_seconds'])
        raise


def purge_raw_traffic_for_day(target_date, chunk_size=25000):
    """
    Elimina en lotes chicos los registros crudos de detection_trafficlog de un día CERRADO
    (< hoy local) ÚNICAMENTE si su DailyRollupBatch ya fue confirmado COMPLETED o PURGED.
    Jamás elimina el día en curso ni toca SecurityEvent / ActiveBan / AuditTrail.
    """
    today_local = timezone.localdate()
    if target_date >= today_local:
        return 0

    batch = DailyRollupBatch.objects.filter(calendar_day_id=target_date).first()
    if not batch or batch.status not in ('COMPLETED', 'PURGED'):
        raise RuntimeError(
            f"Purga bloqueada por seguridad: el día {target_date} no tiene DailyRollupBatch COMPLETED."
        )

    day_start, day_end = get_local_day_bounds(target_date)
    total_deleted = 0

    if _is_postgres():
        with _unlimited_statement_timeout():
            while True:
                with connection.cursor() as cur:
                    cur.execute(
                        """
                        WITH batch_ids AS (
                            SELECT id
                            FROM detection_trafficlog
                            WHERE created_at >= %s AND created_at < %s
                            LIMIT %s
                        )
                        DELETE FROM detection_trafficlog
                        WHERE id IN (SELECT id FROM batch_ids)
                        """,
                        [day_start, day_end, int(chunk_size)],
                    )
                    deleted_now = cur.rowcount or 0
                total_deleted += deleted_now
                if deleted_now < chunk_size:
                    break
                time.sleep(0.05)  # Ceder I/O a la ingesta en vivo de mithril-web
    else:
        deleted_now, _ = TrafficLog.objects.filter(created_at__gte=day_start, created_at__lt=day_end).delete()
        total_deleted = int(deleted_now or 0)

    batch.status = 'PURGED'
    batch.raw_rows_purged = (batch.raw_rows_purged or 0) + total_deleted
    batch.purged_at = timezone.now()
    batch.save(update_fields=['status', 'raw_rows_purged', 'purged_at'])
    return total_deleted


def run_vacuum_maintenance(full=False):
    """Ejecuta VACUUM (ANALYZE) o VACUUM FULL ANALYZE sobre detection_trafficlog fuera de transacción."""
    if not _is_postgres():
        return False
    prev_autocommit = connection.get_autocommit()
    try:
        connection.set_autocommit(True)
        with connection.cursor() as cur:
            cur.execute("SET statement_timeout = '0'")
            if full:
                cur.execute("VACUUM (FULL, ANALYZE) detection_trafficlog")
            else:
                cur.execute("VACUUM (ANALYZE) detection_trafficlog")
        return True
    finally:
        try:
            connection.set_autocommit(prev_autocommit)
        except Exception:
            pass


def cleanup_auxiliary_tables():
    """Mantenimiento liviano de tablas auxiliares efímeras (mensajes inline de Telegram > 14 días)."""
    try:
        from apps.notifications.models import TelegramCandidateMessage
        cutoff = timezone.now() - timedelta(days=14)
        TelegramCandidateMessage.objects.filter(created_at__lt=cutoff).delete()
    except Exception:
        pass


def consolidate_and_purge_pending_days(
    purge_raw=True,
    include_today_preview=False,
    triggered_by='celery_beat',
    vacuum=True,
    vacuum_full=False,
    retention_days=None,
    progress_cb=None,
):
    """
    Orquestador nocturno (00:00) y de puesta al día:
    1. Detecta todos los días cerrados (< hoy local) con datos en TrafficLog o SecurityEvent.
    2. Consolida cada día pendiente en las 6 tablas de hechos relacionales.
    3. Purga en lotes chicos los registros crudos de TrafficLog de los días ya consolidados
       respetando MITHRIL_RAW_RETENTION_DAYS (por defecto 0 = conservar solo el día en curso).
    4. Ejecuta VACUUM (ANALYZE) y registra auditoría inmutable en AuditTrail.
    """
    def _emit(msg):
        if progress_cb:
            try:
                progress_cb(msg)
            except Exception:
                pass

    today_local = timezone.localdate()
    if retention_days is None:
        retention_days = int(getattr(settings, 'MITHRIL_RAW_RETENTION_DAYS', 0))
    retention_days = max(0, int(retention_days))
    purge_before_date = today_local - timedelta(days=retention_days)

    candidate_dates = discover_unclosed_dates(include_today=include_today_preview)
    _emit(f"🗓️ Días detectados para revisión: {len(candidate_dates)} ({', '.join(d.isoformat() for d in candidate_dates) or 'ninguno'})")
    summary = {
        'days_consolidated': [],
        'days_purged': [],
        'total_raw_processed': 0,
        'total_raw_purged': 0,
        'errors': [],
        'vacuum_executed': False,
    }

    with _unlimited_statement_timeout():
        for target_date in candidate_dates:
            existing_batch = DailyRollupBatch.objects.filter(calendar_day_id=target_date).first()
            day_start, day_end = get_local_day_bounds(target_date)
            has_raw_rows = TrafficLog.objects.filter(created_at__gte=day_start, created_at__lt=day_end).exists()

            # Consolidar si nunca se consolidó, si falló antes, si es vista previa de hoy, o si todavía hay datos crudos nuevos
            needs_rollup = (
                target_date == today_local
                or existing_batch is None
                or existing_batch.status in ('PENDING', 'RUNNING', 'FAILED')
                or (existing_batch.status == 'PURGED' and has_raw_rows)
                or (existing_batch.status == 'COMPLETED' and has_raw_rows and existing_batch.raw_rows_processed == 0)
            )

            try:
                if needs_rollup:
                    _emit(f"📊 Consolidando {target_date.isoformat()}...")
                    batch = consolidate_day(target_date, triggered_by=triggered_by)
                    summary['days_consolidated'].append(target_date.isoformat())
                    summary['total_raw_processed'] += int(batch.raw_rows_processed or 0)
                    _emit(
                        f"   ✅ {target_date.isoformat()}: {batch.raw_rows_processed:,} crudos -> "
                        f"{batch.facts_generated} hechos ({batch.duration_seconds:.2f}s)"
                    )

                if purge_raw and target_date < purge_before_date and has_raw_rows:
                    _emit(f"🧹 Purgando tráfico crudo cerrado de {target_date.isoformat()} en lotes de 25,000...")
                    purged_cnt = purge_raw_traffic_for_day(target_date)
                    summary['days_purged'].append(target_date.isoformat())
                    summary['total_raw_purged'] += int(purged_cnt or 0)
                    _emit(f"   ✅ {target_date.isoformat()}: {purged_cnt:,} registros crudos eliminados.")
            except Exception as err:
                summary['errors'].append(f"{target_date.isoformat()}: {err}")
                _emit(f"   ❌ Error en {target_date.isoformat()}: {err}")

    cleanup_auxiliary_tables()

    if (summary['total_raw_purged'] > 0 or vacuum_full) and (vacuum or vacuum_full):
        try:
            _emit("🗜️ Ejecutando VACUUM FULL ANALYZE (compactando espacio en disco)..." if vacuum_full else "🗜️ Ejecutando VACUUM (ANALYZE)...")
            summary['vacuum_executed'] = run_vacuum_maintenance(full=vacuum_full)
        except Exception as vac_err:
            summary['errors'].append(f"VACUUM: {vac_err}")

    if summary['days_consolidated'] or summary['days_purged'] or summary['errors']:
        AuditTrail.objects.create(
            user=None,
            action='DAILY_WAREHOUSE_ROLLUP',
            target=f"Días: {len(summary['days_consolidated'])} consolidados / {len(summary['days_purged'])} purgados",
            details={
                'triggered_by': triggered_by,
                'retention_days': retention_days,
                **summary,
            },
        )

    return summary
