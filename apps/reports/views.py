import csv
import ipaddress
import json
from datetime import date, timedelta
from django.shortcuts import render, redirect
from django.contrib import messages
from django.db.models import Sum, Avg, Max, Count, Q
from django.http import HttpResponse, JsonResponse
from django.utils import timezone
from apps.core.permissions import mithril_permission_required
from .models import (
    AuditTrail,
    DimCalendarDay,
    DimCountry,
    DimProxy,
    DailyRollupBatch,
    DailyNodeTrafficFact,
    DailyHourlyTrafficFact,
    DailyCountryTrafficFact,
    DailySecurityRuleFact,
    DailyTopAttackerFact,
    DailyTopUriFact,
    SecurityDecisionFeedback,
)
from apps.detection.models import SecurityEvent, TrafficLog
from apps.detection.engine import extract_log_ip_meta, resolve_geoip, ISO_COUNTRY_GEO_MAP


def _country_display_name(code):
    cc = str(code or '').strip().upper()
    if not cc:
        return ''
    if cc == 'LAN':
        return 'Red Interna (LAN)'
    geo = ISO_COUNTRY_GEO_MAP.get(cc)
    if geo and len(geo) >= 2:
        return str(geo[1])
    return cc


def _get_available_countries():
    """Retorna lista dinámica de países presentes en Data Warehouse y Reputación de IPs (sin hardcodear)."""
    countries_map = {}
    for c in DimCountry.objects.all():
        code_u = str(c.code or '').strip().upper()
        if code_u:
            countries_map[code_u] = c.name or _country_display_name(code_u)
    try:
        from apps.mitigation.models import IpReputation
        for cc in IpReputation.objects.exclude(country_code='').values_list('country_code', flat=True).distinct():
            code_u = str(cc or '').strip().upper()
            if code_u and code_u not in countries_map:
                countries_map[code_u] = _country_display_name(code_u)
    except Exception:
        pass
    return sorted(
        [{'code': k, 'name': v} for k, v in countries_map.items()],
        key=lambda x: (x['code'] == 'XX', x['name'].lower()),
    )


MONTH_NAMES_ES = [
    (1, 'Enero'), (2, 'Febrero'), (3, 'Marzo'), (4, 'Abril'),
    (5, 'Mayo'), (6, 'Junio'), (7, 'Julio'), (8, 'Agosto'),
    (9, 'Septiembre'), (10, 'Octubre'), (11, 'Noviembre'), (12, 'Diciembre'),
]
MONTH_NAME_MAP = dict(MONTH_NAMES_ES)


def _format_bytes(num_bytes):
    val = float(num_bytes or 0)
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if val < 1024.0 or unit == 'TB':
            return f"{val:.2f} {unit}" if unit != 'B' else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.2f} TB"


def _build_historical_query_context(request):
    """
    Construye el contexto analítico completo para informes Diarios, Mensuales, Trimestrales,
    Anuales o por Rango consultando ÚNICAMENTE las tablas relacionales del Data Warehouse.
    """
    today_local = timezone.localdate()
    period = request.GET.get('period', 'monthly').strip().lower()
    if period not in ('daily', 'monthly', 'quarterly', 'annual', 'custom'):
        period = 'monthly'

    try:
        sel_year = int(request.GET.get('year', today_local.year))
    except ValueError:
        sel_year = today_local.year
    try:
        sel_month = max(1, min(12, int(request.GET.get('month', today_local.month))))
    except ValueError:
        sel_month = today_local.month
    try:
        sel_quarter = max(1, min(4, int(request.GET.get('quarter', ((today_local.month - 1) // 3) + 1))))
    except ValueError:
        sel_quarter = ((today_local.month - 1) // 3) + 1

    sel_proxy_id = request.GET.get('proxy_id', '').strip()
    sel_country = request.GET.get('country', '').strip().upper()
    raw_from = request.GET.get('date_from', '').strip()
    raw_to = request.GET.get('date_to', '').strip()

    cal_qs = DimCalendarDay.objects.all()
    period_label = ''

    if period == 'daily':
        start_d = today_local - timedelta(days=30)
        cal_qs = cal_qs.filter(date__gte=start_d, date__lte=today_local)
        period_label = f"Últimos 30 días ({start_d.isoformat()} → {today_local.isoformat()})"
    elif period == 'monthly':
        cal_qs = cal_qs.filter(year=sel_year, month=sel_month)
        period_label = f"{MONTH_NAME_MAP.get(sel_month, sel_month)} {sel_year}"
    elif period == 'quarterly':
        cal_qs = cal_qs.filter(year=sel_year, quarter=sel_quarter)
        period_label = f"Trimestre Q{sel_quarter} · {sel_year}"
    elif period == 'annual':
        cal_qs = cal_qs.filter(year=sel_year)
        period_label = f"Informe Anual {sel_year}"
    else:
        try:
            d_from = date.fromisoformat(raw_from) if raw_from else (today_local - timedelta(days=30))
        except ValueError:
            d_from = today_local - timedelta(days=30)
        try:
            d_to = date.fromisoformat(raw_to) if raw_to else today_local
        except ValueError:
            d_to = today_local
        if d_from > d_to:
            d_from, d_to = d_to, d_from
        raw_from, raw_to = d_from.isoformat(), d_to.isoformat()
        cal_qs = cal_qs.filter(date__gte=d_from, date__lte=d_to)
        period_label = f"Rango {raw_from} → {raw_to}"

    day_dates = list(cal_qs.values_list('date', flat=True))
    proxy_filter = {'proxy_id': int(sel_proxy_id)} if sel_proxy_id.isdigit() else {}

    node_facts_qs = DailyNodeTrafficFact.objects.filter(calendar_day_id__in=day_dates, **proxy_filter)
    hourly_facts_qs = DailyHourlyTrafficFact.objects.filter(calendar_day_id__in=day_dates, **proxy_filter)
    country_facts_qs = DailyCountryTrafficFact.objects.filter(calendar_day_id__in=day_dates, **proxy_filter)
    rule_facts_qs = DailySecurityRuleFact.objects.filter(calendar_day_id__in=day_dates, **proxy_filter)
    attacker_facts_qs = DailyTopAttackerFact.objects.filter(calendar_day_id__in=day_dates)
    uri_facts_qs = DailyTopUriFact.objects.filter(calendar_day_id__in=day_dates, **proxy_filter)

    sel_country_name = ''
    if sel_country:
        c_obj = DimCountry.objects.filter(code__iexact=sel_country).first()
        sel_country = c_obj.code if c_obj else sel_country
        sel_country_name = c_obj.name if c_obj else _country_display_name(sel_country)
        period_label = f"{period_label} · 🌍 {sel_country_name} ({sel_country})"
        country_facts_qs = country_facts_qs.filter(country_id__iexact=sel_country)
        attacker_facts_qs = attacker_facts_qs.filter(country_id__iexact=sel_country)

    if sel_country:
        c_kpis = country_facts_qs.aggregate(
            total_requests=Sum('total_requests'),
            total_bytes=Sum('bytes_sent'),
            threat_reqs=Sum('threat_requests'),
            days_with_data=Count('calendar_day_id', distinct=True),
        )
        a_kpis = attacker_facts_qs.aggregate(
            err_reqs=Sum('error_requests'),
            sec_events=Sum('security_events_count'),
            bans_created=Count('client_ip', filter=Q(was_banned=True), distinct=True),
        )
        kpis = {
            'total_requests': int(c_kpis['total_requests'] or 0),
            'total_bytes': int(c_kpis['total_bytes'] or 0),
            'total_bytes_human': _format_bytes(c_kpis['total_bytes'] or 0),
            'avg_latency': 0.0,
            'max_latency': 0.0,
            's2xx': max(0, int(c_kpis['total_requests'] or 0) - int(a_kpis['err_reqs'] or 0)),
            's3xx': 0,
            's4xx': int(a_kpis['err_reqs'] or 0),
            's5xx': 0,
            'errors_4xx_5xx': int(a_kpis['err_reqs'] or 0),
            'cf_reqs': 0,
            'direct_reqs': int(c_kpis['total_requests'] or 0) if sel_country != 'LAN' else 0,
            'lan_reqs': int(c_kpis['total_requests'] or 0) if sel_country == 'LAN' else 0,
            'threat_reqs': int(c_kpis['threat_reqs'] or 0),
            'sec_events': int(a_kpis['sec_events'] or 0),
            'ban_cands': 0,
            'bans_created': int(a_kpis['bans_created'] or 0),
            'blocked_hits': 0,
            'days_with_data': int(c_kpis['days_with_data'] or 0),
        }
    else:
        kpis_raw = node_facts_qs.aggregate(
            total_requests=Sum('total_requests'),
            total_bytes=Sum('total_bytes_sent'),
            avg_latency=Avg('avg_latency_ms'),
            max_latency=Max('max_latency_ms'),
            s2xx=Sum('status_2xx'),
            s3xx=Sum('status_3xx'),
            s4xx=Sum('status_4xx'),
            s5xx=Sum('status_5xx'),
            cf_reqs=Sum('cloudflare_requests'),
            direct_reqs=Sum('direct_public_requests'),
            lan_reqs=Sum('lan_requests'),
            threat_reqs=Sum('threat_requests'),
            sec_events=Sum('security_events_count'),
            ban_cands=Sum('ban_candidates_count'),
            bans_created=Sum('bans_created_count'),
            blocked_hits=Sum('blocked_attempts_count'),
            days_with_data=Count('calendar_day_id', distinct=True),
        )
        kpis = {
            'total_requests': int(kpis_raw['total_requests'] or 0),
            'total_bytes': int(kpis_raw['total_bytes'] or 0),
            'total_bytes_human': _format_bytes(kpis_raw['total_bytes'] or 0),
            'avg_latency': round(float(kpis_raw['avg_latency'] or 0.0), 2),
            'max_latency': round(float(kpis_raw['max_latency'] or 0.0), 2),
            's2xx': int(kpis_raw['s2xx'] or 0),
            's3xx': int(kpis_raw['s3xx'] or 0),
            's4xx': int(kpis_raw['s4xx'] or 0),
            's5xx': int(kpis_raw['s5xx'] or 0),
            'errors_4xx_5xx': int((kpis_raw['s4xx'] or 0) + (kpis_raw['s5xx'] or 0)),
            'cf_reqs': int(kpis_raw['cf_reqs'] or 0),
            'direct_reqs': int(kpis_raw['direct_reqs'] or 0),
            'lan_reqs': int(kpis_raw['lan_reqs'] or 0),
            'threat_reqs': int(kpis_raw['threat_reqs'] or 0),
            'sec_events': int(kpis_raw['sec_events'] or 0),
            'ban_cands': int(kpis_raw['ban_cands'] or 0),
            'bans_created': int(kpis_raw['bans_created'] or 0),
            'blocked_hits': int(kpis_raw['blocked_hits'] or 0),
            'days_with_data': int(kpis_raw['days_with_data'] or 0),
        }

    # Serie temporal (mes a mes en informe anual; día a día en los demás periodos)
    if sel_country:
        if period == 'annual':
            ts_raw = list(
                country_facts_qs.values('calendar_day__month')
                .annotate(reqs=Sum('total_requests'), threats=Sum('threat_requests'), bytes_s=Sum('bytes_sent'))
                .order_by('calendar_day__month')
            )
            ev_m_map = {
                r['calendar_day__month']: (int(r['errs'] or 0), int(r['events'] or 0), int(r['bans'] or 0))
                for r in attacker_facts_qs.values('calendar_day__month').annotate(
                    errs=Sum('error_requests'),
                    events=Sum('security_events_count'),
                    bans=Count('id', filter=Q(was_banned=True)),
                )
            }
            time_series = [
                {
                    'label': f"{MONTH_NAME_MAP.get(r['calendar_day__month'], r['calendar_day__month'])} {sel_year}",
                    'key': f"{sel_year}-{int(r['calendar_day__month']):02d}",
                    'reqs': int(r['reqs'] or 0),
                    'threats': int(r['threats'] or 0),
                    'events': ev_m_map.get(r['calendar_day__month'], (0, 0, 0))[1],
                    'errs': ev_m_map.get(r['calendar_day__month'], (0, 0, 0))[0],
                    'bytes_human': _format_bytes(r['bytes_s'] or 0),
                    'bans': ev_m_map.get(r['calendar_day__month'], (0, 0, 0))[2],
                }
                for r in ts_raw
            ]
        else:
            ts_raw = list(
                country_facts_qs.values('calendar_day_id')
                .annotate(reqs=Sum('total_requests'), threats=Sum('threat_requests'), bytes_s=Sum('bytes_sent'))
                .order_by('calendar_day_id')
            )
            ev_d_map = {
                r['calendar_day_id']: (int(r['errs'] or 0), int(r['events'] or 0), int(r['bans'] or 0))
                for r in attacker_facts_qs.values('calendar_day_id').annotate(
                    errs=Sum('error_requests'),
                    events=Sum('security_events_count'),
                    bans=Count('id', filter=Q(was_banned=True)),
                )
            }
            time_series = [
                {
                    'label': r['calendar_day_id'].isoformat(),
                    'key': r['calendar_day_id'].isoformat(),
                    'reqs': int(r['reqs'] or 0),
                    'threats': int(r['threats'] or 0),
                    'events': ev_d_map.get(r['calendar_day_id'], (0, 0, 0))[1],
                    'errs': ev_d_map.get(r['calendar_day_id'], (0, 0, 0))[0],
                    'bytes_human': _format_bytes(r['bytes_s'] or 0),
                    'bans': ev_d_map.get(r['calendar_day_id'], (0, 0, 0))[2],
                }
                for r in ts_raw
            ]
    elif period == 'annual':
        ts_raw = list(
            node_facts_qs.values('calendar_day__month')
            .annotate(
                reqs=Sum('total_requests'),
                threats=Sum('threat_requests'),
                events=Sum('security_events_count'),
                s4=Sum('status_4xx'),
                s5=Sum('status_5xx'),
                bytes_s=Sum('total_bytes_sent'),
                bans=Sum('bans_created_count'),
            )
            .order_by('calendar_day__month')
        )
        time_series = [
            {
                'label': f"{MONTH_NAME_MAP.get(r['calendar_day__month'], r['calendar_day__month'])} {sel_year}",
                'key': f"{sel_year}-{int(r['calendar_day__month']):02d}",
                'reqs': int(r['reqs'] or 0),
                'threats': int(r['threats'] or 0),
                'events': int(r['events'] or 0),
                'errs': int((r['s4'] or 0) + (r['s5'] or 0)),
                'bytes_human': _format_bytes(r['bytes_s'] or 0),
                'bans': int(r['bans'] or 0),
            }
            for r in ts_raw
        ]
    else:
        ts_raw = list(
            node_facts_qs.values('calendar_day_id')
            .annotate(
                reqs=Sum('total_requests'),
                threats=Sum('threat_requests'),
                events=Sum('security_events_count'),
                s4=Sum('status_4xx'),
                s5=Sum('status_5xx'),
                bytes_s=Sum('total_bytes_sent'),
                bans=Sum('bans_created_count'),
            )
            .order_by('calendar_day_id')
        )
        time_series = [
            {
                'label': r['calendar_day_id'].isoformat(),
                'key': r['calendar_day_id'].isoformat(),
                'reqs': int(r['reqs'] or 0),
                'threats': int(r['threats'] or 0),
                'events': int(r['events'] or 0),
                'errs': int((r['s4'] or 0) + (r['s5'] or 0)),
                'bytes_human': _format_bytes(r['bytes_s'] or 0),
                'bans': int(r['bans'] or 0),
            }
            for r in ts_raw
        ]

    max_ts_reqs = max([row['reqs'] for row in time_series], default=1) or 1
    for row in time_series:
        row['pct_bar'] = max(2, round((row['reqs'] / max_ts_reqs) * 100)) if row['reqs'] > 0 else 0

    # Desglose por Nodo Proxy (JOIN con DimProxy)
    if sel_country:
        by_proxy = list(
            country_facts_qs.values('proxy__id', 'proxy__name', 'proxy__ip_address', 'proxy__location_label')
            .annotate(
                reqs=Sum('total_requests'),
                bytes_s=Sum('bytes_sent'),
                threats=Sum('threat_requests'),
            )
            .order_by('-reqs')
        )
        for row in by_proxy:
            row['bytes_human'] = _format_bytes(row['bytes_s'] or 0)
            row['avg_lat'] = 0.0
            row['s2xx'] = row['reqs']
            row['s4xx'] = 0
            row['s5xx'] = 0
            row['cf_reqs'] = 0
            row['direct_reqs'] = row['reqs'] if sel_country != 'LAN' else 0
            row['lan_reqs'] = row['reqs'] if sel_country == 'LAN' else 0
            row['events'] = row['threats']
            row['blocked_hits'] = 0
    else:
        by_proxy = list(
            node_facts_qs.values('proxy__id', 'proxy__name', 'proxy__ip_address', 'proxy__location_label')
            .annotate(
                reqs=Sum('total_requests'),
                bytes_s=Sum('total_bytes_sent'),
                avg_lat=Avg('avg_latency_ms'),
                s2xx=Sum('status_2xx'),
                s4xx=Sum('status_4xx'),
                s5xx=Sum('status_5xx'),
                cf_reqs=Sum('cloudflare_requests'),
                direct_reqs=Sum('direct_public_requests'),
                lan_reqs=Sum('lan_requests'),
                threats=Sum('threat_requests'),
                events=Sum('security_events_count'),
                blocked_hits=Sum('blocked_attempts_count'),
            )
            .order_by('-reqs')
        )
        for row in by_proxy:
            row['bytes_human'] = _format_bytes(row['bytes_s'] or 0)
            row['avg_lat'] = round(float(row['avg_lat'] or 0.0), 2)

    # Curva horaria agregada (00..23h)
    hourly_map = {
        int(r['hour']): {
            'hour': int(r['hour']),
            'label': f"{int(r['hour']):02d}:00",
            'reqs': int(r['reqs'] or 0),
            'errs': int(r['errs'] or 0),
            'threats': int(r['threats'] or 0),
        }
        for r in hourly_facts_qs.values('hour').annotate(
            reqs=Sum('total_requests'),
            errs=Sum('error_4xx_5xx'),
            threats=Sum('threat_requests'),
        )
    }
    hourly_series = [
        hourly_map.get(h, {'hour': h, 'label': f"{h:02d}:00", 'reqs': 0, 'errs': 0, 'threats': 0})
        for h in range(24)
    ]
    max_hr_reqs = max([r['reqs'] for r in hourly_series], default=1) or 1
    for r in hourly_series:
        r['pct_bar'] = max(2, round((r['reqs'] / max_hr_reqs) * 100)) if r['reqs'] > 0 else 0

    # Top Países (JOIN con DimCountry)
    top_countries = list(
        country_facts_qs.values('country__code', 'country__name')
        .annotate(
            reqs=Sum('total_requests'),
            threats=Sum('threat_requests'),
            bytes_s=Sum('bytes_sent'),
        )
        .order_by('-reqs')[:15]
    )
    for row in top_countries:
        row['bytes_human'] = _format_bytes(row['bytes_s'] or 0)

    # Top Reglas de Seguridad (JOIN con DimSecurityRule)
    top_rules = list(
        rule_facts_qs.values('rule_dim__code', 'rule_dim__name', 'rule_dim__category', 'severity')
        .annotate(
            events=Sum('events_count'),
            attackers=Sum('unique_attacker_ips'),
        )
        .order_by('-events')[:15]
    )

    # Top IPs Atacantes del periodo (JOIN con DimCountry)
    top_attackers = list(
        attacker_facts_qs.values('client_ip', 'country__code', 'country__name')
        .annotate(
            reqs=Sum('total_requests'),
            errs=Sum('error_requests'),
            events=Sum('security_events_count'),
            max_risk=Max('max_risk_score'),
            days_seen=Count('calendar_day_id', distinct=True),
            banned_days=Count('id', filter=Q(was_banned=True)),
        )
        .order_by('-events', '-errs', '-reqs')[:20]
    )

    # Top Rutas URI (JOIN con DimProxy)
    top_uris = list(
        uri_facts_qs.values('http_method', 'uri_path', 'proxy__name')
        .annotate(
            reqs=Sum('total_requests'),
            errs=Sum('error_requests'),
            threats=Sum('threat_requests'),
        )
        .order_by('-threats', '-errs', '-reqs')[:20]
    )

    # Opciones dinámicas de filtros (sin años ni nodos hardcodeados)
    available_years = sorted(
        set(DimCalendarDay.objects.values_list('year', flat=True).distinct()) | {today_local.year},
        reverse=True,
    )
    available_proxies = list(DimProxy.objects.all())
    available_countries = list(DimCountry.objects.order_by('name'))
    recent_batches = list(DailyRollupBatch.objects.select_related('calendar_day').order_by('-calendar_day_id')[:15])

    return {
        'period': period,
        'period_label': period_label,
        'sel_year': sel_year,
        'sel_month': sel_month,
        'sel_quarter': sel_quarter,
        'sel_proxy_id': sel_proxy_id,
        'sel_country': sel_country,
        'sel_country_name': sel_country_name,
        'date_from': raw_from,
        'date_to': raw_to,
        'available_years': available_years,
        'month_choices': MONTH_NAMES_ES,
        'quarter_choices': [(1, 'Q1 (Ene–Mar)'), (2, 'Q2 (Abr–Jun)'), (3, 'Q3 (Jul–Sep)'), (4, 'Q4 (Oct–Dic)')],
        'available_proxies': available_proxies,
        'available_countries': available_countries,
        'kpis': kpis,
        'time_series': time_series,
        'by_proxy': by_proxy,
        'hourly_series': hourly_series,
        'top_countries': top_countries,
        'top_rules': top_rules,
        'top_attackers': top_attackers,
        'top_uris': top_uris,
        'recent_batches': recent_batches,
    }


@mithril_permission_required('can_view_reports')
def historical_reports_view(request):
    ctx = _build_historical_query_context(request)
    return render(request, 'reports/historical.html', ctx)


@mithril_permission_required('can_view_reports')
def charts_dashboard_view(request):
    """
    Sección visual interactiva de Gráficos Estadísticos + Dataset de Aprendizaje IA/ML
    (alimentada 100% por el Data Warehouse relacional y SecurityDecisionFeedback).
    """
    ctx = _build_historical_query_context(request)

    # Analítica del dataset etiquetado (Falsos Positivos descartados vs Ataques Confirmados)
    fb_qs = SecurityDecisionFeedback.objects.select_related('rule_dim', 'proxy', 'country', 'reviewer_user')
    if ctx['sel_proxy_id'].isdigit():
        fb_qs = fb_qs.filter(proxy_id=int(ctx['sel_proxy_id']))
    if ctx.get('sel_country'):
        fb_qs = fb_qs.filter(country_id__iexact=ctx['sel_country'])

    fb_counts_raw = {
        r['decision_label']: int(r['cnt'])
        for r in fb_qs.values('decision_label').annotate(cnt=Count('id'))
    }
    tp_cnt = fb_counts_raw.get('TRUE_POSITIVE', 0)
    fp_cnt = fb_counts_raw.get('FALSE_POSITIVE', 0)
    rev_cnt = fb_counts_raw.get('REVOKED_FALSE_POSITIVE', 0)
    total_fb = tp_cnt + fp_cnt + rev_cnt
    precision_pct = round((tp_cnt / total_fb) * 100.0, 1) if total_fb > 0 else 0.0

    # Desglose por regla de seguridad para identificar reglas con falsos positivos
    fb_by_rule = list(
        fb_qs.values('rule_dim__code', 'rule_dim__name')
        .annotate(
            total=Count('id'),
            tp=Count('id', filter=Q(decision_label='TRUE_POSITIVE')),
            fp=Count('id', filter=Q(decision_label__in=['FALSE_POSITIVE', 'REVOKED_FALSE_POSITIVE'])),
        )
        .order_by('-fp', '-total')[:10]
    )
    for row in fb_by_rule:
        row['code'] = row['rule_dim__code'] or 'MANUAL/HEUR'
        row['name'] = row['rule_dim__name'] or 'Sin regla asociada'
        row['fp_rate'] = round((row['fp'] / row['total']) * 100.0, 1) if row['total'] else 0.0

    fb_by_source = {
        r['decision_source']: int(r['cnt'])
        for r in fb_qs.values('decision_source').annotate(cnt=Count('id'))
    }
    recent_feedbacks = list(fb_qs.order_by('-created_at')[:25])

    ctx['ml_stats'] = {
        'total': total_fb,
        'true_positives': tp_cnt,
        'false_positives': fp_cnt,
        'revoked': rev_cnt,
        'precision_pct': precision_pct,
        'by_rule': fb_by_rule,
        'by_source': fb_by_source,
    }
    ctx['recent_feedbacks'] = recent_feedbacks
    ctx['charts_payload'] = {
        'time_series': ctx['time_series'],
        'hourly_series': ctx['hourly_series'],
        'kpis': ctx['kpis'],
        'by_proxy': ctx['by_proxy'],
        'top_countries': ctx['top_countries'],
        'top_rules': ctx['top_rules'],
        'ml_stats': ctx['ml_stats'],
    }
    return render(request, 'reports/charts.html', ctx)


@mithril_permission_required('can_export_reports')
def export_ml_jsonl_view(request):
    """
    Exporta el dataset supervisado SecurityDecisionFeedback en formato JSONL
    (1 registro JSON por línea), estándar listo para entrenar agentes IA/ML.
    """
    response = HttpResponse(content_type='application/x-ndjson; charset=utf-8')
    response['Content-Disposition'] = 'attachment; filename="mithril_ml_feedback_dataset.jsonl"'

    qs = SecurityDecisionFeedback.objects.select_related('proxy', 'country', 'rule_dim').order_by('-created_at')[:20000]
    lines = []
    for fb in qs:
        sample = {
            'id': fb.id,
            'timestamp': timezone.localtime(fb.created_at).isoformat(),
            'date': fb.calendar_day_id.isoformat(),
            'label': fb.decision_label,
            'is_attack': fb.decision_label == 'TRUE_POSITIVE',
            'source': fb.decision_source,
            'reviewer': fb.reviewer_label,
            'operator_note': fb.operator_note,
            'ban_duration_hours': fb.ban_duration_hours,
            'features': {
                'client_ip': fb.client_ip,
                'is_cloudflare': fb.is_cloudflare,
                'is_local_ip': fb.is_local_ip,
                'country_code': fb.country_id or 'XX',
                'proxy_name': fb.proxy.name if fb.proxy else '',
                'rule_code': fb.rule_dim.code if fb.rule_dim else '',
                'rule_category': fb.rule_dim.category if fb.rule_dim else '',
                'http_method': fb.http_method,
                'host_header': fb.host_header,
                'uri_path': fb.uri_path,
                'query_params': fb.query_params,
                'decoded_payload': fb.decoded_payload,
                'status_code': fb.status_code,
                'bytes_sent': fb.bytes_sent,
                'latency_ms': fb.latency_ms,
                'user_agent': fb.user_agent,
                'referer': fb.referer,
                'matched_payload': fb.matched_payload,
                'risk_score': fb.risk_score_at_decision,
                'total_violations': fb.total_violations_at_decision,
                'headers': fb.request_headers_snapshot,
                'recent_uris': fb.recent_uris_sample,
            },
        }
        lines.append(json.dumps(sample, ensure_ascii=False))
    response.write('\n'.join(lines))
    return response


@mithril_permission_required('can_export_reports')
def trigger_rollup_view(request):
    """Lanza la consolidación diaria en paralelo en mithril-worker (sin bloquear mithril-web)."""
    if request.method != 'POST':
        return redirect('reports:historical')

    include_today = 'include_today' in request.POST
    purge_raw = 'no_purge' not in request.POST

    try:
        from .tasks import run_midnight_daily_rollup_task
        run_midnight_daily_rollup_task.delay(
            triggered_by=f"web_ui:{request.user.username}",
            include_today_preview=include_today,
            purge_raw=purge_raw,
        )
        messages.success(
            request,
            "⚡ Consolidación diaria relacional encolada en mithril-worker en segundo plano. Actualiza en unos segundos para ver los lotes completados.",
        )
    except Exception as exc:
        messages.error(request, f"❌ No se pudo encolar el proceso en Celery Worker: {exc}")

    return redirect('reports:historical')


@mithril_permission_required('can_view_reports')
def reports_index_view(request):
    search_ip = request.GET.get('ip', '').strip()
    search_uri = request.GET.get('uri', '').strip()
    search_status = request.GET.get('status', '').strip()
    search_country = request.GET.get('country', '').strip()
    hide_local = request.GET.get('hide_local', '0') == '1'

    is_exact_ip = False
    if search_ip:
        try:
            ipaddress.ip_address(search_ip)
            is_exact_ip = True
        except ValueError:
            is_exact_ip = False

    search_country_code = ''
    search_country_label = ''
    if search_country:
        sc_up = search_country.upper()
        c_dim = DimCountry.objects.filter(Q(code__iexact=sc_up) | Q(name__iexact=search_country)).first()
        if c_dim:
            search_country_code = c_dim.code
            search_country_label = f"{c_dim.name} ({c_dim.code})"
        elif len(sc_up) <= 4 and sc_up.isalpha():
            search_country_code = sc_up
            search_country_label = f"{_country_display_name(sc_up)} ({sc_up})"
        else:
            search_country_label = search_country

    traffic_qs = TrafficLog.objects.select_related('node').all()
    if search_ip:
        if is_exact_ip:
            traffic_qs = traffic_qs.filter(client_ip=search_ip)
        else:
            traffic_qs = traffic_qs.filter(client_ip__icontains=search_ip)
    elif hide_local and search_country_code != 'LAN':
        traffic_qs = (
            traffic_qs.exclude(client_ip__startswith='192.168.')
            .exclude(client_ip__startswith='10.')
            .exclude(client_ip__startswith='127.')
            .exclude(client_ip__startswith='169.254.')
        )
    if search_country:
        if search_country_code:
            traffic_qs = traffic_qs.filter(country_code__iexact=search_country_code)
        else:
            traffic_qs = traffic_qs.filter(
                Q(country_code__iexact=search_country) | Q(country_name__icontains=search_country)
            )
    if search_uri:
        traffic_qs = traffic_qs.filter(uri__icontains=search_uri)
    if search_status.isdigit():
        traffic_qs = traffic_qs.filter(status_code=int(search_status))

    def _is_private(ip):
        if not ip:
            return False
        s = str(ip).strip()
        if s.startswith(('127.', '10.', '192.168.', '169.254.')):
            return True
        if s.startswith('172.'):
            parts = s.split('.')
            if len(parts) >= 2 and parts[1].isdigit():
                sec = int(parts[1])
                if 16 <= sec <= 31:
                    return True
        return False

    total_traffic_count = traffic_qs.count()
    traffic_limit = 250 if (search_ip or search_country) else 100
    recent_traffic = list(traffic_qs[:traffic_limit])
    for log in recent_traffic:
        meta = extract_log_ip_meta(log.client_ip, log.raw_headers)
        if not meta['is_cloudflare'] and meta['real_client_ip'] and log.client_ip != meta['real_client_ip']:
            log.client_ip = meta['real_client_ip']
        log.is_cloudflare = meta['is_cloudflare']
        log.cloudflare_ip = meta['cloudflare_ip']
        log.real_client_ip = meta['real_client_ip']
        log.is_own_public_ip = meta.get('is_own_public_ip', False)
        log.connection_ip = log.cloudflare_ip if (log.is_cloudflare and log.cloudflare_ip) else log.client_ip
        log.is_real_ip_local = _is_private(log.real_client_ip)
        log.is_local_ip = log.is_real_ip_local or (not log.is_cloudflare and _is_private(log.client_ip))
        if log.is_local_ip:
            log.country_code = 'LAN'
            log.country_name = 'Red Interna (LAN)'
        elif log.is_own_public_ip or meta.get('cf_country'):
            geo = resolve_geoip(
                log.real_client_ip or log.client_ip,
                cf_country=meta.get('cf_country', ''),
                allow_network=False,
            )
            log.country_code = geo['country_code']
            log.country_name = geo['country_name']
        log.is_direct_public_ip = meta.get('is_direct_public_ip', (not log.is_cloudflare and not log.is_local_ip and not log.is_own_public_ip))

    # Filtrar también Auditoría e Incidentes de Seguridad cuando se investiga una IP específica
    audit_qs = AuditTrail.objects.select_related('user')
    events_qs = SecurityEvent.objects.select_related('rule', 'node')
    ip_forensic_summary = None

    if search_ip:
        audit_qs = audit_qs.filter(target__icontains=search_ip)
        if is_exact_ip:
            events_qs = events_qs.filter(client_ip=search_ip)
        else:
            events_qs = events_qs.filter(client_ip__icontains=search_ip)

        from apps.mitigation.models import ActiveBan, IpReputation
        ban_obj = ActiveBan.objects.filter(client_ip=search_ip).select_related('approved_by').first() if is_exact_ip else None
        rep_obj = IpReputation.objects.filter(client_ip=search_ip).first() if is_exact_ip else None
        hist_qs = DailyTopAttackerFact.objects.filter(client_ip=search_ip) if is_exact_ip else DailyTopAttackerFact.objects.filter(client_ip__icontains=search_ip)
        hist_rows = list(hist_qs.select_related('country').order_by('-calendar_day_id')[:30])
        for h in hist_rows:
            h.normal_requests = max(0, int(h.total_requests or 0) - int(h.error_requests or 0))
        fb_qs = SecurityDecisionFeedback.objects.filter(client_ip=search_ip) if is_exact_ip else SecurityDecisionFeedback.objects.filter(client_ip__icontains=search_ip)
        fb_rows = list(fb_qs.select_related('rule_dim', 'proxy').order_by('-created_at')[:20])
        hist_total_reqs = sum(int(h.total_requests or 0) for h in hist_rows)
        hist_total_errs = sum(int(h.error_requests or 0) for h in hist_rows)
        ip_forensic_summary = {
            'ip': search_ip,
            'ban': ban_obj,
            'reputation': rep_obj,
            'historical_days': hist_rows,
            'historical_total_reqs': hist_total_reqs,
            'historical_total_errors': hist_total_errs,
            'historical_normal_reqs': max(0, hist_total_reqs - hist_total_errs),
            'historical_total_events': sum(int(h.security_events_count or 0) for h in hist_rows),
            'feedbacks': fb_rows,
        }

    if search_country:
        from apps.mitigation.models import IpReputation
        if search_country_code:
            country_rep_ips = list(
                IpReputation.objects.filter(country_code__iexact=search_country_code)
                .values_list('client_ip', flat=True)[:2000]
            )
            events_qs = events_qs.filter(
                Q(details__country_code__iexact=search_country_code)
                | Q(details__cf_country__iexact=search_country_code)
                | Q(client_ip__in=country_rep_ips)
            )
        else:
            events_qs = events_qs.filter(
                Q(details__country_name__icontains=search_country)
                | Q(details__country_code__iexact=search_country)
            )

    audit_records = list(audit_qs[:100 if search_ip else 50])
    recent_events = list(events_qs[:150 if (search_ip or search_country) else 50])
    for ev in recent_events:
        ev_d = ev.details if isinstance(ev.details, dict) else {}
        meta = extract_log_ip_meta(ev.client_ip, ev_d)
        ev.is_cloudflare = meta['is_cloudflare']
        ev.cloudflare_ip = meta['cloudflare_ip']
        ev.real_client_ip = meta['real_client_ip']
        ev.req_method = ev_d.get('http_method', '')
        ev.req_uri = ev_d.get('uri', '')
        ev.req_status = ev_d.get('status_code', '')
        ev.req_log_id = ev_d.get('log_id')

    consolidated_days_count = DailyRollupBatch.objects.filter(status__in=('COMPLETED', 'PURGED')).count()
    available_countries = _get_available_countries()

    return render(request, 'reports/index.html', {
        'audit_records': audit_records,
        'recent_events': recent_events,
        'recent_traffic': recent_traffic,
        'total_traffic_count': total_traffic_count,
        'consolidated_days_count': consolidated_days_count,
        'ip_forensic_summary': ip_forensic_summary,
        'available_countries': available_countries,
        'search_ip': search_ip,
        'search_uri': search_uri,
        'search_status': search_status,
        'search_country': search_country_code or search_country,
        'search_country_label': search_country_label,
        'hide_local': hide_local,
    })


@mithril_permission_required('can_export_reports')
def export_csv_view(request):
    data_type = request.GET.get('type', 'audit')
    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="mithril_{data_type}_export.csv"'

    writer = csv.writer(response)

    if data_type == 'ml_feedback':
        writer.writerow([
            'ID', 'Fecha', 'Etiqueta', 'Es Ataque', 'Origen Decisión', 'Operador',
            'IP Cliente', 'País', 'Proxy', 'Regla', 'Método', 'Host', 'URI',
            'Query', 'HTTP Status', 'User-Agent', 'Payload Coincidente', 'Score Riesgo', 'Nota'
        ])
        for fb in SecurityDecisionFeedback.objects.select_related('proxy', 'country', 'rule_dim').order_by('-created_at')[:10000]:
            writer.writerow([
                fb.id,
                timezone.localtime(fb.created_at).strftime('%Y-%m-%d %H:%M:%S'),
                fb.decision_label,
                1 if fb.decision_label == 'TRUE_POSITIVE' else 0,
                fb.decision_source,
                fb.reviewer_label,
                fb.client_ip,
                fb.country_id or 'XX',
                fb.proxy.name if fb.proxy else '',
                fb.rule_dim.code if fb.rule_dim else '',
                fb.http_method,
                fb.host_header,
                fb.uri_path,
                fb.query_params,
                fb.status_code,
                fb.user_agent,
                fb.matched_payload,
                fb.risk_score_at_decision,
                fb.operator_note,
            ])
    elif data_type == 'historical':
        ctx = _build_historical_query_context(request)
        writer.writerow(['Periodo', 'Peticiones', 'Errores 4xx/5xx', 'Peticiones Maliciosas', 'Eventos Seguridad', 'Bloqueos Creados', 'Volumen'])
        for row in ctx['time_series']:
            writer.writerow([
                row['label'],
                row['reqs'],
                row['errs'],
                row['threats'],
                row['events'],
                row['bans'],
                row['bytes_human'],
            ])
    elif data_type == 'events':
        writer.writerow(['ID', 'Fecha', 'Severidad', 'IP Atacante', 'Regla', 'Carga Coincidente', 'Nodo'])
        events_qs = SecurityEvent.objects.select_related('rule', 'node').all()
        exp_ip = request.GET.get('ip', '').strip()
        exp_country = request.GET.get('country', '').strip().upper()
        if exp_ip:
            events_qs = events_qs.filter(client_ip__icontains=exp_ip)
        if exp_country:
            from apps.mitigation.models import IpReputation
            c_ips = list(IpReputation.objects.filter(country_code__iexact=exp_country).values_list('client_ip', flat=True)[:2000])
            events_qs = events_qs.filter(
                Q(details__country_code__iexact=exp_country)
                | Q(details__cf_country__iexact=exp_country)
                | Q(client_ip__in=c_ips)
            )
        events = events_qs[:2000]
        for e in events:
            writer.writerow([
                e.id,
                timezone.localtime(e.created_at).strftime('%Y-%m-%d %H:%M:%S'),
                e.severity,
                e.client_ip,
                e.rule.name if e.rule else 'Heurística',
                e.matched_payload,
                e.node.name if e.node else 'Direct'
            ])
    elif data_type == 'traffic':
        writer.writerow(['ID', 'Fecha', 'IP Cliente', 'País', 'Método', 'URI', 'Query', 'Código HTTP', 'Bytes', 'Latencia (ms)', 'User-Agent', 'Nodo Proxy'])
        logs_qs = TrafficLog.objects.select_related('node').all()
        exp_ip = request.GET.get('ip', '').strip()
        exp_uri = request.GET.get('uri', '').strip()
        exp_status = request.GET.get('status', '').strip()
        exp_country = request.GET.get('country', '').strip()
        if exp_ip:
            try:
                ipaddress.ip_address(exp_ip)
                logs_qs = logs_qs.filter(client_ip=exp_ip)
            except ValueError:
                logs_qs = logs_qs.filter(client_ip__icontains=exp_ip)
        if exp_uri:
            logs_qs = logs_qs.filter(uri__icontains=exp_uri)
        if exp_status.isdigit():
            logs_qs = logs_qs.filter(status_code=int(exp_status))
        if exp_country:
            if len(exp_country) <= 4 and exp_country.isalpha():
                logs_qs = logs_qs.filter(country_code__iexact=exp_country)
            else:
                logs_qs = logs_qs.filter(Q(country_code__iexact=exp_country) | Q(country_name__icontains=exp_country))
        logs = logs_qs[:5000]
        for l in logs:
            writer.writerow([
                l.id,
                timezone.localtime(l.created_at).strftime('%Y-%m-%d %H:%M:%S'),
                l.client_ip,
                l.country_name or l.country_code,
                l.http_method,
                l.uri,
                l.query_params,
                l.status_code,
                l.bytes_sent,
                l.latency_ms,
                l.user_agent,
                l.node.name if l.node else 'Direct'
            ])
    else:
        writer.writerow(['ID', 'Fecha', 'Usuario', 'Acción', 'Objetivo', 'Detalles', 'IP Origen'])
        records = AuditTrail.objects.select_related('user').all()[:2000]
        for r in records:
            writer.writerow([
                r.id,
                timezone.localtime(r.created_at).strftime('%Y-%m-%d %H:%M:%S'),
                r.user.username if r.user else 'Sistema',
                r.action,
                r.target,
                json.dumps(r.details),
                r.ip_address
            ])

    return response


@mithril_permission_required('can_export_reports')
def export_json_view(request):
    data_type = request.GET.get('type', 'audit')

    if data_type == 'ml_feedback':
        records = list(
            SecurityDecisionFeedback.objects.select_related('proxy', 'country', 'rule_dim').values(
                'id', 'created_at', 'decision_label', 'decision_source', 'reviewer_label',
                'operator_note', 'ban_duration_hours', 'client_ip', 'country_id',
                'proxy__name', 'rule_dim__code', 'http_method', 'host_header', 'uri_path',
                'query_params', 'decoded_payload', 'status_code', 'user_agent',
                'matched_payload', 'risk_score_at_decision', 'recent_uris_sample',
            )[:5000]
        )
        return JsonResponse({'export_type': 'ml_feedback', 'count': len(records), 'records': records})
    elif data_type == 'historical':
        ctx = _build_historical_query_context(request)
        return JsonResponse({
            'export_type': 'historical_warehouse',
            'period': ctx['period'],
            'period_label': ctx['period_label'],
            'kpis': ctx['kpis'],
            'time_series': ctx['time_series'],
            'by_proxy': ctx['by_proxy'],
            'hourly_series': ctx['hourly_series'],
            'top_countries': ctx['top_countries'],
            'top_rules': ctx['top_rules'],
            'top_attackers': ctx['top_attackers'],
            'top_uris': ctx['top_uris'],
        })
    elif data_type == 'events':
        events = list(SecurityEvent.objects.select_related('rule', 'node').values(
            'id', 'created_at', 'severity', 'client_ip', 'matched_payload', 'details', 'node__name', 'rule__name'
        )[:1000])
        return JsonResponse({'export_type': 'events', 'records': events})
    else:
        records = list(AuditTrail.objects.select_related('user').values(
            'id', 'created_at', 'user__username', 'action', 'target', 'details', 'ip_address'
        )[:1000])
        return JsonResponse({'export_type': 'audit', 'records': records})
