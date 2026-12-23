import html
import json
import math
import re
import signal
import threading
import time
import urllib.parse
import requests
from datetime import timedelta
from django.db import close_old_connections, transaction
from django.utils import timezone
from apps.nodes.models import ProxyNode
from apps.detection.models import TrafficLog, SecurityEvent
from apps.detection.engine import (
    is_cloudflare_ip,
    is_own_infrastructure_ip,
    get_ip_block_protection,
    extract_log_ip_meta,
    invalidate_reputation_cache,
    resolve_geoip,
    ISO_COUNTRY_GEO_MAP,
)
from apps.mitigation.models import BanCandidate, ActiveBan, IpReputation, NodeBanSync
from apps.reports.models import AuditTrail
from apps.reports.warehouse import record_security_decision_feedback
from .models import TelegramConfig, TelegramRecipient, TelegramCandidateMessage
from .services import (
    _clean_token,
    _resolve_bot_token,
    _post_telegram_message,
    edit_telegram_message,
    build_candidate_alert_html,
    build_candidate_keyboard,
    build_revoke_keyboard,
    _resolve_candidate_block_protection,
    record_discovered_chat_from_update,
    sync_candidate_telegram_messages,
)


_STOP_REQUESTED = False
_STOP_EVENT = threading.Event()
_POLL_SESSION_LOCK = threading.Lock()
_POLL_SESSION = None


def _sleep_interruptible(seconds):
    """Espera interrumpible instantáneamente cuando llega SIGTERM/SIGINT."""
    _STOP_EVENT.wait(timeout=max(0.0, float(seconds)))


def _signal_handler(signum, frame):
    global _STOP_REQUESTED
    _STOP_REQUESTED = True
    _STOP_EVENT.set()
    with _POLL_SESSION_LOCK:
        sess = _POLL_SESSION
    if sess is not None:
        try:
            sess.close()
        except Exception:
            pass


def _answer_callback_query(bot_token, callback_query_id, text='', show_alert=False):
    if not bot_token or not callback_query_id:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{bot_token}/answerCallbackQuery",
            json={
                'callback_query_id': str(callback_query_id),
                'text': str(text or '')[:195],
                'show_alert': bool(show_alert),
            },
            timeout=6,
        )
    except Exception:
        pass


def _register_bot_commands(bot_token):
    try:
        requests.post(
            f"https://api.telegram.org/bot{bot_token}/setMyCommands",
            json={
                'commands': [
                    {'command': 'pendientes', 'description': 'Candidatos pendientes'},
                    {'command': 'vaciar_candidatos', 'description': 'Vaciar candidatos'},
                    {'command': 'bloqueados', 'description': 'IPs bloqueadas activas'},
                    {'command': 'estado', 'description': 'Estado de proxies y SOC'},
                    {'command': 'ayuda', 'description': 'Guía de comandos'},
                ]
            },
            timeout=8,
        )
    except Exception:
        pass


def _build_clear_candidates_warning(total_pending):
    """
    Construye el mensaje de advertencia y confirmación obligatoria en 2 pasos antes de vaciar
    la cola de candidatos pendientes desde Telegram.
    """
    cnt = int(total_pending or 0)
    html_text = (
        f"⚠️ <b>ADVERTENCIA — VACIAR COLA DE CANDIDATOS</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━\n"
        f"Estás por marcar como <b>DESCARTADOS</b> todos los candidatos pendientes actuales: <b>{cnt}</b>.\n\n"
        f"• Las <b>IPs bloqueadas activas</b> NO se verán afectadas.\n"
        f"• Los registros quedarán auditados y visibles en <code>/mitigation/dismissed/</code>.\n"
        f"• Esta acción descarta de forma masiva toda la cola pendiente.\n\n"
        f"❓ <b>¿Deseas realizar esta operación?</b>"
    )
    plain_text = (
        f"ADVERTENCIA: Estás por descartar {cnt} candidato(s) pendiente(s). "
        f"Las IPs bloqueadas activas NO se verán afectadas. ¿Deseas continuar?"
    )
    markup = {
        'inline_keyboard': [
            [
                {'text': f'✅ Sí, vaciar ({cnt})', 'callback_data': 'cands:clear_confirm'},
                {'text': '❌ Cancelar', 'callback_data': 'cands:clear_cancel'},
            ]
        ]
    }
    return html_text, plain_text, markup


def _cleanup_cleared_candidates_async(cleared_rows, actor_label):
    """Registra snapshots de feedback acotados y desactiva botones antiguos en Telegram sin bloquear el bot."""
    def _worker():
        close_old_connections()
        try:
            for cand_id, client_ip, reason_txt, trig_ev_id in cleared_rows[:40]:
                try:
                    ev_obj = SecurityEvent.objects.filter(id=trig_ev_id).first() if trig_ev_id else None
                    cand_obj = BanCandidate.objects.filter(id=cand_id).first()
                    record_security_decision_feedback(
                        decision_label='FALSE_POSITIVE',
                        client_ip=client_ip,
                        decision_source='TELEGRAM_BOT',
                        candidate=cand_obj,
                        security_event=ev_obj,
                        reviewer_label=actor_label,
                        operator_note=f"Vaciado masivo de candidatos vía Telegram por {actor_label} ({str(reason_txt or '')[:160]})",
                    )
                except Exception:
                    pass

            cand_ids = [r[0] for r in cleared_rows]
            if cand_ids:
                recent_msgs = list(
                    TelegramCandidateMessage.objects.filter(candidate_id__in=cand_ids)
                    .order_by('-id')[:30]
                )
                seen_cands = set()
                for tm in recent_msgs:
                    if tm.candidate_id in seen_cands:
                        continue
                    seen_cands.add(tm.candidate_id)
                    sync_candidate_telegram_messages(
                        candidate_id=tm.candidate_id,
                        resolution_badge_html=f"🧹 <b>DESCARTADO (Vaciado masivo)</b> por <b>{html.escape(actor_label)}</b> vía Telegram",
                        reply_markup={'inline_keyboard': []},
                    )
        except Exception as e:
            print(f"[Mithril Telegram Bot] Error en limpieza post-vaciado: {e}", flush=True)
        finally:
            close_old_connections()

    threading.Thread(target=_worker, daemon=True).start()


def _format_actor_label(from_user, recipient_obj=None):
    first = (from_user.get('first_name') or '').strip() if isinstance(from_user, dict) else ''
    last = (from_user.get('last_name') or '').strip() if isinstance(from_user, dict) else ''
    uname = (from_user.get('username') or '').strip() if isinstance(from_user, dict) else ''
    full = f"{first} {last}".strip()
    if full and uname:
        return f"{full} (@{uname})"
    if full:
        return full
    if uname:
        return f"@{uname}"
    if recipient_obj:
        return recipient_obj.name
    return f"ID:{from_user.get('id', '?')}" if isinstance(from_user, dict) else "Operador Telegram"


def _resolve_actor_permissions(from_user, chat_id):
    """
    Determina si quien toca un botón o escribe un comando está registrado y tiene permiso
    para ejecutar bloqueos/descartes (can_manage_bans).
    Soporta tanto chats privados como grupos SOC registrados.
    """
    user_id = str((from_user or {}).get('id') or '').strip()
    chat_str = str(chat_id or '').strip()

    user_rec = TelegramRecipient.objects.filter(chat_id=user_id, is_active=True).first() if user_id else None
    chat_rec = (
        TelegramRecipient.objects.filter(chat_id=chat_str, is_active=True).first()
        if (chat_str and chat_str != user_id)
        else None
    )

    is_known = bool(user_rec or chat_rec)
    can_manage = bool((user_rec and user_rec.can_manage_bans) or (chat_rec and chat_rec.can_manage_bans))
    actor_label = _format_actor_label(from_user, user_rec or chat_rec)
    return is_known, can_manage, actor_label, (user_rec or chat_rec)


def _format_duration_label(hours):
    if hours <= 0:
        return "Permanente"
    if hours == 24:
        return "24 horas"
    if hours == 168:
        return "7 días"
    if hours % 24 == 0:
        return f"{hours // 24} días"
    return f"{hours} horas"


def _build_forensic_dossier_html(candidate):
    """
    Construye la vista forense COMPLETA del ataque (reconstrucción Raw HTTP, payload decodificado,
    metadatos Cloudflare/GeoIP, reglas disparadas y últimas peticiones) para mostrar in-place
    en el mismo mensaje de Telegram sin ensuciar el chat.
    """
    ip_str = candidate.client_ip
    rep = IpReputation.objects.filter(client_ip=ip_str).first()
    events = list(
        SecurityEvent.objects.filter(client_ip=ip_str)
        .select_related('rule', 'node')
        .order_by('-created_at')[:5]
    )
    logs = list(
        TrafficLog.objects.filter(client_ip=ip_str)
        .select_related('node')
        .order_by('-created_at')[:6]
    )

    trigger_ev = candidate.trigger_event or (events[0] if events else None)
    ev_details = trigger_ev.details if (trigger_ev and isinstance(trigger_ev.details, dict)) else {}
    primary_log = logs[0] if logs else None

    status_map = {
        'PENDING': '⏳ PENDIENTE DE DECISIÓN',
        'APPROVED': '🛑 BLOQUEADO',
        'DISMISSED': '🗑️ DESCARTADO',
    }
    st_lbl = status_map.get(candidate.status, candidate.status)
    country = (
        (primary_log.country_name or primary_log.country_code)
        if primary_log
        else (ev_details.get('country_name') or ev_details.get('country_code') or (rep.country_code if rep else 'Desconocido'))
    )
    city = (
        primary_log.city
        if (primary_log and primary_log.city and primary_log.city != '-')
        else (ev_details.get('city') or '')
    )
    geo_str = f"{country} · {city}" if (city and city not in ('-', country)) else country
    node_lbl = (
        (trigger_ev.node.name if (trigger_ev and trigger_ev.node) else '')
        or (primary_log.node.name if (primary_log and primary_log.node) else '')
        or ev_details.get('node')
        or 'Direct'
    )

    # Reconstrucción de la petición HTTP que detonó el ataque
    req_method = (ev_details.get('http_method') or (primary_log.http_method if primary_log else 'GET')).upper()
    req_uri = ev_details.get('uri') or (primary_log.uri if primary_log else '/')
    req_query = ev_details.get('query_params') or ev_details.get('query') or (primary_log.query_params if primary_log else '')
    req_status = ev_details.get('status_code') if ev_details.get('status_code') is not None else (primary_log.status_code if primary_log else '-')
    req_ua = (ev_details.get('user_agent') or ev_details.get('agent') or (primary_log.user_agent if primary_log else '')).strip() or '(Sin User-Agent)'
    req_ref = (ev_details.get('referer') or (primary_log.referer if primary_log else '')).strip()
    req_hdrs = ev_details.get('headers') if isinstance(ev_details.get('headers'), dict) else (primary_log.raw_headers if (primary_log and isinstance(primary_log.raw_headers, dict)) else {})
    req_host = str(req_hdrs.get('Host') or req_hdrs.get('host') or '').strip()
    req_body = str(req_hdrs.get('body_snippet') or '').strip()
    full_path = f"{req_uri}?{req_query}" if req_query else req_uri
    try:
        decoded_path = urllib.parse.unquote_plus(urllib.parse.unquote_plus(full_path))
    except Exception:
        decoded_path = full_path

    raw_http_lines = [f"{req_method} {full_path[:220]} HTTP/1.1"]
    if req_host:
        raw_http_lines.append(f"Host: {req_host[:90]}")
    raw_http_lines.append(f"User-Agent: {req_ua[:120]}")
    if req_ref and req_ref != '-':
        raw_http_lines.append(f"Referer: {req_ref[:110]}")
    if ev_details.get('is_cloudflare') and ev_details.get('cloudflare_ip'):
        raw_http_lines.append(f"CF-Edge: {ev_details.get('cloudflare_ip')} | Ray: {ev_details.get('cf_ray') or '-'}")
    raw_http_lines.append(f"HTTP Response: {req_status}")
    if req_body:
        raw_http_lines.append(f"Body: {req_body[:180]}")

    lines = [
        f"🔎 <b>DETALLE COMPLETO DEL ATAQUE — Candidato #{candidate.id}</b>",
        "━━━━━━━━━━━━━━━━━━━━━━",
        f"🌐 <b>IP Atacante:</b> <code>{html.escape(str(ip_str))}</code> ({html.escape(str(geo_str))})",
        f"📡 <b>Proxy:</b> {html.escape(str(node_lbl))} · <b>Score:</b> <code>{candidate.accumulated_score}/100</code> · <b>Infracciones:</b> <code>{rep.total_violations if rep else len(events)}</code>",
        f"📌 <b>Estado:</b> {st_lbl}",
        "",
        "<b>📥 Petición HTTP Capturada:</b>",
        f"<pre>{html.escape(chr(10).join(raw_http_lines))}</pre>",
    ]

    if decoded_path != full_path:
        lines.append(f"🔓 <b>Payload Decodificado:</b> <code>{html.escape(decoded_path[:220])}</code>")

    if events:
        lines.append("\n<b>🚨 Reglas Detonadas:</b>")
        for ev in events:
            ts = timezone.localtime(ev.created_at).strftime('%H:%M:%S')
            rcode = ev.rule.code if ev.rule else 'HEURÍSTICA'
            payload = (ev.matched_payload or '')[:115]
            lines.append(f"• <code>{ts}</code> <b>[{html.escape(rcode)}]</b> {html.escape(payload)}")

    if logs:
        lines.append("\n<b>📋 Últimas Peticiones de esta IP:</b>")
        for lg in logs[:5]:
            ts = timezone.localtime(lg.created_at).strftime('%H:%M:%S')
            q = f"?{lg.query_params}" if lg.query_params else ""
            path = f"{lg.uri}{q}"[:75]
            lines.append(
                f"• <code>{ts}</code> <code>{html.escape(lg.http_method)} {lg.status_code} {html.escape(path)}</code>"
            )

    block_prot = _resolve_candidate_block_protection(candidate)
    if block_prot['protected']:
        prot_title = block_prot['short_label'].replace('🛡️ ', '') or 'IP Protegida'
        lines.append(f"\n🛡️ <b>{html.escape(prot_title)}:</b> Bloqueo inhabilitado (solo inspección forense y descarte).")

    lines.append("━━━━━━━━━━━━━━━━━━━━━━")
    if candidate.status == 'PENDING':
        lines.append(
            "👇 Puedes descartar el evento o volver al resumen:"
            if block_prot['protected']
            else "👇 Decide abajo o vuelve al resumen:"
        )
    return "\n".join(lines)[:3950]


def _country_flag_emoji(code):
    cc = str(code or '').strip().upper()
    if cc == 'LAN':
        return '🏠'
    if len(cc) == 2 and cc.isascii() and cc.isalpha():
        return ''.join(chr(0x1F1E6 + ord(ch) - ord('A')) for ch in cc)
    return '🌐'


def _extract_ban_actor(ban):
    if ban.approved_by_id and ban.approved_by:
        return ban.approved_by.username
    m = re.search(r'\[Aprobado vía Telegram por ([^\]]+)\]', str(ban.reason or ''))
    if m:
        return m.group(1).strip()
    return 'Sistema'


def _clean_ban_reason(ban, latest_ev=None):
    if latest_ev and latest_ev.rule:
        r_name = str(latest_ev.rule.name or latest_ev.rule.code).strip()
        if len(r_name) > 64:
            r_name = r_name[:61].rstrip() + '…'
        return f"[{latest_ev.rule.code}] {r_name}"

    raw = str(ban.reason or '').strip()
    raw = re.sub(r'\s*\[Aprobado vía Telegram por [^\]]+\]', '', raw)
    raw = re.sub(r'\s*\(Vía Cloudflare Edge:[^)]+\)', '', raw)
    m_regla = re.search(r'Regla:\s*(.+)$', raw)
    if m_regla:
        raw = m_regla.group(1).strip().rstrip('.')
    if not raw:
        raw = 'Bloqueo de seguridad'
    if len(raw) > 68:
        raw = raw[:65].rstrip() + '…'
    return raw


def _fetch_all_active_bans_enriched():
    """
    Expira bloqueos vencidos y carga TODOS los ActiveBan activos enriquecidos en lote
    (país/bandera, motivo limpio, sincronización en proxies, intentos repelidos y último evento).
    """
    now_ts = timezone.now()
    ActiveBan.objects.filter(is_active=True, expires_at__isnull=False, expires_at__lte=now_ts).update(is_active=False)

    bans = list(
        ActiveBan.objects.filter(is_active=True)
        .select_related('approved_by')
        .prefetch_related('sync_records', 'sync_records__node')
        .order_by('-banned_at')
    )
    if not bans:
        return [], {
            'total': 0,
            'perm': 0,
            'temp': 0,
            'total_repelled': 0,
            'fully_synced': 0,
        }

    ip_list = [b.client_ip for b in bans]
    rep_map = {
        r.client_ip: r
        for r in IpReputation.objects.filter(client_ip__in=ip_list)
    }
    latest_ev_map = {}
    for ev in (
        SecurityEvent.objects.filter(client_ip__in=ip_list)
        .select_related('rule', 'node')
        .order_by('-created_at')[:500]
    ):
        if ev.client_ip not in latest_ev_map:
            latest_ev_map[ev.client_ip] = ev

    items = []
    perm_cnt = 0
    temp_cnt = 0
    total_repelled = 0
    fully_synced = 0

    for idx, b in enumerate(bans, start=1):
        ip_str = str(b.client_ip)
        rep = rep_map.get(ip_str)
        ev = latest_ev_map.get(ip_str)
        ev_d = ev.details if (ev and isinstance(ev.details, dict)) else {}

        cc = (
            (rep.country_code if (rep and rep.country_code) else '')
            or str(ev_d.get('country_code') or ev_d.get('cf_country') or '')
        ).strip().upper()
        cname = str(ev_d.get('country_name') or '').strip()
        if not cc or not cname:
            geo = resolve_geoip(ip_str, cf_country=cc, allow_network=False)
            cc = cc or str(geo.get('country_code') or '').upper()
            cname = cname or str(geo.get('country_name') or '')
        if not cname and cc in ISO_COUNTRY_GEO_MAP:
            cname = ISO_COUNTRY_GEO_MAP[cc][1]
        if cc == 'LAN':
            cname = 'LAN Interna'
        country_label = cname or cc or 'Desconocido'
        flag = _country_flag_emoji(cc)

        is_perm = b.expires_at is None
        if is_perm:
            perm_cnt += 1
            exp_short = '♾️ Perm.'
            exp_full = 'Permanente'
        else:
            temp_cnt += 1
            exp_dt_str = timezone.localtime(b.expires_at).strftime('%d/%m %H:%M')
            exp_short = f'⏳ {exp_dt_str}'
            exp_full = timezone.localtime(b.expires_at).strftime('%Y-%m-%d %H:%M')

        banned_short = timezone.localtime(b.banned_at).strftime('%d/%m %H:%M')
        banned_full = timezone.localtime(b.banned_at).strftime('%Y-%m-%d %H:%M:%S')
        hits = int(b.blocked_attempts or 0)
        total_repelled += hits

        syncs = list(b.sync_records.all())
        sync_total = len(syncs)
        sync_ok = sum(1 for s in syncs if s.is_synced)
        if sync_total == 0 or sync_ok == sync_total:
            fully_synced += 1
        sync_badge = f'✅ {sync_ok}/{sync_total}' if (sync_total > 0 and sync_ok == sync_total) else (f'⏳ {sync_ok}/{sync_total}' if sync_total > 0 else '➖ 0/0')

        items.append({
            'idx': idx,
            'ban': b,
            'id': b.id,
            'ip': ip_str,
            'flag': flag,
            'country_code': cc,
            'country_label': country_label,
            'is_perm': is_perm,
            'exp_short': exp_short,
            'exp_full': exp_full,
            'banned_short': banned_short,
            'banned_full': banned_full,
            'hits': hits,
            'syncs': syncs,
            'sync_ok': sync_ok,
            'sync_total': sync_total,
            'sync_badge': sync_badge,
            'short_reason': _clean_ban_reason(b, ev),
            'actor': _extract_ban_actor(b),
            'latest_ev': ev,
            'risk_score': rep.current_risk_score if rep else 100,
            'violations': rep.total_violations if rep else (1 if ev else 0),
        })

    stats = {
        'total': len(items),
        'perm': perm_cnt,
        'temp': temp_cnt,
        'total_repelled': total_repelled,
        'fully_synced': fully_synced,
    }
    return items, stats


_BAN_ITEM_DIVIDER = "\n┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈┈\n"


def _format_ban_item_block(item):
    hits_str = f"🛡️ <b>{item['hits']:,}</b> rep." if item['hits'] > 0 else "🛡️ 0 rep."
    return (
        f"🛑 <b>#{item['idx']}</b> · <code>{html.escape(item['ip'])}</code> · {item['flag']} {html.escape(item['country_label'])}\n"
        f"├ {item['exp_short']} · 🗓 <code>{item['banned_short']}</code>\n"
        f"├ {hits_str} · 📡 {item['sync_badge']}\n"
        f"└ 🎯 <i>{html.escape(item['short_reason'])}</i>"
    )


def _build_compact_ban_buttons(items_slice, page=1):
    """Genera botones compactos (2 por fila para IPv4, 1 para IPv6) amigables para móvil."""
    rows = []
    cur_row = []
    for it in items_slice:
        ip_lbl = it['ip']
        if len(ip_lbl) > 18:
            ip_lbl = ip_lbl[:15] + '…'
        btn = {'text': f"🔎 #{it['idx']} {ip_lbl}", 'callback_data': f"ban:detail:{it['id']}:{page}"}
        if len(it['ip']) > 16:
            if cur_row:
                rows.append(cur_row)
                cur_row = []
            rows.append([btn])
        else:
            cur_row.append(btn)
            if len(cur_row) == 2:
                rows.append(cur_row)
                cur_row = []
    if cur_row:
        rows.append(cur_row)
    return rows


def _send_full_active_bans_report(bot_token, chat_id, thread_id='', can_manage=False):
    """
    Envía el reporte COMPLETO, ordenado y vistoso de TODAS las IPs bloqueadas activas.
    Divide automáticamente en partes numeradas (Parte 1/N, 2/N...) si supera los 3,550 chars
    para garantizar que JAMÁS se recorte ni se pierda ningún bloqueo activo.
    """
    items, stats = _fetch_all_active_bans_enriched()
    if not items:
        _post_telegram_message(
            bot_token,
            chat_id,
            "✅ <b>Sin bloqueos activos.</b>\nActualmente no hay ninguna IP bloqueada en el firewall de los proxies.",
            "Sin bloqueos activos.",
            thread_id=thread_id,
        )
        return

    max_chunk_chars = 3350
    sep_len = len(_BAN_ITEM_DIVIDER)
    chunks = []
    cur_chunk = []
    cur_len = 0
    for it in items:
        block = _format_ban_item_block(it)
        block_len = len(block) + sep_len
        if cur_chunk and (cur_len + block_len) > max_chunk_chars:
            chunks.append(cur_chunk)
            cur_chunk = [(it, block)]
            cur_len = block_len
        else:
            cur_chunk.append((it, block))
            cur_len += block_len
    if cur_chunk:
        chunks.append(cur_chunk)

    total_parts = len(chunks)
    ts_str = timezone.localtime().strftime('%Y-%m-%d %H:%M:%S %Z')

    for p_idx, chunk in enumerate(chunks, start=1):
        first_num = chunk[0][0]['idx']
        last_num = chunk[-1][0]['idx']

        if p_idx == 1:
            header_lines = [
                f"🛑 <b>REPORTE DE BLOQUEOS ACTIVOS — MITHRIL SIEM</b>",
                "━━━━━━━━━━━━━━━━━━━━━━",
                f"📊 <b>Activos:</b> <code>{stats['total']}</code> (♾️ {stats['perm']} Perm · ⏳ {stats['temp']} Temp)",
                f"🛡️ <b>Intentos repelidos FW:</b> <code>{stats['total_repelled']:,}</code> · 📡 <b>Sync:</b> <code>{stats['fully_synced']}/{stats['total']}</code>",
            ]
            if total_parts == 1:
                header_lines.append(f"📋 <b>Mostrando TODOS:</b> <code>#{first_num} – #{last_num}</code> de <code>{stats['total']}</code>")
            else:
                header_lines.append(f"📄 <b>Parte {p_idx}/{total_parts}</b> · Bloqueos <code>#{first_num} – #{last_num}</code> de <code>{stats['total']}</code>")
            header_lines.append("━━━━━━━━━━━━━━━━━━━━━━")
        else:
            header_lines = [
                f"🛑 <b>BLOQUEOS ACTIVOS — Parte {p_idx}/{total_parts}</b> (<code>#{first_num} – #{last_num}</code> de <code>{stats['total']}</code>)",
                "━━━━━━━━━━━━━━━━━━━━━━",
            ]

        body_blocks = [blk for _, blk in chunk]
        msg_lines = header_lines + [_BAN_ITEM_DIVIDER.join(body_blocks)]

        reply_markup = None
        if p_idx == total_parts:
            msg_lines.extend([
                "",
                "━━━━━━━━━━━━━━━━━━━━━━",
                f"⏱️ <i>{html.escape(ts_str)}</i>",
            ])
            kb_rows = []
            if stats['total'] <= 6:
                kb_rows.extend(_build_compact_ban_buttons(items, page=1))
                kb_rows.append([{'text': '🔄 Actualizar Reporte', 'callback_data': 'bans:all'}])
            else:
                kb_rows.append([
                    {'text': '🔎 Inspeccionar / Revocar IP', 'callback_data': 'bans:manage:1'},
                    {'text': '🔄 Actualizar', 'callback_data': 'bans:all'},
                ])
            reply_markup = {'inline_keyboard': kb_rows}

        html_text = "\n".join(msg_lines)[:4050]
        _post_telegram_message(
            bot_token,
            chat_id,
            html_text,
            html_text,
            thread_id=thread_id,
            reply_markup=reply_markup,
        )
        if p_idx < total_parts:
            time.sleep(0.08)


def _build_manage_bans_page(page=1, page_size=8, can_manage=False):
    """Construye la vista paginada interactiva para inspeccionar o revocar cualquier bloqueo activo."""
    items, stats = _fetch_all_active_bans_enriched()
    if not items:
        return (
            "✅ <b>Sin bloqueos activos.</b>\nLa lista del firewall está limpia.",
            {'inline_keyboard': [[{'text': '🔄 Actualizar', 'callback_data': 'bans:manage:1'}]]},
        )

    total_pages = max(1, math.ceil(len(items) / page_size))
    page = max(1, min(total_pages, int(page or 1)))
    start = (page - 1) * page_size
    page_items = items[start:start + page_size]

    lines = [
        f"🔎 <b>GESTIÓN DE BLOQUEOS ACTIVOS ({stats['total']})</b>",
        "━━━━━━━━━━━━━━━━━━━━━━",
        f"📊 ♾️ {stats['perm']} Perm · ⏳ {stats['temp']} Temp · 🛡️ <code>{stats['total_repelled']:,}</code> repelidos",
        f"📄 <b>Página {page}/{total_pages}</b> · Mostrando <code>#{page_items[0]['idx']} – #{page_items[-1]['idx']}</code>",
        "━━━━━━━━━━━━━━━━━━━━━━",
        _BAN_ITEM_DIVIDER.join(_format_ban_item_block(it) for it in page_items),
        "━━━━━━━━━━━━━━━━━━━━━━",
        "👇 Toca una IP para ver su análisis completo o revocarla:",
    ]

    kb_rows = _build_compact_ban_buttons(page_items, page=page)

    nav_row = []
    if page > 1:
        nav_row.append({'text': '◀️ Ant.', 'callback_data': f'bans:manage:{page - 1}'})
    nav_row.append({'text': f'📄 {page}/{total_pages}', 'callback_data': f'bans:manage:{page}'})
    if page < total_pages:
        nav_row.append({'text': 'Sig. ▶️', 'callback_data': f'bans:manage:{page + 1}'})
    if total_pages > 1:
        kb_rows.append(nav_row)

    kb_rows.append([
        {'text': f'📋 Enviar TODOS ({stats["total"]})', 'callback_data': 'bans:all'},
        {'text': '🔄 Refrescar', 'callback_data': f'bans:manage:{page}'},
    ])
    return "\n".join(lines)[:4050], {'inline_keyboard': kb_rows}


def _build_ban_forensic_detail_html(ban):
    """Construye la ficha forense completa de una IP bloqueada para verla in-place en Telegram."""
    ip_str = str(ban.client_ip)
    rep = IpReputation.objects.filter(client_ip=ip_str).first()
    events = list(
        SecurityEvent.objects.filter(client_ip=ip_str)
        .select_related('rule', 'node')
        .order_by('-created_at')[:5]
    )
    logs = list(
        TrafficLog.objects.filter(client_ip=ip_str)
        .select_related('node')
        .order_by('-created_at')[:5]
    )
    syncs = list(ban.sync_records.select_related('node').all())

    latest_ev = events[0] if events else None
    ev_d = latest_ev.details if (latest_ev and isinstance(latest_ev.details, dict)) else {}
    cc = (
        (rep.country_code if (rep and rep.country_code) else '')
        or str(ev_d.get('country_code') or ev_d.get('cf_country') or '')
    ).strip().upper()
    geo = resolve_geoip(ip_str, cf_country=cc, allow_network=False)
    cc = cc or str(geo.get('country_code') or '').upper()
    cname = str(ev_d.get('country_name') or geo.get('country_name') or cc or 'Desconocido')
    city = str(ev_d.get('city') or geo.get('city') or '').strip()
    geo_lbl = f"{_country_flag_emoji(cc)} {cname}" + (f" · {city}" if (city and city not in ('-', cname)) else '')

    exp_lbl = timezone.localtime(ban.expires_at).strftime('%Y-%m-%d %H:%M') if ban.expires_at else '♾️ Permanente'
    banned_lbl = timezone.localtime(ban.banned_at).strftime('%Y-%m-%d %H:%M:%S')
    last_hit_lbl = timezone.localtime(ban.last_blocked_attempt_at).strftime('%d/%m %H:%M:%S') if ban.last_blocked_attempt_at else 'Sin reintentos'
    actor = _extract_ban_actor(ban)

    lines = [
        f"🔬 <b>DETALLE DE IP BLOQUEADA (#{ban.id})</b>",
        "━━━━━━━━━━━━━━━━━━━━━━",
        f"🌐 <b>IP:</b> <code>{html.escape(ip_str)}</code>",
        f"📍 <b>Origen:</b> {html.escape(geo_lbl)}",
        f"📅 <b>Bloqueada:</b> <code>{banned_lbl}</code>",
        f"⏱️ <b>Expiración:</b> <code>{html.escape(exp_lbl)}</code>",
        f"👤 <b>Aprobado por:</b> <b>{html.escape(actor)}</b>",
        f"🛡️ <b>Repelidos FW:</b> <code>{int(ban.blocked_attempts or 0):,}</code> (Último: <code>{last_hit_lbl}</code>)",
        f"🎯 <b>Motivo:</b> {html.escape(_clean_ban_reason(ban, latest_ev))}",
    ]

    if syncs:
        sync_parts = []
        for s in syncs:
            icon = '✅' if s.is_synced else '⏳'
            shits = f" ({s.blocked_hits} rep.)" if (s.blocked_hits or 0) > 0 else ""
            sync_parts.append(f"{icon} {html.escape(s.node.name)}{shits}")
        lines.append(f"📡 <b>Proxies:</b> {' · '.join(sync_parts)}")

    if events:
        lines.append("\n<b>🚨 Últimos Ataques Detectados:</b>")
        for ev in events[:4]:
            ts = timezone.localtime(ev.created_at).strftime('%d/%m %H:%M')
            rcode = ev.rule.code if ev.rule else 'HEUR'
            payload = (ev.matched_payload or '')[:95]
            lines.append(f"• <code>{ts}</code> <b>[{html.escape(rcode)}]</b> {html.escape(payload)}")

    if logs:
        lines.append("\n<b>📋 Últimas Peticiones Capturadas:</b>")
        for lg in logs[:4]:
            ts = timezone.localtime(lg.created_at).strftime('%H:%M:%S')
            q = f"?{lg.query_params}" if lg.query_params else ''
            path = f"{lg.uri}{q}"[:72]
            lines.append(f"• <code>{ts}</code> <code>{html.escape(lg.http_method)} {lg.status_code} {html.escape(path)}</code>")

    lines.append("━━━━━━━━━━━━━━━━━━━━━━")
    return "\n".join(lines)[:3950]


def _handle_callback_query(bot_token, cq):
    cq_id = cq.get('id')
    data = str(cq.get('data') or '').strip()
    from_user = cq.get('from') or {}
    msg = cq.get('message') or {}
    chat = msg.get('chat') or {}
    chat_id = str(chat.get('id') or '')
    message_id = msg.get('message_id')
    thread_id = str(msg.get('message_thread_id') or '') if msg.get('is_topic_message') else ''

    if not data or not chat_id:
        _answer_callback_query(bot_token, cq_id)
        return

    is_known, can_manage, actor_label, _ = _resolve_actor_permissions(from_user, chat_id)
    if not is_known:
        _answer_callback_query(
            bot_token,
            cq_id,
            "⛔ No estás registrado en Mithril SIEM. Pide al administrador agregarte en /notifications/telegram/.",
            show_alert=True,
        )
        return

    parts = data.split(':')

    # 1. VER ATAQUE COMPLETO (EDITA EL MISMO MENSAJE IN-PLACE SIN GENERAR MENSAJES NUEVOS EN EL CHAT)
    if len(parts) == 3 and parts[0] == 'cand' and parts[1] == 'info':
        try:
            cand_id = int(parts[2])
        except ValueError:
            _answer_callback_query(bot_token, cq_id, "Candidato inválido.")
            return

        candidate = BanCandidate.objects.select_related('trigger_event', 'trigger_event__rule', 'trigger_event__node').filter(id=cand_id).first()
        if not candidate:
            _answer_callback_query(bot_token, cq_id, "Candidato no encontrado.", show_alert=True)
            return

        dossier_html = _build_forensic_dossier_html(candidate)
        allow_block = not bool(_resolve_candidate_block_protection(candidate)['protected'])
        markup = (
            build_candidate_keyboard(
                candidate.id,
                can_manage_bans=can_manage,
                include_info_btn=False,
                include_back_btn=True,
                allow_block=allow_block,
            )
            if candidate.status == 'PENDING'
            else None
        )
        edited = False
        if message_id:
            edited = edit_telegram_message(
                bot_token=bot_token,
                chat_id=chat_id,
                message_id=int(message_id),
                html_text=dossier_html,
                reply_markup=markup,
            )
        if not edited:
            ok, _, new_msg_id = _post_telegram_message(
                bot_token=bot_token,
                chat_id=chat_id,
                html_text=dossier_html,
                plain_text=f"Detalle Completo Candidato #{candidate.id} - IP {candidate.client_ip}",
                thread_id=thread_id,
                reply_markup=markup,
            )
            if ok and new_msg_id and candidate.status == 'PENDING':
                try:
                    TelegramCandidateMessage.objects.update_or_create(
                        candidate_id=candidate.id,
                        chat_id=chat_id,
                        message_id=int(new_msg_id),
                        defaults={'rendered_html': dossier_html},
                    )
                except Exception:
                    pass
        _answer_callback_query(bot_token, cq_id, "🔎 Vista forense completa desplegada.")
        return

    # 1B. VOLVER AL RESUMEN COMPACTO IN-PLACE
    if len(parts) == 3 and parts[0] == 'cand' and parts[1] == 'summary':
        try:
            cand_id = int(parts[2])
        except ValueError:
            _answer_callback_query(bot_token, cq_id, "Candidato inválido.")
            return

        candidate = BanCandidate.objects.select_related('trigger_event', 'trigger_event__rule', 'trigger_event__node').filter(id=cand_id).first()
        if not candidate:
            _answer_callback_query(bot_token, cq_id, "Candidato no encontrado.", show_alert=True)
            return

        ev = candidate.trigger_event
        ev_details = ev.details if (ev and isinstance(ev.details, dict)) else {}
        summary_html, _, _ = build_candidate_alert_html(
            candidate=candidate,
            last_event=ev,
            is_cf=bool(ev_details.get('is_cloudflare')),
            cf_node_ip=ev_details.get('cloudflare_ip', ''),
            country_name=ev_details.get('country_name', ''),
            node_name=ev.node.name if (ev and ev.node) else ev_details.get('node', ''),
        )
        allow_block = not bool(_resolve_candidate_block_protection(candidate, last_event=ev)['protected'])
        markup = (
            build_candidate_keyboard(candidate.id, can_manage_bans=can_manage, allow_block=allow_block)
            if candidate.status == 'PENDING'
            else None
        )
        if message_id:
            edit_telegram_message(bot_token, chat_id, int(message_id), summary_html, reply_markup=markup)
        _answer_callback_query(bot_token, cq_id, "⬅️ Vista resumida.")
        return

    # 2. APROBAR BLOQUEO CON DURACIÓN (24h / 7d / Permanente)
    if len(parts) == 4 and parts[0] == 'cand' and parts[1] == 'ban':
        if not can_manage:
            _answer_callback_query(
                bot_token,
                cq_id,
                "⛔ No tienes permiso para ejecutar bloqueos. Habilita 'Puede Bloquear' en Mithril SIEM.",
                show_alert=True,
            )
            return

        try:
            cand_id = int(parts[2])
            duration_hours = int(parts[3])
            if duration_hours < 0 or duration_hours > 8760:
                duration_hours = 24
        except ValueError:
            _answer_callback_query(bot_token, cq_id, "Parámetros inválidos.")
            return

        candidate = BanCandidate.objects.select_related('trigger_event', 'trigger_event__rule').filter(id=cand_id).first()
        if not candidate:
            _answer_callback_query(bot_token, cq_id, "Candidato no encontrado.", show_alert=True)
            return

        if candidate.status != 'PENDING':
            st_txt = "ya fue bloqueado" if candidate.status == 'APPROVED' else "ya fue descartado"
            _answer_callback_query(bot_token, cq_id, f"ℹ️ Este candidato {st_txt} previamente.", show_alert=True)
            if message_id:
                sync_candidate_telegram_messages(
                    candidate.id,
                    f"ℹ️ <b>Candidato ya procesado ({candidate.status})</b>",
                    reply_markup={'inline_keyboard': []},
                )
            return

        ip_str = candidate.client_ip
        if is_cloudflare_ip(ip_str):
            ev_details = candidate.trigger_event.details if (candidate.trigger_event and isinstance(candidate.trigger_event.details, dict)) else {}
            meta = extract_log_ip_meta(ip_str, ev_details)
            real_ip = meta.get('real_client_ip')
            if real_ip and not is_cloudflare_ip(real_ip):
                ip_str = real_ip

        block_prot = get_ip_block_protection(ip_str)
        if block_prot['protected']:
            _answer_callback_query(
                bot_token,
                cq_id,
                f"🛡️ Bloqueo inhabilitado: {block_prot['reason']}"[:195],
                show_alert=True,
            )
            return

        if IpReputation.objects.filter(client_ip=ip_str, status='WHITELISTED').exists():
            _answer_callback_query(
                bot_token,
                cq_id,
                f"🛡️ Protección activa: {ip_str} está en Lista Blanca y no puede bloquearse.",
                show_alert=True,
            )
            return

        now_ts = timezone.now()
        expires_at = now_ts + timedelta(hours=duration_hours) if duration_hours > 0 else None
        dur_label = _format_duration_label(duration_hours)
        reason_full = f"{candidate.suggested_reason} [Aprobado vía Telegram por {actor_label}]"

        ban, _ = ActiveBan.objects.update_or_create(
            client_ip=ip_str,
            defaults={
                'reason': reason_full,
                'approved_by': None,
                'banned_at': now_ts,
                'expires_at': expires_at,
                'is_active': True,
                'revoked_at': None,
                'revoked_by': None,
            },
        )

        candidate.status = 'APPROVED'
        candidate.reviewed_by = None
        candidate.reviewed_at = now_ts
        candidate.save(update_fields=['status', 'reviewed_by', 'reviewed_at'])

        IpReputation.objects.filter(client_ip=ip_str).update(status='BANNED')
        invalidate_reputation_cache(ip_str)

        active_nodes = list(ProxyNode.objects.all())
        for node in active_nodes:
            NodeBanSync.objects.update_or_create(
                ban=ban,
                node=node,
                defaults={'is_synced': False},
            )

        AuditTrail.objects.create(
            user=None,
            action='APPROVE_BAN_TELEGRAM',
            target=f"IP: {ip_str}",
            details={
                'candidate_id': candidate.id,
                'duration_hours': duration_hours,
                'duration_label': dur_label,
                'telegram_actor': actor_label,
                'telegram_user_id': str(from_user.get('id', '')),
                'telegram_chat_id': chat_id,
                'reason': candidate.suggested_reason,
            },
        )
        record_security_decision_feedback(
            decision_label='TRUE_POSITIVE',
            client_ip=ip_str,
            decision_source='TELEGRAM_BOT',
            candidate=candidate,
            security_event=candidate.trigger_event,
            reviewer_label=actor_label,
            operator_note=candidate.suggested_reason,
            ban_duration_hours=duration_hours,
        )

        _answer_callback_query(
            bot_token,
            cq_id,
            f"🛑 IP {ip_str} bloqueada ({dur_label}). Sincronizando en {len(active_nodes)} proxy(s).",
        )

        stamp_html = (
            f"✅ <b>BLOQUEADO ({html.escape(dur_label)})</b> por <b>{html.escape(actor_label)}</b> vía Telegram\n"
            f"📡 Orden distribuida a <code>{len(active_nodes)}</code> proxy(s) Nginx."
        )
        # Asegurar que el mensaje clickeado quede registrado aunque no hubiera estado en tabla
        if message_id and not TelegramCandidateMessage.objects.filter(candidate_id=candidate.id, chat_id=chat_id, message_id=int(message_id)).exists():
            TelegramCandidateMessage.objects.create(
                candidate_id=candidate.id,
                chat_id=chat_id,
                message_id=int(message_id),
                rendered_html=html.escape(msg.get('text') or f"Candidato #{candidate.id} ({ip_str})"),
            )
        sync_candidate_telegram_messages(
            candidate_id=candidate.id,
            resolution_badge_html=stamp_html,
            reply_markup=build_revoke_keyboard(ban.id),
        )
        return

    # 3. DESCARTAR CANDIDATO
    if len(parts) == 3 and parts[0] == 'cand' and parts[1] == 'dismiss':
        if not can_manage:
            _answer_callback_query(
                bot_token,
                cq_id,
                "⛔ No tienes permiso para descartar candidatos.",
                show_alert=True,
            )
            return

        try:
            cand_id = int(parts[2])
        except ValueError:
            _answer_callback_query(bot_token, cq_id, "Candidato inválido.")
            return

        candidate = BanCandidate.objects.filter(id=cand_id).first()
        if not candidate:
            _answer_callback_query(bot_token, cq_id, "Candidato no encontrado.", show_alert=True)
            return

        if candidate.status != 'PENDING':
            _answer_callback_query(bot_token, cq_id, f"ℹ️ Este candidato ya estaba en estado {candidate.status}.", show_alert=True)
            sync_candidate_telegram_messages(
                candidate.id,
                f"ℹ️ <b>Candidato ya procesado ({candidate.status})</b>",
                reply_markup={'inline_keyboard': []},
            )
            return

        now_ts = timezone.now()
        candidate.status = 'DISMISSED'
        candidate.reviewed_by = None
        candidate.reviewed_at = now_ts
        candidate.save(update_fields=['status', 'reviewed_by', 'reviewed_at'])

        IpReputation.objects.filter(client_ip=candidate.client_ip).update(current_risk_score=20, status='MONITORED')
        invalidate_reputation_cache(candidate.client_ip)

        AuditTrail.objects.create(
            user=None,
            action='DISMISS_CANDIDATE_TELEGRAM',
            target=f"IP: {candidate.client_ip}",
            details={
                'candidate_id': candidate.id,
                'telegram_actor': actor_label,
                'telegram_user_id': str(from_user.get('id', '')),
                'telegram_chat_id': chat_id,
            },
        )
        record_security_decision_feedback(
            decision_label='FALSE_POSITIVE',
            client_ip=candidate.client_ip,
            decision_source='TELEGRAM_BOT',
            candidate=candidate,
            security_event=candidate.trigger_event,
            reviewer_label=actor_label,
            operator_note=f"Descartado vía Telegram por {actor_label} ({candidate.suggested_reason})",
        )

        _answer_callback_query(bot_token, cq_id, f"🗑️ Candidato {candidate.client_ip} descartado.")

        if message_id and not TelegramCandidateMessage.objects.filter(candidate_id=candidate.id, chat_id=chat_id, message_id=int(message_id)).exists():
            TelegramCandidateMessage.objects.create(
                candidate_id=candidate.id,
                chat_id=chat_id,
                message_id=int(message_id),
                rendered_html=html.escape(msg.get('text') or f"Candidato #{candidate.id} ({candidate.client_ip})"),
            )
        sync_candidate_telegram_messages(
            candidate_id=candidate.id,
            resolution_badge_html=f"🗑️ <b>DESCARTADO</b> por <b>{html.escape(actor_label)}</b> vía Telegram",
            reply_markup={'inline_keyboard': []},
        )
        return

    # 3B. VACIADO MASIVO DE CANDIDATOS (CON ADVERTENCIA Y CONFIRMACIÓN OBLIGATORIA EN 2 PASOS)
    if len(parts) == 2 and parts[0] == 'cands' and parts[1] == 'clear_ask':
        if not can_manage:
            _answer_callback_query(bot_token, cq_id, "⛔ No tienes permiso para vaciar candidatos.", show_alert=True)
            return
        total_pending = BanCandidate.objects.filter(status='PENDING').count()
        if total_pending == 0:
            _answer_callback_query(bot_token, cq_id, "✅ La cola de candidatos ya está vacía.", show_alert=True)
            return
        warn_html, warn_plain, warn_kb = _build_clear_candidates_warning(total_pending)
        if message_id:
            edit_telegram_message(bot_token, chat_id, int(message_id), warn_html, reply_markup=warn_kb)
        else:
            _post_telegram_message(bot_token, chat_id, warn_html, warn_plain, thread_id=thread_id, reply_markup=warn_kb)
        _answer_callback_query(bot_token, cq_id, "⚠️ Confirma la operación para vaciar la cola.")
        return

    if len(parts) == 2 and parts[0] == 'cands' and parts[1] == 'clear_cancel':
        cancel_html = "❌ <b>Operación cancelada.</b> Los candidatos pendientes permanecen sin cambios."
        if message_id:
            edit_telegram_message(bot_token, chat_id, int(message_id), cancel_html, reply_markup={'inline_keyboard': []})
        _answer_callback_query(bot_token, cq_id, "Operación cancelada.")
        return

    if len(parts) == 2 and parts[0] == 'cands' and parts[1] == 'clear_confirm':
        if not can_manage:
            _answer_callback_query(bot_token, cq_id, "⛔ No tienes permiso para vaciar candidatos.", show_alert=True)
            return

        now_ts = timezone.now()
        with transaction.atomic():
            pending_rows = list(
                BanCandidate.objects.select_for_update()
                .filter(status='PENDING')
                .order_by('-created_at')
                .values_list('id', 'client_ip', 'suggested_reason', 'trigger_event_id')
            )
            cleared_count = len(pending_rows)
            if cleared_count > 0:
                cand_ids = [r[0] for r in pending_rows]
                unique_ips = list({r[1] for r in pending_rows if r[1]})
                BanCandidate.objects.filter(id__in=cand_ids).update(
                    status='DISMISSED',
                    reviewed_by=None,
                    reviewed_at=now_ts,
                )
                if unique_ips:
                    IpReputation.objects.filter(
                        client_ip__in=unique_ips,
                        status='PENDING_BAN',
                    ).update(status='MONITORED', current_risk_score=20)
            else:
                unique_ips = []

        if cleared_count == 0:
            empty_html = "ℹ️ <b>Sin candidatos pendientes.</b> La cola ya había sido vaciada previamente."
            if message_id:
                edit_telegram_message(bot_token, chat_id, int(message_id), empty_html, reply_markup={'inline_keyboard': []})
            _answer_callback_query(bot_token, cq_id, "La cola ya estaba vacía.")
            return

        for ip_s in unique_ips:
            invalidate_reputation_cache(ip_s)

        AuditTrail.objects.create(
            user=None,
            action='DISMISS_ALL_CANDIDATES_TELEGRAM',
            target=f"COLA PENDIENTE ({cleared_count} candidatos)",
            details={
                'cleared_count': cleared_count,
                'sample_ips': unique_ips[:50],
                'telegram_actor': actor_label,
                'telegram_chat_id': chat_id,
                'telegram_user_id': str(from_user.get('id') or ''),
            },
            ip_address='127.0.0.1',
        )
        _cleanup_cleared_candidates_async(pending_rows, actor_label)

        done_time = timezone.localtime(now_ts).strftime('%H:%M:%S')
        done_html = (
            f"✅ <b>COLA DE CANDIDATOS VACIADA</b>\n"
            f"━━━━━━━━━━━━━━━━━━━━━━\n"
            f"🗑️ <b>Descartados:</b> <code>{cleared_count}</code> candidato(s)\n"
            f"👤 <b>Operador:</b> <b>{html.escape(actor_label)}</b> (<i>{done_time}</i>)\n"
            f"🛡️ Las IPs bloqueadas activas no fueron modificadas."
        )
        if message_id:
            edit_telegram_message(bot_token, chat_id, int(message_id), done_html, reply_markup={'inline_keyboard': []})
        else:
            _post_telegram_message(bot_token, chat_id, done_html, done_html, thread_id=thread_id)
        _answer_callback_query(bot_token, cq_id, f"✅ {cleared_count} candidato(s) descartado(s).")
        return

    # 4. REVOCAR BLOQUEO DESDE TELEGRAM
    if len(parts) == 3 and parts[0] == 'ban' and parts[1] == 'revoke':
        if not can_manage:
            _answer_callback_query(bot_token, cq_id, "⛔ No tienes permiso para revocar bloqueos.", show_alert=True)
            return

        try:
            ban_id = int(parts[2])
        except ValueError:
            _answer_callback_query(bot_token, cq_id, "Bloqueo inválido.")
            return

        ban = ActiveBan.objects.filter(id=ban_id).first()
        if not ban:
            _answer_callback_query(bot_token, cq_id, "Bloqueo no encontrado.", show_alert=True)
            return

        if not ban.is_active:
            _answer_callback_query(bot_token, cq_id, f"ℹ️ El bloqueo de {ban.client_ip} ya estaba revocado.", show_alert=True)
            if message_id:
                orig = html.escape(msg.get('text') or f"IP {ban.client_ip}")
                edit_telegram_message(bot_token, chat_id, message_id, f"{orig}\n\n🔓 <i>Ya revocado</i>", {'inline_keyboard': []})
            return

        now_ts = timezone.now()
        ban.is_active = False
        ban.revoked_at = now_ts
        ban.revoked_by = None
        ban.save(update_fields=['is_active', 'revoked_at', 'revoked_by'])

        IpReputation.objects.filter(client_ip=ban.client_ip).update(status='MONITORED', current_risk_score=0)
        invalidate_reputation_cache(ban.client_ip)
        NodeBanSync.objects.filter(ban=ban).update(is_synced=False)

        AuditTrail.objects.create(
            user=None,
            action='REVOKE_BAN_TELEGRAM',
            target=f"IP: {ban.client_ip}",
            details={
                'ban_id': ban.id,
                'telegram_actor': actor_label,
                'telegram_user_id': str(from_user.get('id', '')),
                'telegram_chat_id': chat_id,
            },
        )
        record_security_decision_feedback(
            decision_label='REVOKED_FALSE_POSITIVE',
            client_ip=ban.client_ip,
            decision_source='TELEGRAM_BOT',
            reviewer_label=actor_label,
            operator_note=f"Bloqueo revocado vía Telegram por {actor_label} (Motivo original: {ban.reason[:200]})",
        )

        _answer_callback_query(bot_token, cq_id, f"🔓 Bloqueo revocado para {ban.client_ip}.")
        if message_id:
            ts_str = timezone.localtime(now_ts).strftime('%H:%M:%S')
            base_txt = html.escape(msg.get('text') or f"IP {ban.client_ip}")
            edit_telegram_message(
                bot_token,
                chat_id,
                message_id,
                f"{base_txt}\n\n🔓 <b>BLOQUEO REVOCADO</b> por <b>{html.escape(actor_label)}</b> vía Telegram <i>({ts_str})</i>",
                reply_markup={'inline_keyboard': []},
            )
        return

    # 4B. REENVIAR INFORME COMPLETO DE TODOS LOS BLOQUEOS ACTIVOS
    if len(parts) == 2 and parts[0] == 'bans' and parts[1] == 'all':
        _answer_callback_query(bot_token, cq_id, "📋 Generando reporte completo de bloqueos...")
        _send_full_active_bans_report(bot_token, chat_id, thread_id=thread_id, can_manage=can_manage)
        return

    # 4C. GESTIÓN INTERACTIVA PAGINADA DE BLOQUEOS (IN-PLACE)
    if len(parts) == 3 and parts[0] == 'bans' and parts[1] == 'manage':
        try:
            page_num = max(1, int(parts[2]))
        except ValueError:
            page_num = 1
        page_html, page_markup = _build_manage_bans_page(page=page_num, page_size=8, can_manage=can_manage)
        edited = False
        if message_id:
            edited = edit_telegram_message(bot_token, chat_id, int(message_id), page_html, reply_markup=page_markup)
        if not edited:
            _post_telegram_message(bot_token, chat_id, page_html, page_html, thread_id=thread_id, reply_markup=page_markup)
        _answer_callback_query(bot_token, cq_id, f"📄 Página {page_num}")
        return

    # 4D. DETALLE FORENSE DE UN BLOQUEO ACTIVO (IN-PLACE)
    if len(parts) == 4 and parts[0] == 'ban' and parts[1] == 'detail':
        try:
            ban_id = int(parts[2])
            back_page = max(1, int(parts[3]))
        except ValueError:
            _answer_callback_query(bot_token, cq_id, "Parámetros inválidos.")
            return

        ban = ActiveBan.objects.select_related('approved_by').filter(id=ban_id).first()
        if not ban:
            _answer_callback_query(bot_token, cq_id, "Bloqueo no encontrado.", show_alert=True)
            return

        detail_html = _build_ban_forensic_detail_html(ban)
        kb_rows = []
        if can_manage and ban.is_active:
            kb_rows.append([{'text': f"🔓 Revocar Bloqueo ({ban.client_ip})", 'callback_data': f"ban:revokem:{ban.id}:{back_page}"}])
        kb_rows.append([
            {'text': '⬅️ Volver a Lista', 'callback_data': f'bans:manage:{back_page}'},
            {'text': '📋 Ver Todos', 'callback_data': 'bans:all'},
        ])
        markup = {'inline_keyboard': kb_rows}
        if message_id:
            edit_telegram_message(bot_token, chat_id, int(message_id), detail_html, reply_markup=markup)
        else:
            _post_telegram_message(bot_token, chat_id, detail_html, detail_html, thread_id=thread_id, reply_markup=markup)
        _answer_callback_query(bot_token, cq_id, f"🔬 Detalle de {ban.client_ip}")
        return

    # 4E. REVOCAR BLOQUEO DESDE VISTA DE GESTIÓN (CON BOTÓN PARA VOLVER A LA LISTA)
    if len(parts) == 4 and parts[0] == 'ban' and parts[1] == 'revokem':
        if not can_manage:
            _answer_callback_query(bot_token, cq_id, "⛔ No tienes permiso para revocar bloqueos.", show_alert=True)
            return
        try:
            ban_id = int(parts[2])
            back_page = max(1, int(parts[3]))
        except ValueError:
            _answer_callback_query(bot_token, cq_id, "Bloqueo inválido.")
            return

        ban = ActiveBan.objects.filter(id=ban_id).first()
        if not ban:
            _answer_callback_query(bot_token, cq_id, "Bloqueo no encontrado.", show_alert=True)
            return

        now_ts = timezone.now()
        if ban.is_active:
            ban.is_active = False
            ban.revoked_at = now_ts
            ban.revoked_by = None
            ban.save(update_fields=['is_active', 'revoked_at', 'revoked_by'])

            IpReputation.objects.filter(client_ip=ban.client_ip).update(status='MONITORED', current_risk_score=0)
            invalidate_reputation_cache(ban.client_ip)
            NodeBanSync.objects.filter(ban=ban).update(is_synced=False)

            AuditTrail.objects.create(
                user=None,
                action='REVOKE_BAN_TELEGRAM',
                target=f"IP: {ban.client_ip}",
                details={
                    'ban_id': ban.id,
                    'telegram_actor': actor_label,
                    'telegram_user_id': str(from_user.get('id', '')),
                    'telegram_chat_id': chat_id,
                },
            )
            record_security_decision_feedback(
                decision_label='REVOKED_FALSE_POSITIVE',
                client_ip=ban.client_ip,
                decision_source='TELEGRAM_BOT',
                reviewer_label=actor_label,
                operator_note=f"Bloqueo revocado vía Telegram por {actor_label} (Motivo original: {ban.reason[:200]})",
            )
            _answer_callback_query(bot_token, cq_id, f"🔓 IP {ban.client_ip} desbloqueada en todos los proxies.")
            status_line = f"🔓 <b>BLOQUEO REVOCADO</b> para <code>{html.escape(str(ban.client_ip))}</code>"
        else:
            _answer_callback_query(bot_token, cq_id, f"ℹ️ {ban.client_ip} ya estaba revocada.", show_alert=True)
            status_line = f"ℹ️ <code>{html.escape(str(ban.client_ip))}</code> ya estaba revocada previamente."

        ts_str = timezone.localtime(now_ts).strftime('%H:%M:%S')
        confirm_html = (
            f"{status_line}\n"
            f"━━━━━━━━━━━━━━━━━━━━━━\n"
            f"👤 <b>Operador:</b> {html.escape(actor_label)}\n"
            f"📡 Orden de desbloqueo en sincronización con los proxies Nginx.\n"
            f"⏱️ <i>{ts_str}</i>"
        )
        confirm_kb = {
            'inline_keyboard': [[
                {'text': '⬅️ Volver a Gestión', 'callback_data': f'bans:manage:{back_page}'},
                {'text': '📋 Reporte Completo', 'callback_data': 'bans:all'},
            ]]
        }
        if message_id:
            edit_telegram_message(bot_token, chat_id, int(message_id), confirm_html, reply_markup=confirm_kb)
        return

    _answer_callback_query(bot_token, cq_id)


def _handle_command_message(bot_token, msg):
    text = str(msg.get('text') or '').strip()
    if not text.startswith('/'):
        return

    chat = msg.get('chat') or {}
    chat_id = str(chat.get('id') or '')
    if not chat_id:
        return
    from_user = msg.get('from') or {}
    thread_id = str(msg.get('message_thread_id') or '') if msg.get('is_topic_message') else ''

    cmd = text.split()[0].split('@')[0].lower()
    is_known, can_manage, actor_label, _ = _resolve_actor_permissions(from_user, chat_id)

    if cmd == '/start':
        if is_known:
            perm_txt = "🛡️ <b>Autorizado para recibir alertas y ejecutar bloqueos/descartes.</b>" if can_manage else "👁️ <b>Autorizado en modo solo lectura (alertas).</b>"
        else:
            perm_txt = (
                "⏳ <b>Chat detectado y listo para vincular.</b>\n"
                "Pide al administrador de Mithril SIEM que entre a <b>✈️ Telegram → 🔍 Detectar Chats del Bot</b> y haga clic en <b>➕ Agregar</b>."
            )
        reply_html = (
            f"🛡️ <b>Mithril SIEM — Bot de Operaciones SOC</b>\n"
            f"━━━━━━━━━━━━━━━━━━━━━━\n"
            f"Hola <b>{html.escape(actor_label)}</b>.\n"
            f"Tu Chat ID es: <code>{html.escape(chat_id)}</code>\n\n"
            f"{perm_txt}\n\n"
            f"Comandos: /pendientes · /vaciar_candidatos · /bloqueados · /estado · /ayuda"
        )
        _post_telegram_message(bot_token, chat_id, reply_html, reply_html, thread_id=thread_id)
        return

    if not is_known:
        reply_html = (
            f"⛔ <b>Acceso no autorizado</b>\n"
            f"Tu Chat ID (<code>{html.escape(chat_id)}</code>) todavía no está registrado como destinatario activo en Mithril SIEM."
        )
        _post_telegram_message(bot_token, chat_id, reply_html, reply_html, thread_id=thread_id)
        return

    if cmd in ('/ayuda', '/help'):
        perm_lbl = "Operador (puede bloquear/descartar)" if can_manage else "Solo lectura"
        reply_html = (
            f"🛡️ <b>Mithril SIEM — Comandos Disponibles</b>\n"
            f"━━━━━━━━━━━━━━━━━━━━━━\n"
            f"• <code>/pendientes</code> — Ver candidatos a bloqueo pendientes (con evidencia y botones 24h / 7d / Permanente)\n"
            f"• <code>/vaciar_candidatos</code> — Vaciar toda la cola de candidatos pendientes (con advertencia y confirmación)\n"
            f"• <code>/bloqueados</code> — Ver IPs bloqueadas activas e intentos repelidos por el firewall\n"
            f"• <code>/estado</code> — Salud de los nodos Proxy Nginx, RPS y resumen SOC\n"
            f"• <code>/start</code> — Ver tu Chat ID y estado de permisos\n\n"
            f"👤 Tu nivel: <b>{perm_lbl}</b>"
        )
        _post_telegram_message(bot_token, chat_id, reply_html, reply_html, thread_id=thread_id)
        return

    if cmd in ('/vaciar_candidatos', '/vaciar'):
        if not can_manage:
            _post_telegram_message(
                bot_token,
                chat_id,
                "⛔ <b>Permiso insuficiente.</b> Tu perfil en Mithril SIEM está en modo solo lectura y no puede vaciar candidatos.",
                "Permiso insuficiente para vaciar candidatos.",
                thread_id=thread_id,
            )
            return
        total_pending = BanCandidate.objects.filter(status='PENDING').count()
        if total_pending == 0:
            _post_telegram_message(
                bot_token,
                chat_id,
                "✅ <b>Sin candidatos pendientes.</b> La cola de mitigación ya está vacía.",
                "Sin candidatos pendientes.",
                thread_id=thread_id,
            )
            return
        warn_html, warn_plain, warn_kb = _build_clear_candidates_warning(total_pending)
        _post_telegram_message(bot_token, chat_id, warn_html, warn_plain, thread_id=thread_id, reply_markup=warn_kb)
        return

    if cmd == '/pendientes':
        pending = list(
            BanCandidate.objects.filter(status='PENDING')
            .select_related('trigger_event', 'trigger_event__rule', 'trigger_event__node')
            .order_by('-created_at')[:5]
        )
        total_pending = BanCandidate.objects.filter(status='PENDING').count()
        if not pending:
            _post_telegram_message(
                bot_token,
                chat_id,
                "✅ <b>Sin candidatos pendientes.</b> La cola de mitigación está limpia.",
                "Sin candidatos pendientes.",
                thread_id=thread_id,
            )
            return

        header_markup = (
            {'inline_keyboard': [[{'text': f'🧹 Vaciar Todos los Pendientes ({total_pending})', 'callback_data': 'cands:clear_ask'}]]}
            if can_manage
            else None
        )
        if total_pending > len(pending):
            hdr_html = f"⚠️ Hay <b>{total_pending}</b> candidatos pendientes. Mostrando los <b>{len(pending)}</b> más recientes:"
        else:
            hdr_html = f"⚠️ Hay <b>{total_pending}</b> candidato(s) pendiente(s) de decisión:"
        _post_telegram_message(
            bot_token,
            chat_id,
            hdr_html,
            f"Hay {total_pending} candidatos pendientes.",
            thread_id=thread_id,
            reply_markup=header_markup,
        )

        for cand in pending:
            ev = cand.trigger_event
            ev_details = ev.details if (ev and isinstance(ev.details, dict)) else {}
            html_t, plain_t, _ = build_candidate_alert_html(
                candidate=cand,
                last_event=ev,
                is_cf=bool(ev_details.get('is_cloudflare')),
                cf_node_ip=ev_details.get('cloudflare_ip', ''),
                country_name=ev_details.get('country_name', ''),
                node_name=ev.node.name if (ev and ev.node) else ev_details.get('node', ''),
            )
            allow_block = not bool(_resolve_candidate_block_protection(cand, last_event=ev)['protected'])
            markup = build_candidate_keyboard(cand.id, can_manage_bans=can_manage, allow_block=allow_block)
            ok, _, msg_id = _post_telegram_message(
                bot_token, chat_id, html_t, plain_t, thread_id=thread_id, reply_markup=markup
            )
            if ok and msg_id:
                try:
                    TelegramCandidateMessage.objects.update_or_create(
                        candidate_id=cand.id,
                        chat_id=chat_id,
                        message_id=int(msg_id),
                        defaults={'rendered_html': html_t},
                    )
                except Exception:
                    pass
            time.sleep(0.06)
        return

    if cmd == '/bloqueados':
        _send_full_active_bans_report(bot_token, chat_id, thread_id=thread_id, can_manage=can_manage)
        return

    if cmd == '/estado':
        nodes = list(ProxyNode.objects.all())
        pending_cnt = BanCandidate.objects.filter(status='PENDING').count()
        active_bans_cnt = ActiveBan.objects.filter(is_active=True).count()
        lines = [
            "📊 <b>Estado General — Mithril SIEM</b>",
            "━━━━━━━━━━━━━━━━━━━━━━",
            f"⚠️ <b>Candidatos pendientes:</b> <code>{pending_cnt}</code>",
            f"🛑 <b>IPs bloqueadas activas:</b> <code>{active_bans_cnt}</code>",
            "",
            "<b>📡 Nodos Proxy Nginx:</b>",
        ]
        if not nodes:
            lines.append("• Sin nodos proxy registrados.")
        else:
            for n in nodes:
                st = n.check_health()
                icon = "🟢" if st == 'ONLINE' else ("🟠" if st == 'DEGRADED' else ("⏸️" if st == 'MAINTENANCE' else "🔴"))
                lines.append(
                    f"• {icon} <b>{html.escape(n.name)}</b> (<code>{html.escape(str(n.ip_address))}</code>) — {st} · {n.current_rps} RPS"
                )
        ts_str = timezone.localtime().strftime('%Y-%m-%d %H:%M:%S %Z')
        lines.extend(["━━━━━━━━━━━━━━━━━━━━━━", f"⏱️ <i>{html.escape(ts_str)}</i>"])
        _post_telegram_message(bot_token, chat_id, "\n".join(lines), "\n".join(lines), thread_id=thread_id)


def run_bot_loop():
    """
    Bucle principal de Long Polling para el Bot Interactivo de Mithril SIEM.
    No requiere puertos entrantes ni HTTPS público; se adapta en caliente cuando cambia el token o el switch.
    """
    global _STOP_REQUESTED, _POLL_SESSION
    _STOP_REQUESTED = False
    _STOP_EVENT.clear()
    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)

    print("🤖 [Mithril Telegram Bot] Listener interactivo (Long Polling) iniciado.", flush=True)
    offset = 0
    registered_token = ''
    last_poll_db_write = 0.0
    poll_session = requests.Session()
    with _POLL_SESSION_LOCK:
        _POLL_SESSION = poll_session

    try:
        while not _STOP_REQUESTED:
            close_old_connections()
            try:
                config = TelegramConfig.objects.first()
                bot_token = _resolve_bot_token(config)
                is_enabled = bool(config.is_enabled) if config else False
                interactive = bool(getattr(config, 'enable_interactive_bot', True)) if config else True

                if not bot_token or not is_enabled or not interactive:
                    _sleep_interruptible(5)
                    continue

                if bot_token != registered_token:
                    _register_bot_commands(bot_token)
                    registered_token = bot_token
                    offset = 0

                if _STOP_REQUESTED:
                    break

                # Long-polling de 4s: Telegram entrega mensajes al instante (ms),
                # y al recibir SIGTERM el contenedor cierra limpiamente muy por debajo de los 10s.
                resp = poll_session.get(
                    f"https://api.telegram.org/bot{bot_token}/getUpdates",
                    params={
                        'offset': offset,
                        'timeout': 4,
                        'allowed_updates': json.dumps(['message', 'callback_query', 'my_chat_member']),
                    },
                    timeout=(4, 6),
                )

                if _STOP_REQUESTED:
                    break

                now_m = time.monotonic()
                if resp.status_code == 200:
                    data = resp.json()
                    if config and (now_m - last_poll_db_write) >= 25.0:
                        last_poll_db_write = now_m
                        TelegramConfig.objects.filter(id=config.id).update(bot_last_poll_at=timezone.now())

                    if data.get('ok'):
                        for upd in data.get('result', []):
                            if _STOP_REQUESTED:
                                break
                            upd_id = int(upd.get('update_id', 0))
                            if upd_id >= offset:
                                offset = upd_id + 1
                            try:
                                record_discovered_chat_from_update(upd)
                                if upd.get('callback_query'):
                                    _handle_callback_query(bot_token, upd['callback_query'])
                                elif upd.get('message'):
                                    _handle_command_message(bot_token, upd['message'])
                            except Exception as e_upd:
                                print(f"[Mithril Telegram Bot] Error procesando update #{upd_id}: {e_upd}", flush=True)
                elif resp.status_code == 409:
                    # Otra instancia leyendo getUpdates; esperar suavemente
                    _sleep_interruptible(8)
                elif resp.status_code == 401:
                    print("[Mithril Telegram Bot] Token inválido (401). Esperando actualización en configuración...", flush=True)
                    _sleep_interruptible(15)
                else:
                    _sleep_interruptible(4)
            except requests.exceptions.Timeout:
                continue
            except requests.exceptions.ConnectionError:
                if _STOP_REQUESTED:
                    break
                _sleep_interruptible(5)
            except Exception as e:
                if _STOP_REQUESTED:
                    break
                print(f"[Mithril Telegram Bot] Error en ciclo Long Polling: {e}", flush=True)
                _sleep_interruptible(5)
            finally:
                close_old_connections()
    finally:
        with _POLL_SESSION_LOCK:
            _POLL_SESSION = None
        try:
            poll_session.close()
        except Exception:
            pass

    print("🤖 [Mithril Telegram Bot] Listener detenido ordenadamente.", flush=True)
