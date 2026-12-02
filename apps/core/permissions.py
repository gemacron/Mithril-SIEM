from functools import wraps
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse, JsonResponse
from django.shortcuts import redirect
from .models import PERMISSION_FIELDS, Role, UserProfile


PERMISSION_LABELS = dict(PERMISSION_FIELDS)


def get_or_ensure_user_profile(user):
    if not user or not user.is_authenticated:
        return None
    try:
        profile = UserProfile.objects.select_related('role').filter(user=user).first()
        if profile is None:
            default_role = Role.objects.filter(code='SUPERADMIN' if (user.is_superuser or user.is_staff) else 'SOC_VIEWER').first()
            profile = UserProfile.objects.create(user=user, role=default_role)
        elif profile.role_id is None and (user.is_superuser or user.is_staff):
            admin_role = Role.objects.filter(code='SUPERADMIN').first()
            if admin_role:
                profile.role = admin_role
                profile.save(update_fields=['role'])
        return profile
    except Exception:
        return None


def get_user_permissions(user):
    """Devuelve el diccionario completo de los 12 permisos RBAC + identidad del rol para vistas y plantillas."""
    base = {field: False for field, _ in PERMISSION_FIELDS}
    meta = {
        **base,
        'role_code': '',
        'role_name': 'Sin rol',
        'role_color': 'low',
        'is_superuser': False,
    }
    if not user or not user.is_authenticated or not user.is_active:
        return meta

    profile = get_or_ensure_user_profile(user)
    if user.is_superuser:
        for field, _ in PERMISSION_FIELDS:
            meta[field] = True
        meta['is_superuser'] = True
        meta['role_code'] = profile.role.code if (profile and profile.role) else 'SUPERADMIN'
        meta['role_name'] = profile.role.name if (profile and profile.role) else 'Administrador Total'
        meta['role_color'] = profile.role.badge_color if (profile and profile.role) else 'critical'
        return meta

    if profile and profile.role:
        role = profile.role
        for field, _ in PERMISSION_FIELDS:
            meta[field] = bool(getattr(role, field, False))
        meta['role_code'] = role.code
        meta['role_name'] = role.name
        meta['role_color'] = role.badge_color
    return meta


def user_has_perm(user, perm_name):
    if not user or not user.is_authenticated or not user.is_active:
        return False
    if user.is_superuser:
        return True
    profile = get_or_ensure_user_profile(user)
    if profile and profile.role:
        return bool(getattr(profile.role, perm_name, False))
    return False


def user_has_any_perm(user, perm_names):
    return any(user_has_perm(user, p) for p in perm_names)


def get_default_landing_url_name(user):
    """Retorna la primera vista permitida para el usuario, evitando bucles de redirección."""
    candidates = [
        ('can_view_dashboard', 'analytics:dashboard'),
        ('can_view_threats', 'mitigation:candidates'),
        ('can_view_reports', 'reports:index'),
        ('can_view_nodes', 'nodes:list'),
        ('can_view_rules', 'detection:rules'),
        ('can_manage_telegram', 'notifications:settings'),
        ('can_manage_users', 'core:users_management'),
    ]
    for perm, url_name in candidates:
        if user_has_perm(user, perm):
            return url_name
    return None


def _denied_response(request, perm_name, force_json=False):
    if isinstance(perm_name, (tuple, list)):
        label = " / ".join(PERMISSION_LABELS.get(p, p) for p in perm_name)
        req_perm_val = list(perm_name)
    else:
        label = PERMISSION_LABELS.get(perm_name, perm_name)
        req_perm_val = perm_name
    perms = get_user_permissions(request.user)
    msg = f"⛔ Acceso denegado: tu rol ({perms['role_name']}) no tiene permiso para «{label}»."
    is_ajax = (
        force_json
        or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        or 'application/json' in request.headers.get('Accept', '')
        or request.path.startswith('/api/')
        or '/api/' in request.path
    )
    if is_ajax:
        return JsonResponse({'status': 'error', 'message': msg, 'required_permission': req_perm_val}, status=403)
    messages.error(request, msg)
    referer = request.META.get('HTTP_REFERER')
    if referer and request.get_full_path() not in referer:
        return redirect(referer)
    landing = get_default_landing_url_name(request.user)
    if landing:
        return redirect(landing)
    return HttpResponse(
        f"<!doctype html><html><body style='background:#0b1120;color:#f8fafc;font-family:sans-serif;padding:40px;'>"
        f"<h2>⛔ Acceso Denegado (403)</h2><p>{msg}</p>"
        f"<p><a href='/auth/logout/' style='color:#38bdf8;'>Cerrar sesión</a></p></body></html>",
        status=403,
    )


def mithril_permission_required(perm_name, force_json=False):
    """
    Decorador RBAC para proteger cualquier vista o endpoint de Mithril SIEM.
    Combina @login_required con validación estricta en PostgreSQL del rol asignado al usuario.
    """
    def decorator(view_func):
        @login_required
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            if not user_has_perm(request.user, perm_name):
                return _denied_response(request, perm_name, force_json=force_json)
            return view_func(request, *args, **kwargs)
        return _wrapped
    return decorator


def mithril_any_permission_required(perm_names, force_json=False):
    """
    Decorador RBAC que autoriza acceso si el usuario posee al menos uno de los permisos indicados.
    """
    def decorator(view_func):
        @login_required
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            if not user_has_any_perm(request.user, perm_names):
                return _denied_response(request, perm_names, force_json=force_json)
            return view_func(request, *args, **kwargs)
        return _wrapped
    return decorator
