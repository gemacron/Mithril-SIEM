import io
import re
import base64
import qrcode
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.contrib import messages
from django.db.models import Count
from apps.reports.models import AuditTrail
from .models import (
    Role,
    UserProfile,
    UserLoginLog,
    PERMISSION_FIELDS,
    ROLE_BADGE_CHOICES,
)
from .permissions import mithril_permission_required


def get_client_ip(request):
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')


def login_view(request):
    if request.user.is_authenticated:
        return redirect('analytics:dashboard')

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')
        ip_addr = get_client_ip(request)
        user_agent = request.META.get('HTTP_USER_AGENT', '')

        user = authenticate(request, username=username, password=password)

        if user is not None:
            profile, _ = UserProfile.objects.get_or_create(user=user)

            # Si exige 2FA, ya lo completó y no debe cambiar password obligatoriamente
            if getattr(profile, 'require_2fa', True) and profile.has_completed_2fa and not profile.must_change_password:
                request.session['pre_2fa_user_id'] = user.id
                return redirect('core:verify_2fa')

            login(request, user)
            UserLoginLog.objects.create(
                user=user,
                username_attempted=username,
                ip_address=ip_addr,
                user_agent=user_agent,
                status='SUCCESS'
            )

            needs_2fa = bool(getattr(profile, 'require_2fa', True)) and not profile.has_completed_2fa
            if profile.must_change_password or needs_2fa:
                return redirect('core:first_run_setup')
            return redirect('analytics:dashboard')
        else:
            UserLoginLog.objects.create(
                user=None,
                username_attempted=username,
                ip_address=ip_addr,
                user_agent=user_agent,
                status='FAILED_CREDENTIALS'
            )
            messages.error(request, 'Credenciales de acceso inválidas o cuenta desactivada.')

    return render(request, 'auth/login.html')


def verify_2fa_view(request):
    user_id = request.session.get('pre_2fa_user_id')
    if not user_id:
        return redirect('core:login')

    try:
        user = User.objects.get(id=user_id, is_active=True)
        profile = user.mithril_profile
    except Exception:
        return redirect('core:login')

    if request.method == 'POST':
        token = request.POST.get('token', '').strip().replace(' ', '')
        ip_addr = get_client_ip(request)
        user_agent = request.META.get('HTTP_USER_AGENT', '')

        is_valid = profile.verify_totp(token)
        is_backup = False

        if not is_valid and profile.backup_codes and token.upper() in profile.backup_codes:
            is_valid = True
            is_backup = True
            profile.backup_codes.remove(token.upper())
            profile.save(update_fields=['backup_codes'])

        if is_valid:
            login(request, user)
            del request.session['pre_2fa_user_id']
            UserLoginLog.objects.create(
                user=user,
                username_attempted=user.username,
                ip_address=ip_addr,
                user_agent=user_agent,
                status='SUCCESS'
            )
            if is_backup:
                messages.warning(request, 'Has accedido usando un código de respaldo. Te quedan menos códigos.')
            return redirect('analytics:dashboard')
        else:
            UserLoginLog.objects.create(
                user=user,
                username_attempted=user.username,
                ip_address=ip_addr,
                user_agent=user_agent,
                status='FAILED_2FA'
            )
            messages.error(request, 'Código de autenticación 2FA incorrecto o expirado.')

    return render(request, 'auth/verify_2fa.html', {'target_user': user})


@login_required
def first_run_setup_view(request):
    profile, _ = UserProfile.objects.get_or_create(user=request.user)
    needs_password = bool(profile.must_change_password)
    needs_2fa = bool(getattr(profile, 'require_2fa', True)) and not profile.has_completed_2fa

    if not needs_password and not needs_2fa:
        return redirect('analytics:dashboard')

    qr_b64 = ''
    if needs_2fa:
        totp_uri = profile.get_totp_uri()
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=6,
            border=2,
        )
        qr.add_data(totp_uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        buffered = io.BytesIO()
        img.save(buffered, format="PNG")
        qr_b64 = base64.b64encode(buffered.getvalue()).decode()

    if request.method == 'POST':
        new_password = request.POST.get('new_password', '')
        confirm_password = request.POST.get('confirm_password', '')
        token_2fa = request.POST.get('token_2fa', '').strip().replace(' ', '')

        if needs_password and len(new_password) < 12:
            messages.error(request, 'La nueva contraseña debe tener al menos 12 caracteres.')
        elif needs_password and new_password != confirm_password:
            messages.error(request, 'Las contraseñas ingresadas no coinciden.')
        elif needs_2fa and not profile.verify_totp(token_2fa):
            messages.error(request, 'El código de Google Authenticator no es válido. Comprueba la hora de tu dispositivo.')
        else:
            if needs_password:
                request.user.set_password(new_password)
                request.user.save()
                update_session_auth_hash(request, request.user)
                profile.must_change_password = False

            backup_codes = []
            if needs_2fa:
                backup_codes = profile.generate_backup_codes(count=5)
                profile.has_completed_2fa = True

            profile.save()

            messages.success(request, '¡Seguridad de Mithril configurada exitosamente! Bienvenido al centro de operaciones.')
            if needs_2fa:
                return render(request, 'auth/setup_completed.html', {'backup_codes': backup_codes})
            return redirect('analytics:dashboard')

    context = {
        'profile': profile,
        'needs_password': needs_password,
        'needs_2fa': needs_2fa,
        'totp_secret': profile.totp_secret if needs_2fa else '',
        'qr_code_b64': qr_b64,
    }
    return render(request, 'auth/setup_2fa.html', context)


def logout_view(request):
    logout(request)
    messages.info(request, 'Sesión cerrada de forma segura.')
    return redirect('core:login')


def _count_active_admins(exclude_user_id=None):
    qs = User.objects.filter(is_active=True).select_related('mithril_profile', 'mithril_profile__role')
    if exclude_user_id:
        qs = qs.exclude(id=exclude_user_id)
    count = 0
    for u in qs:
        prof = getattr(u, 'mithril_profile', None)
        if u.is_superuser or (prof and prof.role and prof.role.can_manage_users):
            count += 1
    return count


@mithril_permission_required('can_manage_users')
def users_roles_management_view(request):
    """
    Consola integral RBAC para crear/editar/desactivar usuarios, asignar roles,
    resetear contraseñas o 2FA, y administrar roles con matriz granular de 12 permisos.
    """
    if request.method == 'POST':
        action = request.POST.get('action', '').strip()

        # ---------------- GESTIÓN DE USUARIOS ----------------
        if action == 'create_user':
            username = request.POST.get('username', '').strip()
            first_name = request.POST.get('first_name', '').strip()
            last_name = request.POST.get('last_name', '').strip()
            email = request.POST.get('email', '').strip()
            notes = request.POST.get('notes', '').strip()
            password = request.POST.get('password', '')
            role_id = request.POST.get('role_id', '').strip()
            must_change = 'must_change_password' in request.POST
            require_2fa = 'require_2fa' in request.POST

            if not username or not re.match(r'^[a-zA-Z0-9._-]{3,40}$', username):
                messages.error(request, 'El nombre de usuario debe tener entre 3 y 40 caracteres (letras, números, punto, guión).')
            elif User.objects.filter(username__iexact=username).exists():
                messages.error(request, f"El usuario '{username}' ya existe en el sistema.")
            elif len(password) < 12:
                messages.error(request, 'La contraseña inicial debe tener al menos 12 caracteres.')
            elif not role_id.isdigit() or not Role.objects.filter(id=int(role_id)).exists():
                messages.error(request, 'Debes seleccionar un rol válido.')
            else:
                role = Role.objects.get(id=int(role_id))
                new_user = User.objects.create_user(
                    username=username,
                    email=email,
                    password=password,
                    first_name=first_name[:60],
                    last_name=last_name[:60],
                )
                new_user.is_superuser = (role.code == 'SUPERADMIN')
                new_user.is_staff = bool(role.can_manage_users or role.code == 'SUPERADMIN')
                new_user.save(update_fields=['is_superuser', 'is_staff'])

                profile, _ = UserProfile.objects.get_or_create(user=new_user)
                profile.role = role
                profile.notes = notes[:200]
                profile.must_change_password = must_change
                profile.require_2fa = require_2fa
                profile.has_completed_2fa = False
                profile.save()

                AuditTrail.objects.create(
                    user=request.user,
                    action='CREATE_USER',
                    target=f"Usuario: {new_user.username}",
                    details={'role': role.code, 'require_2fa': require_2fa, 'must_change_password': must_change},
                    ip_address=get_client_ip(request),
                )
                messages.success(request, f"✅ Usuario '{new_user.username}' creado con rol '{role.name}'.")

        elif action == 'edit_user':
            target_user = get_object_or_404(User, id=request.POST.get('user_id'))
            role_id = request.POST.get('role_id', '').strip()
            new_active = 'is_active' in request.POST
            require_2fa = 'require_2fa' in request.POST

            if not role_id.isdigit() or not Role.objects.filter(id=int(role_id)).exists():
                messages.error(request, 'Rol seleccionado inválido.')
            else:
                role = Role.objects.get(id=int(role_id))
                loses_admin = (not new_active) or (not role.can_manage_users and role.code != 'SUPERADMIN')
                if target_user.id == request.user.id and not new_active:
                    messages.error(request, 'No puedes desactivar tu propia cuenta mientras estás conectado.')
                elif loses_admin and _count_active_admins(exclude_user_id=target_user.id) == 0:
                    messages.error(request, 'Debe permanecer al menos un administrador activo con gestión de usuarios.')
                else:
                    target_user.first_name = request.POST.get('first_name', '').strip()[:60]
                    target_user.last_name = request.POST.get('last_name', '').strip()[:60]
                    target_user.email = request.POST.get('email', '').strip()
                    target_user.is_active = new_active
                    target_user.is_superuser = (role.code == 'SUPERADMIN')
                    target_user.is_staff = bool(role.can_manage_users or role.code == 'SUPERADMIN')
                    target_user.save()

                    profile, _ = UserProfile.objects.get_or_create(user=target_user)
                    profile.role = role
                    profile.notes = request.POST.get('notes', '').strip()[:200]
                    profile.require_2fa = require_2fa
                    profile.save()

                    AuditTrail.objects.create(
                        user=request.user,
                        action='UPDATE_USER',
                        target=f"Usuario: {target_user.username}",
                        details={'role': role.code, 'is_active': new_active, 'require_2fa': require_2fa},
                        ip_address=get_client_ip(request),
                    )
                    messages.success(request, f"✅ Usuario '{target_user.username}' actualizado (Rol: {role.name}).")

        elif action == 'reset_password':
            target_user = get_object_or_404(User, id=request.POST.get('user_id'))
            new_pwd = request.POST.get('new_password', '')
            force_change = 'must_change_password' in request.POST
            if len(new_pwd) < 12:
                messages.error(request, 'La nueva contraseña debe tener al menos 12 caracteres.')
            else:
                target_user.set_password(new_pwd)
                target_user.save()
                if target_user.id == request.user.id:
                    update_session_auth_hash(request, target_user)
                profile, _ = UserProfile.objects.get_or_create(user=target_user)
                profile.must_change_password = force_change
                profile.save(update_fields=['must_change_password'])

                AuditTrail.objects.create(
                    user=request.user,
                    action='RESET_USER_PASSWORD',
                    target=f"Usuario: {target_user.username}",
                    details={'force_change_next_login': force_change},
                    ip_address=get_client_ip(request),
                )
                messages.success(request, f"🔑 Contraseña de '{target_user.username}' restablecida correctamente.")

        elif action == 'reset_2fa':
            target_user = get_object_or_404(User, id=request.POST.get('user_id'))
            profile, _ = UserProfile.objects.get_or_create(user=target_user)
            profile.totp_secret = None
            profile.has_completed_2fa = False
            profile.backup_codes = []
            profile.save(update_fields=['totp_secret', 'has_completed_2fa', 'backup_codes'])

            AuditTrail.objects.create(
                user=request.user,
                action='RESET_USER_2FA',
                target=f"Usuario: {target_user.username}",
                details={},
                ip_address=get_client_ip(request),
            )
            messages.warning(request, f"🔄 2FA TOTP de '{target_user.username}' reiniciado. Deberá volver a vincular su app en el próximo acceso.")

        elif action == 'toggle_user':
            target_user = get_object_or_404(User, id=request.POST.get('user_id'))
            if target_user.id == request.user.id:
                messages.error(request, 'No puedes desactivar tu propia cuenta.')
            elif target_user.is_active and _count_active_admins(exclude_user_id=target_user.id) == 0:
                messages.error(request, 'No puedes desactivar al único administrador activo del sistema.')
            else:
                target_user.is_active = not target_user.is_active
                target_user.save(update_fields=['is_active'])
                AuditTrail.objects.create(
                    user=request.user,
                    action='TOGGLE_USER_ACTIVE',
                    target=f"Usuario: {target_user.username}",
                    details={'is_active': target_user.is_active},
                    ip_address=get_client_ip(request),
                )
                lbl = 'activado' if target_user.is_active else 'desactivado'
                messages.info(request, f"Usuario '{target_user.username}' {lbl}.")

        elif action == 'delete_user':
            target_user = get_object_or_404(User, id=request.POST.get('user_id'))
            if target_user.id == request.user.id:
                messages.error(request, 'No puedes eliminar tu propia cuenta.')
            elif _count_active_admins(exclude_user_id=target_user.id) == 0:
                messages.error(request, 'No puedes eliminar al único administrador activo del sistema.')
            else:
                uname = target_user.username
                target_user.delete()
                AuditTrail.objects.create(
                    user=request.user,
                    action='DELETE_USER',
                    target=f"Usuario: {uname}",
                    details={},
                    ip_address=get_client_ip(request),
                )
                messages.warning(request, f"🗑️ Usuario '{uname}' eliminado.")

        # ---------------- GESTIÓN DE ROLES Y PERMISOS ----------------
        elif action == 'create_role':
            raw_code = request.POST.get('role_code', '').strip().upper()
            code = re.sub(r'[^A-Z0-9_]+', '_', raw_code).strip('_')[:32]
            name = request.POST.get('role_name', '').strip()[:64]
            description = request.POST.get('role_description', '').strip()
            badge_color = request.POST.get('badge_color', 'low').strip()

            if not code or not name:
                messages.error(request, 'El código y el nombre del rol son obligatorios.')
            elif Role.objects.filter(code=code).exists() or Role.objects.filter(name__iexact=name).exists():
                messages.error(request, f"Ya existe un rol con código '{code}' o nombre '{name}'.")
            else:
                kwargs = {
                    'code': code,
                    'name': name,
                    'description': description,
                    'badge_color': badge_color if badge_color in dict(ROLE_BADGE_CHOICES) else 'low',
                    'is_system': False,
                }
                for field, _ in PERMISSION_FIELDS:
                    kwargs[field] = (field in request.POST)
                role = Role.objects.create(**kwargs)
                AuditTrail.objects.create(
                    user=request.user,
                    action='CREATE_ROLE',
                    target=f"Rol: {role.code}",
                    details=role.permissions_dict(),
                    ip_address=get_client_ip(request),
                )
                messages.success(request, f"✅ Rol personalizado '{role.name}' ({role.code}) creado correctamente.")

        elif action == 'edit_role':
            role = get_object_or_404(Role, id=request.POST.get('role_id'))
            new_name = request.POST.get('role_name', '').strip()[:64]
            if not new_name:
                messages.error(request, 'El nombre del rol no puede quedar vacío.')
            elif Role.objects.filter(name__iexact=new_name).exclude(id=role.id).exists():
                messages.error(request, f"Ya existe otro rol llamado '{new_name}'.")
            else:
                role.name = new_name
                role.description = request.POST.get('role_description', '').strip()
                badge_color = request.POST.get('badge_color', role.badge_color).strip()
                if badge_color in dict(ROLE_BADGE_CHOICES):
                    role.badge_color = badge_color
                for field, _ in PERMISSION_FIELDS:
                    if role.code == 'SUPERADMIN':
                        setattr(role, field, True)
                    else:
                        setattr(role, field, (field in request.POST))
                role.save()

                # Sincronizar is_staff para usuarios que tengan este rol
                if role.code != 'SUPERADMIN':
                    User.objects.filter(mithril_profile__role=role, is_superuser=False).update(
                        is_staff=bool(role.can_manage_users)
                    )

                AuditTrail.objects.create(
                    user=request.user,
                    action='UPDATE_ROLE',
                    target=f"Rol: {role.code}",
                    details=role.permissions_dict(),
                    ip_address=get_client_ip(request),
                )
                messages.success(request, f"✅ Permisos del rol '{role.name}' actualizados.")

        elif action == 'delete_role':
            role = get_object_or_404(Role, id=request.POST.get('role_id'))
            if role.is_system:
                messages.error(request, f"El rol base '{role.name}' está protegido y no puede eliminarse.")
            elif role.user_profiles.exists():
                messages.error(request, f"No se puede eliminar '{role.name}' porque aún tiene usuarios asignados. Reasigna esos usuarios primero.")
            else:
                r_code = role.code
                r_name = role.name
                role.delete()
                AuditTrail.objects.create(
                    user=request.user,
                    action='DELETE_ROLE',
                    target=f"Rol: {r_code}",
                    details={'name': r_name},
                    ip_address=get_client_ip(request),
                )
                messages.warning(request, f"🗑️ Rol '{r_name}' eliminado.")

        return redirect('core:users_management')

    users = list(
        User.objects.all()
        .select_related('mithril_profile', 'mithril_profile__role')
        .order_by('-is_active', 'username')
    )
    roles = list(Role.objects.annotate(users_count=Count('user_profiles')).order_by('-is_system', 'name'))
    active_users_count = sum(1 for u in users if u.is_active)

    return render(request, 'settings/users_roles.html', {
        'users': users,
        'roles': roles,
        'active_users_count': active_users_count,
        'permission_fields': PERMISSION_FIELDS,
        'role_badge_choices': ROLE_BADGE_CHOICES,
    })
