from django.shortcuts import redirect
from django.urls import reverse
from .models import UserProfile


class ForcePasswordChangeMiddleware:
    """
    Fuerza a cualquier usuario autenticado a cambiar su contraseña temporal
    y configurar 2FA TOTP (si su perfil exige 2FA) antes de operar en Mithril SIEM.
    """
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            exempt_paths = [
                reverse('core:first_run_setup'),
                reverse('core:logout'),
                '/static/',
                '/media/',
            ]
            path = request.path

            if not any(path.startswith(p) for p in exempt_paths):
                profile, _ = UserProfile.objects.get_or_create(user=request.user)
                needs_2fa = bool(getattr(profile, 'require_2fa', True)) and not profile.has_completed_2fa
                if profile.must_change_password or needs_2fa:
                    return redirect('core:first_run_setup')

        return self.get_response(request)
