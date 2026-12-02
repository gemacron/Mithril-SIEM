import secrets
import pyotp
from django.db import models
from django.contrib.auth.models import User


ROLE_BADGE_CHOICES = [
    ('critical', 'Rojo (Administrador)'),
    ('high', 'Naranja (Seguridad)'),
    ('cyan', 'Cian (Operador SOC)'),
    ('safe', 'Verde (Visualizador)'),
    ('medium', 'Amarillo (Auditor)'),
    ('low', 'Azul (Personalizado)'),
]

PERMISSION_FIELDS = [
    ('can_view_dashboard', 'Ver Dashboard SOC, Mapas y Live Feed'),
    ('can_view_threats', 'Ver Candidatos a Bloqueo, Bloqueos Activos e Inspección'),
    ('can_view_nodes', 'Ver Servidores Proxy Nginx y Métricas'),
    ('can_view_rules', 'Ver Reglas de Detección y Rangos Cloudflare'),
    ('can_view_reports', 'Ver Reportes, Gráficos Históricos y Dataset IA'),
    ('can_block_ips', 'Bloquear IPs, Aprobar y Descartar Candidatos'),
    ('can_revoke_bans', 'Desbloquear / Revocar IPs Bloqueadas'),
    ('can_manage_rules', 'Crear, Editar, Activar o Eliminar Reglas'),
    ('can_manage_nodes', 'Crear, Configurar o Eliminar Proxies Nginx'),
    ('can_manage_telegram', 'Configurar Bot y Destinatarios de Telegram'),
    ('can_export_reports', 'Exportar Reportes (CSV/JSON/JSONL) y Consolidar ETL'),
    ('can_manage_users', 'Administrar Usuarios, Roles y Permisos'),
]


class Role(models.Model):
    """
    Rol relacional RBAC con permisos granulares de visualización, mitigación (bloqueo/desbloqueo)
    y administración del SIEM. Permite tanto roles predefinidos como roles personalizados.
    """
    code = models.CharField(max_length=32, unique=True, help_text="Código único en mayúsculas (ej: SOC_OPERATOR)")
    name = models.CharField(max_length=64, unique=True, help_text="Nombre descriptivo del rol")
    description = models.TextField(blank=True, default='')
    badge_color = models.CharField(max_length=16, choices=ROLE_BADGE_CHOICES, default='low')
    is_system = models.BooleanField(default=False, help_text="Los roles base del sistema no pueden eliminarse")

    # Permisos de Visualización
    can_view_dashboard = models.BooleanField(default=True)
    can_view_threats = models.BooleanField(default=True)
    can_view_nodes = models.BooleanField(default=True)
    can_view_rules = models.BooleanField(default=True)
    can_view_reports = models.BooleanField(default=True)

    # Permisos de Mitigación / Acción
    can_block_ips = models.BooleanField(default=False)
    can_revoke_bans = models.BooleanField(default=False)

    # Permisos Administrativos
    can_manage_rules = models.BooleanField(default=False)
    can_manage_nodes = models.BooleanField(default=False)
    can_manage_telegram = models.BooleanField(default=False)
    can_export_reports = models.BooleanField(default=True)
    can_manage_users = models.BooleanField(default=False)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-is_system', 'name']
        verbose_name = 'Rol de Usuario'
        verbose_name_plural = 'Roles de Usuario'

    def permissions_dict(self):
        return {field: bool(getattr(self, field, False)) for field, _ in PERMISSION_FIELDS}

    def enabled_permissions_count(self):
        return sum(1 for field, _ in PERMISSION_FIELDS if getattr(self, field, False))

    def __str__(self):
        return f"{self.name} ({self.code})"


class UserProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='mithril_profile')
    role = models.ForeignKey(
        Role,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='user_profiles',
        help_text="Rol RBAC asignado que define qué módulos puede ver o ejecutar este usuario",
    )
    require_2fa = models.BooleanField(default=True, help_text="Exige configurar 2FA TOTP en el primer acceso")
    notes = models.CharField(max_length=200, blank=True, default='', help_text="Cargo, equipo o notas internas")
    must_change_password = models.BooleanField(default=True, help_text="Exige cambio de contraseña en primer login")
    has_completed_2fa = models.BooleanField(default=False, help_text="Indica si configuró 2FA TOTP")
    totp_secret = models.CharField(max_length=64, blank=True, null=True)
    backup_codes = models.JSONField(default=list, blank=True, help_text="Códigos de emergencia de un solo uso")
    failed_login_attempts = models.IntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def has_perm(self, perm_name):
        if not self.user or not self.user.is_active:
            return False
        if self.user.is_superuser:
            return True
        if self.role:
            return bool(getattr(self.role, perm_name, False))
        return False

    def generate_totp_secret(self):
        if not self.totp_secret:
            self.totp_secret = pyotp.random_base32()
            self.save(update_fields=['totp_secret'])
        return self.totp_secret

    def get_totp_uri(self):
        secret = self.generate_totp_secret()
        return pyotp.totp.TOTP(secret).provisioning_uri(
            name=self.user.username,
            issuer_name="Mithril SIEM"
        )

    def verify_totp(self, token):
        if not self.totp_secret:
            return False
        totp = pyotp.TOTP(self.totp_secret)
        return totp.verify(token, valid_window=1)

    def generate_backup_codes(self, count=5):
        codes = [secrets.token_hex(4).upper() for _ in range(count)]
        self.backup_codes = codes
        self.save(update_fields=['backup_codes'])
        return codes

    def __str__(self):
        r_name = self.role.name if self.role else ('Superadmin' if self.user.is_superuser else 'Sin rol')
        return f"Mithril Profile: {self.user.username} [{r_name}]"


class UserLoginLog(models.Model):
    STATUS_CHOICES = [
        ('SUCCESS', 'Autenticado Correctamente'),
        ('FAILED_CREDENTIALS', 'Credenciales Inválidas'),
        ('FAILED_2FA', 'Fallo en 2FA TOTP'),
        ('LOCKED', 'Cuenta Bloqueada Temporalmente'),
    ]

    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    username_attempted = models.CharField(max_length=150)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True, default='')
    status = models.CharField(max_length=32, choices=STATUS_CHOICES)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.created_at} | {self.username_attempted} | {self.status}"
