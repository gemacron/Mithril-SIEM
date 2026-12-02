import django.db.models.deletion
from django.db import migrations, models


def seed_default_roles_and_assign_existing_users(apps, schema_editor):
    Role = apps.get_model('core', 'Role')
    UserProfile = apps.get_model('core', 'UserProfile')
    User = apps.get_model('auth', 'User')

    defaults = [
        {
            'code': 'SUPERADMIN',
            'name': 'Administrador Total',
            'description': 'Control total sobre todos los módulos, bloqueos, reglas, proxies, Telegram, usuarios y roles.',
            'badge_color': 'critical',
            'is_system': True,
            'can_view_dashboard': True,
            'can_view_threats': True,
            'can_view_nodes': True,
            'can_view_rules': True,
            'can_view_reports': True,
            'can_block_ips': True,
            'can_revoke_bans': True,
            'can_manage_rules': True,
            'can_manage_nodes': True,
            'can_manage_telegram': True,
            'can_export_reports': True,
            'can_manage_users': True,
        },
        {
            'code': 'SOC_OPERATOR',
            'name': 'Operador SOC',
            'description': 'Monitoreo completo con permiso para aprobar bloqueos, bloquear manualmente, descartar candidatos, desbloquear IPs y exportar reportes.',
            'badge_color': 'cyan',
            'is_system': True,
            'can_view_dashboard': True,
            'can_view_threats': True,
            'can_view_nodes': True,
            'can_view_rules': True,
            'can_view_reports': True,
            'can_block_ips': True,
            'can_revoke_bans': True,
            'can_manage_rules': False,
            'can_manage_nodes': False,
            'can_manage_telegram': False,
            'can_export_reports': True,
            'can_manage_users': False,
        },
        {
            'code': 'SOC_VIEWER',
            'name': 'Visualizador (Solo Lectura)',
            'description': 'Acceso de solo lectura a dashboard, mapas, alertas, proxies, reglas, gráficos y reportes. No puede bloquear, descartar ni modificar configuraciones.',
            'badge_color': 'safe',
            'is_system': True,
            'can_view_dashboard': True,
            'can_view_threats': True,
            'can_view_nodes': True,
            'can_view_rules': True,
            'can_view_reports': True,
            'can_block_ips': False,
            'can_revoke_bans': False,
            'can_manage_rules': False,
            'can_manage_nodes': False,
            'can_manage_telegram': False,
            'can_export_reports': False,
            'can_manage_users': False,
        },
        {
            'code': 'SOC_AUDITOR',
            'name': 'Auditor / Informes',
            'description': 'Visualización de alertas, reportes históricos, gráficos y exportación CSV/JSON/JSONL sin permisos operativos de bloqueo ni cambios.',
            'badge_color': 'medium',
            'is_system': True,
            'can_view_dashboard': True,
            'can_view_threats': True,
            'can_view_nodes': False,
            'can_view_rules': True,
            'can_view_reports': True,
            'can_block_ips': False,
            'can_revoke_bans': False,
            'can_manage_rules': False,
            'can_manage_nodes': False,
            'can_manage_telegram': False,
            'can_export_reports': True,
            'can_manage_users': False,
        },
    ]

    role_map = {}
    for cfg in defaults:
        code = cfg['code']
        role_obj, _ = Role.objects.get_or_create(code=code, defaults=cfg)
        role_map[code] = role_obj

    # Preservar 100% el acceso de todos los usuarios ya existentes en la BD
    for user in User.objects.all():
        profile, _ = UserProfile.objects.get_or_create(user=user)
        if profile.role_id is None:
            if user.is_superuser or user.is_staff:
                profile.role = role_map['SUPERADMIN']
            else:
                profile.role = role_map['SOC_VIEWER']
            profile.save(update_fields=['role'])


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0001_initial'),
    ]

    operations = [
        migrations.CreateModel(
            name='Role',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('code', models.CharField(help_text='Código único en mayúsculas (ej: SOC_OPERATOR)', max_length=32, unique=True)),
                ('name', models.CharField(help_text='Nombre descriptivo del rol', max_length=64, unique=True)),
                ('description', models.TextField(blank=True, default='')),
                (
                    'badge_color',
                    models.CharField(
                        choices=[
                            ('critical', 'Rojo (Administrador)'),
                            ('high', 'Naranja (Seguridad)'),
                            ('cyan', 'Cian (Operador SOC)'),
                            ('safe', 'Verde (Visualizador)'),
                            ('medium', 'Amarillo (Auditor)'),
                            ('low', 'Azul (Personalizado)'),
                        ],
                        default='low',
                        max_length=16,
                    ),
                ),
                ('is_system', models.BooleanField(default=False, help_text='Los roles base del sistema no pueden eliminarse')),
                ('can_view_dashboard', models.BooleanField(default=True)),
                ('can_view_threats', models.BooleanField(default=True)),
                ('can_view_nodes', models.BooleanField(default=True)),
                ('can_view_rules', models.BooleanField(default=True)),
                ('can_view_reports', models.BooleanField(default=True)),
                ('can_block_ips', models.BooleanField(default=False)),
                ('can_revoke_bans', models.BooleanField(default=False)),
                ('can_manage_rules', models.BooleanField(default=False)),
                ('can_manage_nodes', models.BooleanField(default=False)),
                ('can_manage_telegram', models.BooleanField(default=False)),
                ('can_export_reports', models.BooleanField(default=True)),
                ('can_manage_users', models.BooleanField(default=False)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
            ],
            options={
                'verbose_name': 'Rol de Usuario',
                'verbose_name_plural': 'Roles de Usuario',
                'ordering': ['-is_system', 'name'],
            },
        ),
        migrations.AddField(
            model_name='userprofile',
            name='notes',
            field=models.CharField(blank=True, default='', help_text='Cargo, equipo o notas internas', max_length=200),
        ),
        migrations.AddField(
            model_name='userprofile',
            name='require_2fa',
            field=models.BooleanField(default=True, help_text='Exige configurar 2FA TOTP en el primer acceso'),
        ),
        migrations.AddField(
            model_name='userprofile',
            name='role',
            field=models.ForeignKey(
                blank=True,
                help_text='Rol RBAC asignado que define qué módulos puede ver o ejecutar este usuario',
                null=True,
                on_delete=django.db.models.deletion.PROTECT,
                related_name='user_profiles',
                to='core.role',
            ),
        ),
        migrations.RunPython(seed_default_roles_and_assign_existing_users, migrations.RunPython.noop),
    ]
