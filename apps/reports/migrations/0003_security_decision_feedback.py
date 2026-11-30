import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('detection', '0001_initial'),
        ('mitigation', '0001_initial'),
        ('reports', '0002_daily_warehouse_schema'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='SecurityDecisionFeedback',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                (
                    'decision_label',
                    models.CharField(
                        choices=[
                            ('FALSE_POSITIVE', 'Descartado (Falso Positivo / Legítimo)'),
                            ('TRUE_POSITIVE', 'Confirmado (Ataque Real / Bloqueado)'),
                            ('REVOKED_FALSE_POSITIVE', 'Bloqueo Revocado (Falso Positivo Posterior)'),
                        ],
                        db_index=True,
                        max_length=32,
                    ),
                ),
                (
                    'decision_source',
                    models.CharField(
                        choices=[
                            ('WEB_UI', 'Panel Web Mithril'),
                            ('TELEGRAM_BOT', 'Bot Interactivo Telegram'),
                            ('MANUAL_BAN', 'Bloqueo Manual Directo'),
                        ],
                        db_index=True,
                        default='WEB_UI',
                        max_length=24,
                    ),
                ),
                ('reviewer_label', models.CharField(blank=True, default='', max_length=120)),
                ('operator_note', models.TextField(blank=True, default='')),
                ('ban_duration_hours', models.IntegerField(blank=True, null=True)),
                ('client_ip', models.GenericIPAddressField(db_index=True)),
                ('is_cloudflare', models.BooleanField(default=False)),
                ('is_local_ip', models.BooleanField(default=False)),
                ('http_method', models.CharField(blank=True, default='GET', max_length=12)),
                ('host_header', models.CharField(blank=True, default='', max_length=128)),
                ('uri_path', models.TextField(blank=True, default='/')),
                ('query_params', models.TextField(blank=True, default='')),
                ('decoded_payload', models.TextField(blank=True, default='')),
                ('status_code', models.PositiveIntegerField(default=0)),
                ('bytes_sent', models.BigIntegerField(default=0)),
                ('latency_ms', models.FloatField(default=0.0)),
                ('user_agent', models.TextField(blank=True, default='')),
                ('referer', models.TextField(blank=True, default='')),
                ('matched_payload', models.TextField(blank=True, default='')),
                ('risk_score_at_decision', models.PositiveSmallIntegerField(default=0)),
                ('total_violations_at_decision', models.PositiveIntegerField(default=0)),
                ('request_headers_snapshot', models.JSONField(blank=True, default=dict)),
                ('recent_uris_sample', models.JSONField(blank=True, default=list)),
                ('created_at', models.DateTimeField(auto_now_add=True, db_index=True)),
                (
                    'calendar_day',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='decision_feedbacks',
                        to='reports.dimcalendarday',
                    ),
                ),
                (
                    'candidate',
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name='feedback_records',
                        to='mitigation.bancandidate',
                    ),
                ),
                (
                    'country',
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='decision_feedbacks',
                        to='reports.dimcountry',
                    ),
                ),
                (
                    'proxy',
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='decision_feedbacks',
                        to='reports.dimproxy',
                    ),
                ),
                (
                    'reviewer_user',
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name='security_feedbacks',
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    'rule_dim',
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='decision_feedbacks',
                        to='reports.dimsecurityrule',
                    ),
                ),
                (
                    'security_event',
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name='feedback_records',
                        to='detection.securityevent',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Decisión Etiquetada (Aprendizaje IA/ML)',
                'verbose_name_plural': 'Decisiones Etiquetadas (Dataset IA/ML)',
                'ordering': ['-created_at'],
                'indexes': [
                    models.Index(fields=['decision_label', 'calendar_day'], name='idx_feedback_label_day'),
                    models.Index(fields=['rule_dim', 'decision_label'], name='idx_feedback_rule_label'),
                ],
            },
        ),
    ]
