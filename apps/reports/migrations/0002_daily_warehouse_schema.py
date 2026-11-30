import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('detection', '0001_initial'),
        ('nodes', '0001_initial'),
        ('reports', '0001_initial'),
    ]

    operations = [
        migrations.CreateModel(
            name='DimCalendarDay',
            fields=[
                ('date', models.DateField(primary_key=True, serialize=False)),
                ('year', models.PositiveSmallIntegerField(db_index=True)),
                ('quarter', models.PositiveSmallIntegerField(db_index=True)),
                ('month', models.PositiveSmallIntegerField(db_index=True)),
                ('week_iso', models.PositiveSmallIntegerField(db_index=True)),
                ('day_of_month', models.PositiveSmallIntegerField()),
                ('day_of_week', models.PositiveSmallIntegerField()),
                ('is_weekend', models.BooleanField(default=False)),
            ],
            options={
                'verbose_name': 'Dimensión Día Calendario',
                'verbose_name_plural': 'Dimensiones Días Calendario',
                'ordering': ['-date'],
                'indexes': [
                    models.Index(fields=['year', 'month'], name='idx_dimcal_year_month'),
                    models.Index(fields=['year', 'quarter'], name='idx_dimcal_year_quarter'),
                ],
            },
        ),
        migrations.CreateModel(
            name='DimCountry',
            fields=[
                ('code', models.CharField(max_length=8, primary_key=True, serialize=False)),
                ('name', models.CharField(max_length=64)),
            ],
            options={
                'verbose_name': 'Dimensión País / Origen',
                'verbose_name_plural': 'Dimensiones Países / Orígenes',
                'ordering': ['code'],
            },
        ),
        migrations.CreateModel(
            name='DimProxy',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('node_uid', models.CharField(max_length=64, unique=True)),
                ('name', models.CharField(db_index=True, max_length=64)),
                ('ip_address', models.CharField(blank=True, default='', max_length=64)),
                ('location_label', models.CharField(blank=True, default='', max_length=64)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                (
                    'proxy_node',
                    models.OneToOneField(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name='warehouse_dim',
                        to='nodes.proxynode',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Dimensión Nodo Proxy',
                'verbose_name_plural': 'Dimensiones Nodos Proxy',
                'ordering': ['name'],
            },
        ),
        migrations.CreateModel(
            name='DimSecurityRule',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('code', models.CharField(max_length=32, unique=True)),
                ('name', models.CharField(max_length=128)),
                ('category', models.CharField(blank=True, default='SCANNER', max_length=32)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                (
                    'security_rule',
                    models.OneToOneField(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name='warehouse_dim',
                        to='detection.securityrule',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Dimensión Regla de Seguridad',
                'verbose_name_plural': 'Dimensiones Reglas de Seguridad',
                'ordering': ['code'],
            },
        ),
        migrations.CreateModel(
            name='DailyRollupBatch',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                (
                    'status',
                    models.CharField(
                        choices=[
                            ('PENDING', 'Pendiente'),
                            ('RUNNING', 'En Ejecución'),
                            ('COMPLETED', 'Consolidado'),
                            ('PURGED', 'Consolidado y Purgado'),
                            ('FAILED', 'Error'),
                        ],
                        db_index=True,
                        default='PENDING',
                        max_length=16,
                    ),
                ),
                ('raw_rows_processed', models.BigIntegerField(default=0)),
                ('raw_rows_purged', models.BigIntegerField(default=0)),
                ('facts_generated', models.PositiveIntegerField(default=0)),
                ('started_at', models.DateTimeField(blank=True, null=True)),
                ('completed_at', models.DateTimeField(blank=True, null=True)),
                ('purged_at', models.DateTimeField(blank=True, null=True)),
                ('duration_seconds', models.FloatField(default=0.0)),
                ('triggered_by', models.CharField(blank=True, default='celery_beat', max_length=64)),
                ('error_message', models.TextField(blank=True, default='')),
                ('updated_at', models.DateTimeField(auto_now=True)),
                (
                    'calendar_day',
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='rollup_batch',
                        to='reports.dimcalendarday',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Lote de Consolidación Diaria (ETL)',
                'verbose_name_plural': 'Lotes de Consolidación Diaria (ETL)',
                'ordering': ['-calendar_day_id'],
            },
        ),
        migrations.CreateModel(
            name='DailyNodeTrafficFact',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('total_requests', models.BigIntegerField(default=0)),
                ('unique_ips', models.PositiveIntegerField(default=0)),
                ('total_bytes_sent', models.BigIntegerField(default=0)),
                ('avg_latency_ms', models.FloatField(default=0.0)),
                ('max_latency_ms', models.FloatField(default=0.0)),
                ('status_2xx', models.BigIntegerField(default=0)),
                ('status_3xx', models.BigIntegerField(default=0)),
                ('status_4xx', models.BigIntegerField(default=0)),
                ('status_5xx', models.BigIntegerField(default=0)),
                ('cloudflare_requests', models.BigIntegerField(default=0)),
                ('direct_public_requests', models.BigIntegerField(default=0)),
                ('lan_requests', models.BigIntegerField(default=0)),
                ('threat_requests', models.BigIntegerField(default=0)),
                ('security_events_count', models.BigIntegerField(default=0)),
                ('ban_candidates_count', models.PositiveIntegerField(default=0)),
                ('bans_created_count', models.PositiveIntegerField(default=0)),
                ('blocked_attempts_count', models.BigIntegerField(default=0)),
                (
                    'calendar_day',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='node_traffic_facts',
                        to='reports.dimcalendarday',
                    ),
                ),
                (
                    'proxy',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='daily_traffic_facts',
                        to='reports.dimproxy',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Hecho Diario de Tráfico por Proxy',
                'verbose_name_plural': 'Hechos Diarios de Tráfico por Proxy',
                'ordering': ['-calendar_day_id', 'proxy_id'],
                'indexes': [models.Index(fields=['proxy', 'calendar_day'], name='idx_fact_node_proxy_day')],
            },
        ),
        migrations.CreateModel(
            name='DailyHourlyTrafficFact',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('hour', models.PositiveSmallIntegerField()),
                ('total_requests', models.BigIntegerField(default=0)),
                ('unique_ips', models.PositiveIntegerField(default=0)),
                ('error_4xx_5xx', models.BigIntegerField(default=0)),
                ('threat_requests', models.BigIntegerField(default=0)),
                ('bytes_sent', models.BigIntegerField(default=0)),
                (
                    'calendar_day',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='hourly_facts',
                        to='reports.dimcalendarday',
                    ),
                ),
                (
                    'proxy',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='hourly_facts',
                        to='reports.dimproxy',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Hecho Horario de Tráfico',
                'verbose_name_plural': 'Hechos Horarios de Tráfico',
                'ordering': ['-calendar_day_id', 'hour'],
                'indexes': [models.Index(fields=['calendar_day', 'hour'], name='idx_fact_hourly_day_hour')],
            },
        ),
        migrations.CreateModel(
            name='DailyCountryTrafficFact',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('total_requests', models.BigIntegerField(default=0)),
                ('unique_ips', models.PositiveIntegerField(default=0)),
                ('threat_requests', models.BigIntegerField(default=0)),
                ('bytes_sent', models.BigIntegerField(default=0)),
                (
                    'calendar_day',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='country_facts',
                        to='reports.dimcalendarday',
                    ),
                ),
                (
                    'country',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='daily_facts',
                        to='reports.dimcountry',
                    ),
                ),
                (
                    'proxy',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='country_facts',
                        to='reports.dimproxy',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Hecho Diario por País',
                'verbose_name_plural': 'Hechos Diarios por País',
                'ordering': ['-calendar_day_id', '-total_requests'],
                'indexes': [models.Index(fields=['country', 'calendar_day'], name='idx_fact_country_day')],
            },
        ),
        migrations.CreateModel(
            name='DailySecurityRuleFact',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('severity', models.CharField(default='HIGH', max_length=16)),
                ('events_count', models.BigIntegerField(default=0)),
                ('unique_attacker_ips', models.PositiveIntegerField(default=0)),
                (
                    'calendar_day',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='rule_facts',
                        to='reports.dimcalendarday',
                    ),
                ),
                (
                    'proxy',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='rule_facts',
                        to='reports.dimproxy',
                    ),
                ),
                (
                    'rule_dim',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='daily_facts',
                        to='reports.dimsecurityrule',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Hecho Diario de Regla de Seguridad',
                'verbose_name_plural': 'Hechos Diarios de Reglas de Seguridad',
                'ordering': ['-calendar_day_id', '-events_count'],
                'indexes': [models.Index(fields=['rule_dim', 'calendar_day'], name='idx_fact_rule_day')],
            },
        ),
        migrations.CreateModel(
            name='DailyTopAttackerFact',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('client_ip', models.GenericIPAddressField(db_index=True)),
                ('total_requests', models.BigIntegerField(default=0)),
                ('error_requests', models.BigIntegerField(default=0)),
                ('security_events_count', models.PositiveIntegerField(default=0)),
                ('max_risk_score', models.PositiveSmallIntegerField(default=0)),
                ('was_banned', models.BooleanField(default=False)),
                (
                    'calendar_day',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='top_attacker_facts',
                        to='reports.dimcalendarday',
                    ),
                ),
                (
                    'country',
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='top_attacker_facts',
                        to='reports.dimcountry',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Hecho Diario Top IP Atacante',
                'verbose_name_plural': 'Hechos Diarios Top IPs Atacantes',
                'ordering': ['-calendar_day_id', '-security_events_count', '-total_requests'],
                'indexes': [models.Index(fields=['calendar_day', 'was_banned'], name='idx_fact_attacker_day_ban')],
            },
        ),
        migrations.CreateModel(
            name='DailyTopUriFact',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('http_method', models.CharField(default='GET', max_length=10)),
                ('uri_path', models.CharField(max_length=255)),
                ('total_requests', models.BigIntegerField(default=0)),
                ('error_requests', models.BigIntegerField(default=0)),
                ('threat_requests', models.BigIntegerField(default=0)),
                (
                    'calendar_day',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='top_uri_facts',
                        to='reports.dimcalendarday',
                    ),
                ),
                (
                    'proxy',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='top_uri_facts',
                        to='reports.dimproxy',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Hecho Diario Top Ruta URI',
                'verbose_name_plural': 'Hechos Diarios Top Rutas URI',
                'ordering': ['-calendar_day_id', '-threat_requests', '-total_requests'],
            },
        ),
        migrations.AddConstraint(
            model_name='dailynodetrafficfact',
            constraint=models.UniqueConstraint(fields=('calendar_day', 'proxy'), name='uq_daily_node_fact'),
        ),
        migrations.AddConstraint(
            model_name='dailyhourlytrafficfact',
            constraint=models.UniqueConstraint(fields=('calendar_day', 'proxy', 'hour'), name='uq_daily_hourly_fact'),
        ),
        migrations.AddConstraint(
            model_name='dailycountrytrafficfact',
            constraint=models.UniqueConstraint(fields=('calendar_day', 'country', 'proxy'), name='uq_daily_country_fact'),
        ),
        migrations.AddConstraint(
            model_name='dailysecurityrulefact',
            constraint=models.UniqueConstraint(fields=('calendar_day', 'rule_dim', 'proxy', 'severity'), name='uq_daily_rule_fact'),
        ),
        migrations.AddConstraint(
            model_name='dailytopattackerfact',
            constraint=models.UniqueConstraint(fields=('calendar_day', 'client_ip'), name='uq_daily_attacker_fact'),
        ),
        migrations.AddConstraint(
            model_name='dailytopurifact',
            constraint=models.UniqueConstraint(fields=('calendar_day', 'proxy', 'http_method', 'uri_path'), name='uq_daily_uri_fact'),
        ),
    ]
