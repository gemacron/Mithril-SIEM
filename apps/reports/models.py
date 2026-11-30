from django.db import models
from django.contrib.auth.models import User


class AuditTrail(models.Model):
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    action = models.CharField(max_length=64, db_index=True)
    target = models.CharField(max_length=128, blank=True, default='')
    details = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = 'Registro de Auditoría'
        verbose_name_plural = 'Registros de Auditoría'

    def __str__(self):
        return f"{self.created_at} | {self.user.username if self.user else 'System'} -> {self.action} ({self.target})"


# ==============================================================================
# DATA WAREHOUSE RELACIONAL (ESQUEMA ESTRELLA / COPO DE NIEVE EN 3FN)
# Consolida millones de peticiones diarias en estadísticas diarias compactas
# para informes mensuales, trimestrales y anuales sostenibles en el tiempo.
# ==============================================================================

class DimCalendarDay(models.Model):
    """Dimensión de tiempo normalizada: 1 registro por día calendario (hora local del servidor)."""
    date = models.DateField(primary_key=True)
    year = models.PositiveSmallIntegerField(db_index=True)
    quarter = models.PositiveSmallIntegerField(db_index=True)
    month = models.PositiveSmallIntegerField(db_index=True)
    week_iso = models.PositiveSmallIntegerField(db_index=True)
    day_of_month = models.PositiveSmallIntegerField()
    day_of_week = models.PositiveSmallIntegerField()
    is_weekend = models.BooleanField(default=False)

    class Meta:
        ordering = ['-date']
        indexes = [
            models.Index(fields=['year', 'month'], name='idx_dimcal_year_month'),
            models.Index(fields=['year', 'quarter'], name='idx_dimcal_year_quarter'),
        ]
        verbose_name = 'Dimensión Día Calendario'
        verbose_name_plural = 'Dimensiones Días Calendario'

    def __str__(self):
        return self.date.isoformat()


class DimCountry(models.Model):
    """Dimensión geográfica normalizada (código ISO/LAN/CF -> nombre descriptivo)."""
    code = models.CharField(max_length=8, primary_key=True)
    name = models.CharField(max_length=64)

    class Meta:
        ordering = ['code']
        verbose_name = 'Dimensión País / Origen'
        verbose_name_plural = 'Dimensiones Países / Orígenes'

    def __str__(self):
        return f"{self.code} - {self.name}"


class DimProxy(models.Model):
    """
    Dimensión histórica de Nodos Proxy vinculada a nodes.ProxyNode.
    Preserva integridad referencial de estadísticas mensuales/anuales aunque un nodo sea dado de baja.
    """
    proxy_node = models.OneToOneField(
        'nodes.ProxyNode',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='warehouse_dim',
    )
    node_uid = models.CharField(max_length=64, unique=True)
    name = models.CharField(max_length=64, db_index=True)
    ip_address = models.CharField(max_length=64, blank=True, default='')
    location_label = models.CharField(max_length=64, blank=True, default='')
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['name']
        verbose_name = 'Dimensión Nodo Proxy'
        verbose_name_plural = 'Dimensiones Nodos Proxy'

    def __str__(self):
        return f"{self.name} ({self.ip_address or 'Direct'})"


class DimSecurityRule(models.Model):
    """
    Dimensión histórica de Reglas de Seguridad vinculada a detection.SecurityRule.
    Mantiene la trazabilidad analítica aunque una regla sea editada o eliminada en el futuro.
    """
    security_rule = models.OneToOneField(
        'detection.SecurityRule',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='warehouse_dim',
    )
    code = models.CharField(max_length=32, unique=True)
    name = models.CharField(max_length=128)
    category = models.CharField(max_length=32, blank=True, default='SCANNER')
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['code']
        verbose_name = 'Dimensión Regla de Seguridad'
        verbose_name_plural = 'Dimensiones Reglas de Seguridad'

    def __str__(self):
        return f"[{self.code}] {self.name}"


class DailyRollupBatch(models.Model):
    """
    Tabla de control y auditoría ETL del cierre nocturno (00:00).
    Ningún día crudo de TrafficLog puede purgarse sin que su lote esté confirmado COMPLETED.
    """
    STATUS_CHOICES = [
        ('PENDING', 'Pendiente'),
        ('RUNNING', 'En Ejecución'),
        ('COMPLETED', 'Consolidado'),
        ('PURGED', 'Consolidado y Purgado'),
        ('FAILED', 'Error'),
    ]

    calendar_day = models.OneToOneField(
        DimCalendarDay,
        on_delete=models.PROTECT,
        related_name='rollup_batch',
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default='PENDING', db_index=True)
    raw_rows_processed = models.BigIntegerField(default=0)
    raw_rows_purged = models.BigIntegerField(default=0)
    facts_generated = models.PositiveIntegerField(default=0)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    purged_at = models.DateTimeField(null=True, blank=True)
    duration_seconds = models.FloatField(default=0.0)
    triggered_by = models.CharField(max_length=64, blank=True, default='celery_beat')
    error_message = models.TextField(blank=True, default='')
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-calendar_day_id']
        verbose_name = 'Lote de Consolidación Diaria (ETL)'
        verbose_name_plural = 'Lotes de Consolidación Diaria (ETL)'

    def __str__(self):
        return f"ETL {self.calendar_day_id} [{self.status}] ({self.raw_rows_processed} filas)"


class DailyNodeTrafficFact(models.Model):
    """Hecho principal: métricas consolidadas diarias de tráfico y mitigación por Nodo Proxy."""
    calendar_day = models.ForeignKey(
        DimCalendarDay,
        on_delete=models.PROTECT,
        related_name='node_traffic_facts',
    )
    proxy = models.ForeignKey(
        DimProxy,
        on_delete=models.PROTECT,
        related_name='daily_traffic_facts',
    )
    total_requests = models.BigIntegerField(default=0)
    unique_ips = models.PositiveIntegerField(default=0)
    total_bytes_sent = models.BigIntegerField(default=0)
    avg_latency_ms = models.FloatField(default=0.0)
    max_latency_ms = models.FloatField(default=0.0)
    status_2xx = models.BigIntegerField(default=0)
    status_3xx = models.BigIntegerField(default=0)
    status_4xx = models.BigIntegerField(default=0)
    status_5xx = models.BigIntegerField(default=0)
    cloudflare_requests = models.BigIntegerField(default=0)
    direct_public_requests = models.BigIntegerField(default=0)
    lan_requests = models.BigIntegerField(default=0)
    threat_requests = models.BigIntegerField(default=0)
    security_events_count = models.BigIntegerField(default=0)
    ban_candidates_count = models.PositiveIntegerField(default=0)
    bans_created_count = models.PositiveIntegerField(default=0)
    blocked_attempts_count = models.BigIntegerField(default=0)

    class Meta:
        ordering = ['-calendar_day_id', 'proxy_id']
        constraints = [
            models.UniqueConstraint(fields=['calendar_day', 'proxy'], name='uq_daily_node_fact'),
        ]
        indexes = [
            models.Index(fields=['proxy', 'calendar_day'], name='idx_fact_node_proxy_day'),
        ]
        verbose_name = 'Hecho Diario de Tráfico por Proxy'
        verbose_name_plural = 'Hechos Diarios de Tráfico por Proxy'

    def __str__(self):
        return f"{self.calendar_day_id} | {self.proxy.name} ({self.total_requests} reqs)"


class DailyHourlyTrafficFact(models.Model):
    """Hecho horario (00..23 hora local): curva intradía por Nodo Proxy para análisis de horas pico."""
    calendar_day = models.ForeignKey(
        DimCalendarDay,
        on_delete=models.PROTECT,
        related_name='hourly_facts',
    )
    proxy = models.ForeignKey(
        DimProxy,
        on_delete=models.PROTECT,
        related_name='hourly_facts',
    )
    hour = models.PositiveSmallIntegerField()
    total_requests = models.BigIntegerField(default=0)
    unique_ips = models.PositiveIntegerField(default=0)
    error_4xx_5xx = models.BigIntegerField(default=0)
    threat_requests = models.BigIntegerField(default=0)
    bytes_sent = models.BigIntegerField(default=0)

    class Meta:
        ordering = ['-calendar_day_id', 'hour']
        constraints = [
            models.UniqueConstraint(fields=['calendar_day', 'proxy', 'hour'], name='uq_daily_hourly_fact'),
        ]
        indexes = [
            models.Index(fields=['calendar_day', 'hour'], name='idx_fact_hourly_day_hour'),
        ]
        verbose_name = 'Hecho Horario de Tráfico'
        verbose_name_plural = 'Hechos Horarios de Tráfico'


class DailyCountryTrafficFact(models.Model):
    """Hecho geográfico diario: peticiones, IPs únicas, amenazas y bytes por País y Proxy."""
    calendar_day = models.ForeignKey(
        DimCalendarDay,
        on_delete=models.PROTECT,
        related_name='country_facts',
    )
    country = models.ForeignKey(
        DimCountry,
        on_delete=models.PROTECT,
        related_name='daily_facts',
    )
    proxy = models.ForeignKey(
        DimProxy,
        on_delete=models.PROTECT,
        related_name='country_facts',
    )
    total_requests = models.BigIntegerField(default=0)
    unique_ips = models.PositiveIntegerField(default=0)
    threat_requests = models.BigIntegerField(default=0)
    bytes_sent = models.BigIntegerField(default=0)

    class Meta:
        ordering = ['-calendar_day_id', '-total_requests']
        constraints = [
            models.UniqueConstraint(fields=['calendar_day', 'country', 'proxy'], name='uq_daily_country_fact'),
        ]
        indexes = [
            models.Index(fields=['country', 'calendar_day'], name='idx_fact_country_day'),
        ]
        verbose_name = 'Hecho Diario por País'
        verbose_name_plural = 'Hechos Diarios por País'


class DailySecurityRuleFact(models.Model):
    """Hecho diario de seguridad: incidentes y atacantes únicos por Regla, Severidad y Proxy."""
    calendar_day = models.ForeignKey(
        DimCalendarDay,
        on_delete=models.PROTECT,
        related_name='rule_facts',
    )
    rule_dim = models.ForeignKey(
        DimSecurityRule,
        on_delete=models.PROTECT,
        related_name='daily_facts',
    )
    proxy = models.ForeignKey(
        DimProxy,
        on_delete=models.PROTECT,
        related_name='rule_facts',
    )
    severity = models.CharField(max_length=16, default='HIGH')
    events_count = models.BigIntegerField(default=0)
    unique_attacker_ips = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ['-calendar_day_id', '-events_count']
        constraints = [
            models.UniqueConstraint(
                fields=['calendar_day', 'rule_dim', 'proxy', 'severity'],
                name='uq_daily_rule_fact',
            ),
        ]
        indexes = [
            models.Index(fields=['rule_dim', 'calendar_day'], name='idx_fact_rule_day'),
        ]
        verbose_name = 'Hecho Diario de Regla de Seguridad'
        verbose_name_plural = 'Hechos Diarios de Reglas de Seguridad'


class DailyTopAttackerFact(models.Model):
    """Hecho forense diario: Top IPs atacantes o más activas del día vinculadas a su país."""
    calendar_day = models.ForeignKey(
        DimCalendarDay,
        on_delete=models.PROTECT,
        related_name='top_attacker_facts',
    )
    country = models.ForeignKey(
        DimCountry,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='top_attacker_facts',
    )
    client_ip = models.GenericIPAddressField(db_index=True)
    total_requests = models.BigIntegerField(default=0)
    error_requests = models.BigIntegerField(default=0)
    security_events_count = models.PositiveIntegerField(default=0)
    max_risk_score = models.PositiveSmallIntegerField(default=0)
    was_banned = models.BooleanField(default=False)

    class Meta:
        ordering = ['-calendar_day_id', '-security_events_count', '-total_requests']
        constraints = [
            models.UniqueConstraint(fields=['calendar_day', 'client_ip'], name='uq_daily_attacker_fact'),
        ]
        indexes = [
            models.Index(fields=['calendar_day', 'was_banned'], name='idx_fact_attacker_day_ban'),
        ]
        verbose_name = 'Hecho Diario Top IP Atacante'
        verbose_name_plural = 'Hechos Diarios Top IPs Atacantes'


class DailyTopUriFact(models.Model):
    """Hecho diario de rutas HTTP: Top URIs más consultadas o atacadas por Proxy y método."""
    calendar_day = models.ForeignKey(
        DimCalendarDay,
        on_delete=models.PROTECT,
        related_name='top_uri_facts',
    )
    proxy = models.ForeignKey(
        DimProxy,
        on_delete=models.PROTECT,
        related_name='top_uri_facts',
    )
    http_method = models.CharField(max_length=10, default='GET')
    uri_path = models.CharField(max_length=255)
    total_requests = models.BigIntegerField(default=0)
    error_requests = models.BigIntegerField(default=0)
    threat_requests = models.BigIntegerField(default=0)

    class Meta:
        ordering = ['-calendar_day_id', '-threat_requests', '-total_requests']
        constraints = [
            models.UniqueConstraint(
                fields=['calendar_day', 'proxy', 'http_method', 'uri_path'],
                name='uq_daily_uri_fact',
            ),
        ]
        verbose_name = 'Hecho Diario Top Ruta URI'
        verbose_name_plural = 'Hechos Diarios Top Rutas URI'


class SecurityDecisionFeedback(models.Model):
    """
    Dataset relacional supervisado de decisiones de operadores (Web UI y Telegram).
    Almacena de forma permanente cada petición descartada (falso positivo), confirmada (ataque real)
    o revocada con su snapshot técnico completo (URI, query, payload decodificado, headers, UA,
    regla, proxy, país y contexto de rutas recientes) para entrenar futuros agentes IA/ML,
    incluso después de que la purga nocturna elimine TrafficLog crudo.
    """
    DECISION_LABEL_CHOICES = [
        ('FALSE_POSITIVE', 'Descartado (Falso Positivo / Legítimo)'),
        ('TRUE_POSITIVE', 'Confirmado (Ataque Real / Bloqueado)'),
        ('REVOKED_FALSE_POSITIVE', 'Bloqueo Revocado (Falso Positivo Posterior)'),
    ]

    DECISION_SOURCE_CHOICES = [
        ('WEB_UI', 'Panel Web Mithril'),
        ('TELEGRAM_BOT', 'Bot Interactivo Telegram'),
        ('MANUAL_BAN', 'Bloqueo Manual Directo'),
    ]

    calendar_day = models.ForeignKey(
        DimCalendarDay,
        on_delete=models.PROTECT,
        related_name='decision_feedbacks',
    )
    proxy = models.ForeignKey(
        DimProxy,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='decision_feedbacks',
    )
    country = models.ForeignKey(
        DimCountry,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='decision_feedbacks',
    )
    rule_dim = models.ForeignKey(
        DimSecurityRule,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='decision_feedbacks',
    )
    candidate = models.ForeignKey(
        'mitigation.BanCandidate',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='feedback_records',
    )
    security_event = models.ForeignKey(
        'detection.SecurityEvent',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='feedback_records',
    )
    reviewer_user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='security_feedbacks',
    )

    decision_label = models.CharField(max_length=32, choices=DECISION_LABEL_CHOICES, db_index=True)
    decision_source = models.CharField(max_length=24, choices=DECISION_SOURCE_CHOICES, default='WEB_UI', db_index=True)
    reviewer_label = models.CharField(max_length=120, blank=True, default='')
    operator_note = models.TextField(blank=True, default='')
    ban_duration_hours = models.IntegerField(null=True, blank=True)

    # Snapshot completo e inmutable de features HTTP para aprendizaje automático
    client_ip = models.GenericIPAddressField(db_index=True)
    is_cloudflare = models.BooleanField(default=False)
    is_local_ip = models.BooleanField(default=False)
    http_method = models.CharField(max_length=12, blank=True, default='GET')
    host_header = models.CharField(max_length=128, blank=True, default='')
    uri_path = models.TextField(blank=True, default='/')
    query_params = models.TextField(blank=True, default='')
    decoded_payload = models.TextField(blank=True, default='')
    status_code = models.PositiveIntegerField(default=0)
    bytes_sent = models.BigIntegerField(default=0)
    latency_ms = models.FloatField(default=0.0)
    user_agent = models.TextField(blank=True, default='')
    referer = models.TextField(blank=True, default='')
    matched_payload = models.TextField(blank=True, default='')
    risk_score_at_decision = models.PositiveSmallIntegerField(default=0)
    total_violations_at_decision = models.PositiveIntegerField(default=0)
    request_headers_snapshot = models.JSONField(default=dict, blank=True)
    recent_uris_sample = models.JSONField(default=list, blank=True)

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['decision_label', 'calendar_day'], name='idx_feedback_label_day'),
            models.Index(fields=['rule_dim', 'decision_label'], name='idx_feedback_rule_label'),
        ]
        verbose_name = 'Decisión Etiquetada (Aprendizaje IA/ML)'
        verbose_name_plural = 'Decisiones Etiquetadas (Dataset IA/ML)'

    def __str__(self):
        return f"[{self.decision_label}] {self.client_ip} ({self.http_method} {self.uri_path[:40]})"
