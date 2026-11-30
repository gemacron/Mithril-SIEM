from celery import shared_task
from .warehouse import consolidate_and_purge_pending_days


@shared_task(name='apps.reports.tasks.run_midnight_daily_rollup_task')
def run_midnight_daily_rollup_task(triggered_by='celery_beat', include_today_preview=False, purge_raw=True):
    """
    Servicio paralelo ejecutado por mithril-worker (agendado por mithril-beat a las 00:05 hora local):
    consolida las estadísticas diarias en las tablas relacionales de hechos y purga los datos crudos
    de TrafficLog de los días cerrados sin afectar la disponibilidad de mithril-web.
    """
    return consolidate_and_purge_pending_days(
        purge_raw=purge_raw,
        include_today_preview=include_today_preview,
        triggered_by=triggered_by,
        vacuum=True,
        vacuum_full=False,
    )
