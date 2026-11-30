from datetime import date
from django.core.management.base import BaseCommand
from apps.reports.warehouse import (
    consolidate_day,
    purge_raw_traffic_for_day,
    consolidate_and_purge_pending_days,
    run_vacuum_maintenance,
)


class Command(BaseCommand):
    help = (
        "Consolida los datos crudos diarios en las tablas relacionales de estadísticas "
        "y purga TrafficLog de días cerrados para mantener sostenible PostgreSQL."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            '--date',
            type=str,
            default='',
            help='Fecha específica YYYY-MM-DD a consolidar (opcional; por defecto procesa todos los días pendientes).',
        )
        parser.add_argument(
            '--include-today',
            action='store_true',
            help='Genera también una vista previa consolidada del día en curso (sin purgar el día en curso).',
        )
        parser.add_argument(
            '--no-purge',
            action='store_true',
            help='Solo genera estadísticas diarias sin eliminar los registros crudos de TrafficLog.',
        )
        parser.add_argument(
            '--vacuum-full',
            action='store_true',
            help='Ejecuta VACUUM FULL ANALYZE al finalizar para devolver al disco el espacio liberado.',
        )

    def handle(self, *args, **options):
        date_str = (options.get('date') or '').strip()
        no_purge = bool(options.get('no_purge'))
        include_today = bool(options.get('include_today'))
        vacuum_full = bool(options.get('vacuum_full'))

        if date_str:
            target = date.fromisoformat(date_str)
            self.stdout.write(f"📊 Consolidando estadísticas relacionales para {target.isoformat()}...")
            batch = consolidate_day(target, triggered_by='cli_manual')
            self.stdout.write(
                self.style.SUCCESS(
                    f"✅ {target.isoformat()} consolidado: {batch.raw_rows_processed:,} registros crudos -> "
                    f"{batch.facts_generated} hechos relacionales ({batch.duration_seconds:.2f}s)."
                )
            )
            if not no_purge:
                purged = purge_raw_traffic_for_day(target)
                self.stdout.write(self.style.SUCCESS(f"🧹 Registros crudos purgados: {purged:,}"))
            if vacuum_full:
                self.stdout.write("🗜️ Ejecutando VACUUM FULL ANALYZE en detection_trafficlog...")
                run_vacuum_maintenance(full=True)
                self.stdout.write(self.style.SUCCESS("✅ Espacio compactado en disco."))
            return

        self.stdout.write("📊 Iniciando consolidación diaria relacional de días pendientes...")
        res = consolidate_and_purge_pending_days(
            purge_raw=not no_purge,
            include_today_preview=include_today,
            triggered_by='cli_manual',
            vacuum=True,
            vacuum_full=vacuum_full,
            progress_cb=lambda msg: self.stdout.write(msg),
        )
        self.stdout.write(
            self.style.SUCCESS(
                f"✅ Proceso finalizado | Días consolidados: {len(res['days_consolidated'])} "
                f"| Días purgados: {len(res['days_purged'])} "
                f"| Filas crudas procesadas: {res['total_raw_processed']:,} "
                f"| Filas crudas purgadas: {res['total_raw_purged']:,} "
                f"| VACUUM: {'OK' if res['vacuum_executed'] else 'Omitido'}"
            )
        )
        if res['errors']:
            for err in res['errors']:
                self.stdout.write(self.style.ERROR(f"❌ {err}"))
