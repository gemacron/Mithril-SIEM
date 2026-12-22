#!/bin/bash
set -e

echo "=========================================="
echo "🛡️  MITHRIL SIEM - INICIALIZANDO ENTORNO"
echo "=========================================="

# Esperar a PostgreSQL
if [ -n "$DB_HOST" ]; then
    echo "Esperando conexión a PostgreSQL en $DB_HOST:$DB_PORT..."
    while ! nc -z "$DB_HOST" "$DB_PORT"; do
      sleep 1
    done
    echo "✅ Conexión con PostgreSQL establecida."
fi

# Esperar a Redis
if [ -n "$REDIS_HOST" ]; then
    echo "Esperando conexión a Redis en $REDIS_HOST:$REDIS_PORT..."
    while ! nc -z "$REDIS_HOST" "$REDIS_PORT"; do
      sleep 1
    done
    echo "✅ Conexión con Redis establecida."
fi

# Crear y aplicar migraciones
echo "Generando migraciones para aplicaciones Mithril..."
python manage.py makemigrations core nodes detection mitigation notifications reports --noinput

echo "Aplicando migraciones de base de datos..."
python manage.py migrate --noinput

# Sembrar reglas de seguridad iniciales y usuario root con cambio obligatorio
echo "Inicializando reglas de seguridad y cuenta root..."
python manage.py init_mithril_system

# Recolectar archivos estáticos
echo "Recolectando estáticos..."
python manage.py collectstatic --noinput

# Asegurar directorio de datos para la base offline GeoIP City (.mmdb)
mkdir -p /app/data

echo "=========================================="
echo "🚀 MITHRIL SIEM LISTO. ARRANCANDO SERVIDOR."
echo "=========================================="

# Si es el contenedor web (daphne), supervisar receptor Syslog UDP, Bot de Telegram y Daphne
# con propagación limpia de SIGTERM/SIGINT para cerrar ordenadamente antes del timeout de Podman.
if [ "$1" = "daphne" ]; then
    SYSLOG_PID=""
    BOT_PID=""
    WEB_PID=""
    SHUTTING_DOWN=0

    _is_pid_running() {
        local pid="$1" line=""
        [ -n "$pid" ] || return 1
        kill -0 "$pid" 2>/dev/null || return 1
        if [ -r "/proc/$pid/status" ]; then
            while IFS= read -r line; do
                case "$line" in
                    State:*Z*) return 1 ;;
                    State:*) break ;;
                esac
            done < "/proc/$pid/status"
        fi
        return 0
    }

    _graceful_shutdown() {
        set +e
        if [ "$SHUTTING_DOWN" -eq 1 ]; then
            return
        fi
        SHUTTING_DOWN=1
        echo "🛑 Señal de apagado recibida en mithril-web. Deteniendo servicios ordenadamente..."

        # 1. Pedir cierre limpio al receptor Syslog UDP y al Bot de Telegram en paralelo
        if _is_pid_running "$SYSLOG_PID"; then
            kill -TERM "$SYSLOG_PID" 2>/dev/null || true
        fi
        if _is_pid_running "$BOT_PID"; then
            kill -TERM "$BOT_PID" 2>/dev/null || true
        fi

        # 2. Dar hasta 1.5s al receptor Syslog para vaciar su micro-lote actual contra Daphne
        for _ in 1 2 3; do
            if ! _is_pid_running "$SYSLOG_PID"; then
                break
            fi
            sleep 0.5
        done

        # 3. Detener Daphne (Web/WebSockets)
        if _is_pid_running "$WEB_PID"; then
            kill -TERM "$WEB_PID" 2>/dev/null || true
        fi

        # 4. Esperar hasta 5s a que todos terminen limpiamente (muy por debajo de los 10s de Podman)
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            alive=0
            for p in "$WEB_PID" "$BOT_PID" "$SYSLOG_PID"; do
                if _is_pid_running "$p"; then
                    alive=1
                fi
            done
            if [ "$alive" -eq 0 ]; then
                break
            fi
            sleep 0.5
        done

        # 5. Garantizar salida limpia si algún socket externo quedó bloqueado
        for p in "$WEB_PID" "$BOT_PID" "$SYSLOG_PID"; do
            if _is_pid_running "$p"; then
                kill -KILL "$p" 2>/dev/null || true
            fi
        done
        wait 2>/dev/null || true
        echo "✅ mithril-web detenido ordenadamente."
        exit 0
    }

    trap _graceful_shutdown SIGTERM SIGINT

    if [ -f "/app/mithril_lan_proxy.py" ]; then
        echo "📡 Iniciando receptor Syslog UDP (puerto 5140) en segundo plano..."
        python /app/mithril_lan_proxy.py --syslog-only &
        SYSLOG_PID=$!
    fi
    echo "🤖 Iniciando Bot Interactivo de Telegram (Long Polling) en segundo plano..."
    python /app/manage.py run_telegram_bot &
    BOT_PID=$!

    # Asegurar cierre rápido de WebSockets al recibir SIGTERM (--application-close-timeout 2)
    HAS_CLOSE_TIMEOUT=0
    for arg in "$@"; do
        if [ "$arg" = "--application-close-timeout" ]; then
            HAS_CLOSE_TIMEOUT=1
            break
        fi
    done

    if [ "$HAS_CLOSE_TIMEOUT" -eq 0 ]; then
        shift
        daphne --application-close-timeout 2 "$@" &
    else
        "$@" &
    fi
    WEB_PID=$!

    # Esperar al proceso principal Daphne (Bash interrumpe 'wait' inmediatamente al llegar SIGTERM)
    set +e
    wait "$WEB_PID"
    WEB_EXIT=$?
    set -e

    if [ "$SHUTTING_DOWN" -eq 0 ]; then
        for p in "$SYSLOG_PID" "$BOT_PID"; do
            if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
                kill -TERM "$p" 2>/dev/null || true
            fi
        done
        wait 2>/dev/null || true
    fi
    exit "$WEB_EXIT"
fi

exec "$@"
