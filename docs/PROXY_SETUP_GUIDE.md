# 🛡️ Guía Rápida de Conexión de Proxies Nginx a Mithril SIEM

Esta guía explica cómo conectar cualquier servidor proxy inverso **Nginx** (**Rocky Linux, AlmaLinux, RHEL, CentOS, Ubuntu o Debian**) a **Mithril SIEM** en menos de 1 minuto y **sin tocar ni recargar Nginx**.

---

## 🏛️ Flujo de Comunicación (100% en RAM + Fail2ban)

```
┌────────────────────────────────────────────────────────┐
│                   Mithril SIEM Core                    │
│  • Panel Web & API : http://<IP_MITHRIL>:9900          │
│  • Syslog Ingestion: udp://<IP_MITHRIL>:5140           │
└───────────────────────────▲────────────────────────────┘
                            │
              ┌─────────────┴─────────────┐
              │                           │
  [Heartbeat + Sincronización]      [Espejo de Red en RAM]
  Puerto 9900 (HTTP/REST)           Puerto 5140 (UDP)
              │                           │
┌─────────────┴───────────────────────────┴──────────────┐
│        Servidor Proxy (Rocky Linux / Ubuntu)           │
│                                                        │
│  1. mithril-bouncer.service (Servicio systemd)         │
│     • Captura HTTP IPv4/IPv6 + body POST/PUT en RAM    │
│     • Envía telemetría (CPU, RAM, Nginx versión)       │
│     • Autenticado estrictamente con NODE_API_KEY       │
│     • Sincroniza bloqueos aprobados con Fail2ban       │
│                                                        │
│  2. Fail2ban + Kernel ipset (mithril-jail)             │
│     • Bloquea IPs en Kernel (mithril_f2b / iptables)   │
│     • Cero cambios y cero reloads en Nginx             │
└────────────────────────────────────────────────────────┘
```

---

## Paso 1: Dar de Alta el Servidor Proxy en Mithril SIEM

1. Ingresa al panel web de Mithril SIEM: `http://<IP_MITHRIL>:9900`.
2. Ve a **Nodos Proxy** (`/nodes/`) y haz clic en **`+ Alta Proxy`** (`/nodes/create/`).
3. Completa los datos básicos:
   - **Nombre:** Ej. `Proxy-Principal` o `proxy-edge-01`.
   - **Dirección IP:** IP de tu servidor proxy (ej. `<IP_DEL_PROXY>`).
   - **Método de Mitigación:** `Fail2ban + Smart Action (Recomendado - Universal sin tocar Nginx)`.
4. Al guardar, Mithril te mostrará en pantalla el **Comando de Instalación Automática en 1 Línea** con tu `NODE_API_KEY`.

---

## Paso 2: Instalar el Agente en 1 Solo Comando

En la terminal de tu servidor proxy Nginx, ejecuta el comando que te entregó Mithril:

```bash
curl -fsSL http://<IP_MITHRIL>:9900/nodes/install.sh | sudo bash -s -- --server http://<IP_MITHRIL>:9900 --key "<TU_NODE_API_KEY>" --mode fail2ban
```

### ¿Qué realiza este comando automáticamente?
1. Detecta tu distribución Linux (`dnf` o `apt-get`) e instala `python3`, `fail2ban`, `ipset`, `iptables` y `curl`.
2. Configura permisos SELinux en Rocky Linux / RHEL si aplica.
3. Crea y activa el jail `mithril-jail` con la acción `mithril-smart` (`Smart Hybrid Action v3`) en Fail2ban: bloquea ataques directos en `ipset`, aplica coincidencia 100% exacta delimitada por CRLF (`|0d0a|`) sobre la IP real del cliente únicamente en `INPUT`, sin tocar `OUTPUT` (cero cascadas `502 Bad Gateway` en Nginx) y con inmunidad absoluta para Cloudflare, IPs públicas WAN propias, proxies y balanceadores internos.
4. Descarga `/opt/mithril-agent/mithril_bouncer.py` desde tu servidor Mithril SIEM.
5. Crea e inicia el servicio persistente `mithril-bouncer.service` en `systemd`.
6. **No modifica ni recarga Nginx en ningún momento.**

---

## Paso 3: Verificación y Comandos Útiles en el Servidor Proxy

### 1. Ver el log en tiempo real del agente
```bash
sudo journalctl -u mithril-bouncer -n 20 -f
```
Salida esperada:
```text
🛡️  MITHRIL BOUNCER AGENT v3.0 - INICIADO
   SIEM Destino   : http://<IP_MITHRIL>:9900
   Metodo Bloqueo : fail2ban (Jail: mithril-jail)
   Accion Fail2ban: Smart Hybrid Action v3 (Exact-CRLF-INPUT) (Sin OUTPUT)
   Intervalo Sync : 15 segundos
🛡️ [FAIL2BAN] Jail 'mithril-jail' (Smart Hybrid Action v3 (Exact-CRLF-INPUT)) activo y listo.
✅ [FAIL2BAN v3] Sincronización activa: 0 IP(s) bloqueada(s) [ipset L3/L4 + MITHRIL_REALIP exacto CRLF solo INPUT] (Cero cambios en Nginx).
```

### 2. Ver qué IPs están bloqueadas en Fail2ban y en el Kernel (`ipset`)
```bash
# Estado del jail en Fail2ban:
sudo fail2ban-client status mithril-jail

# Lista de IPs cargadas en el conjunto del Kernel (IPv4 / IPv6):
sudo ipset list mithril_f2b
sudo ipset list mithril_f2b6
```

### 3. Ver cuántos intentos/paquetes ha bloqueado el Firewall (`pkts`) y confirmar que `OUTPUT` está limpio
```bash
sudo iptables -L INPUT -n -v | grep -E "mithril_f2b|MITHRIL_REALIP"
sudo iptables -L MITHRIL_REALIP -n -v
sudo iptables -L OUTPUT -n -v | grep MITHRIL_REALIP || echo "OK: OUTPUT libre de MITHRIL_REALIP"
```

### 4. Actualizar el Agente en un Proxy ya Instalado (sin tocar Nginx)
Al reiniciar el agente v3, migra automáticamente `/etc/fail2ban/action.d/mithril-smart.conf`, elimina cualquier regla legacy de `OUTPUT`, purga reglas sin delimitador CRLF y protege dinámicamente los rangos de Cloudflare, IPs públicas WAN de todos los proxies, gateways y balanceadores internos:
```bash
sudo curl -fsSL "http://<IP_MITHRIL>:9900/nodes/mithril_bouncer.py" -o /opt/mithril-agent/mithril_bouncer.py
sudo systemctl restart mithril-bouncer
```

### 5. Cambiar la IP del Servidor Mithril (si mudas el SIEM de servidor)
```bash
sudo sed -i 's|^Environment="MITHRIL_URL=.*|Environment="MITHRIL_URL=http://<NUEVA_IP_MITHRIL>:9900"|' /etc/systemd/system/mithril-bouncer.service
sudo curl -fsSL "http://<NUEVA_IP_MITHRIL>:9900/nodes/mithril_bouncer.py" -o /opt/mithril-agent/mithril_bouncer.py
sudo systemctl daemon-reload && sudo systemctl restart mithril-bouncer
```
