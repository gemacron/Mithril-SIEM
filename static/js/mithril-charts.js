/* ============================================================================
   MITHRIL SIEM — MOTOR DE GRÁFICOS ESTADÍSTICOS NATIVO (HTML5 CANVAS HiDPI)
   100% autónomo sin CDN externos (funciona en redes LAN aisladas).
   Soporta: Serie Temporal Dual, Curva Horaria 24h, Donas y Barras Horizontales.
   ============================================================================ */
(function (global) {
  'use strict';

  const COLORS = {
    cyan: '#00e5ff',
    emerald: '#00e676',
    crimson: '#ff3366',
    amber: '#ff9900',
    purple: '#a855f7',
    blue: '#3b82f6',
    slate: '#64748b',
    grid: 'rgba(148, 163, 184, 0.12)',
    axisText: '#94a3b8',
    mainText: '#f1f5f9',
  };

  let tooltipEl = null;

  function ensureTooltip() {
    if (tooltipEl) return tooltipEl;
    tooltipEl = document.createElement('div');
    tooltipEl.style.cssText = [
      'position:fixed',
      'pointer-events:none',
      'z-index:10050',
      'display:none',
      'background:rgba(7,10,18,0.96)',
      'border:1px solid rgba(0,229,255,0.55)',
      'border-radius:6px',
      'padding:0.5rem 0.7rem',
      'color:#f1f5f9',
      'font-family:JetBrains Mono,Consolas,monospace',
      'font-size:0.74rem',
      'line-height:1.45',
      'box-shadow:0 8px 24px rgba(0,0,0,0.65)',
      'max-width:290px',
    ].join(';');
    document.body.appendChild(tooltipEl);
    return tooltipEl;
  }

  function showTooltip(ev, html) {
    const tip = ensureTooltip();
    tip.innerHTML = html;
    tip.style.display = 'block';
    const pad = 14;
    let x = ev.clientX + pad;
    let y = ev.clientY + pad;
    const rect = tip.getBoundingClientRect();
    if (x + rect.width > window.innerWidth - 10) x = ev.clientX - rect.width - pad;
    if (y + rect.height > window.innerHeight - 10) y = ev.clientY - rect.height - pad;
    tip.style.left = Math.max(8, x) + 'px';
    tip.style.top = Math.max(8, y) + 'px';
  }

  function hideTooltip() {
    if (tooltipEl) tooltipEl.style.display = 'none';
  }

  function fmtNum(n) {
    const v = Number(n || 0);
    if (Math.abs(v) >= 1e9) return (v / 1e9).toFixed(2) + 'B';
    if (Math.abs(v) >= 1e6) return (v / 1e6).toFixed(2) + 'M';
    if (Math.abs(v) >= 1e3) return (v / 1e3).toFixed(1) + 'K';
    return String(Math.round(v));
  }

  function fmtExact(n) {
    return Number(n || 0).toLocaleString('es-ES');
  }

  function setupCanvas(canvas) {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const rect = canvas.parentElement.getBoundingClientRect();
    const cssW = Math.max(240, Math.floor(rect.width || canvas.clientWidth || 500));
    const cssH = Math.max(180, parseInt(canvas.getAttribute('data-height') || '260', 10));
    canvas.width = Math.floor(cssW * dpr);
    canvas.height = Math.floor(cssH * dpr);
    canvas.style.width = cssW + 'px';
    canvas.style.height = cssH + 'px';
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, w: cssW, h: cssH };
  }

  function drawEmptyState(ctx, w, h, msg) {
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = COLORS.slate;
    ctx.font = '13px Inter, sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(msg || 'Sin datos consolidados en el periodo seleccionado', w / 2, h / 2);
  }

  // 1. SERIE TEMPORAL: Área de Peticiones + Barras de Incidentes + Línea de Errores
  function renderTimeSeries(canvasId, series) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const { ctx, w, h } = setupCanvas(canvas);
    if (!series || !series.length) {
      drawEmptyState(ctx, w, h, 'Sin días consolidados para graficar en este periodo');
      return;
    }

    const pad = { top: 20, right: 20, bottom: 42, left: 58 };
    const cw = w - pad.left - pad.right;
    const ch = h - pad.top - pad.bottom;

    const maxReqs = Math.max(1, ...series.map(d => Number(d.reqs || 0)));
    const maxEvents = Math.max(1, ...series.map(d => Number(d.events || 0)));

    function draw(hoverIdx) {
      ctx.clearRect(0, 0, w, h);

      // Grilla horizontal
      ctx.font = '11px JetBrains Mono, monospace';
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';
      for (let i = 0; i <= 4; i++) {
        const y = pad.top + (ch * i) / 4;
        const val = maxReqs * (1 - i / 4);
        ctx.strokeStyle = COLORS.grid;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(w - pad.right, y);
        ctx.stroke();

        ctx.fillStyle = COLORS.axisText;
        ctx.fillText(fmtNum(val), pad.left - 8, y);
      }

      const stepX = series.length > 1 ? cw / (series.length - 1) : 0;
      const pts = series.map((d, i) => {
        const x = series.length > 1 ? pad.left + i * stepX : pad.left + cw / 2;
        const yReq = pad.top + ch - (Number(d.reqs || 0) / maxReqs) * ch;
        const yErr = pad.top + ch - (Number(d.errs || 0) / maxReqs) * ch;
        const evH = (Number(d.events || 0) / maxEvents) * (ch * 0.45);
        return { x, yReq, yErr, evH, d };
      });

      // Área sombreada bajo la curva de peticiones
      const grad = ctx.createLinearGradient(0, pad.top, 0, pad.top + ch);
      grad.addColorStop(0, 'rgba(0, 229, 255, 0.28)');
      grad.addColorStop(1, 'rgba(0, 229, 255, 0.01)');
      ctx.beginPath();
      ctx.moveTo(pts[0].x, pad.top + ch);
      pts.forEach(p => ctx.lineTo(p.x, p.yReq));
      ctx.lineTo(pts[pts.length - 1].x, pad.top + ch);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();

      // Barras de incidentes de seguridad (escala relativa inferior)
      const barW = Math.max(4, Math.min(18, (cw / Math.max(series.length, 6)) * 0.42));
      pts.forEach((p, idx) => {
        if (p.d.events > 0) {
          ctx.fillStyle = idx === hoverIdx ? '#ff5c85' : 'rgba(255, 51, 102, 0.72)';
          ctx.fillRect(p.x - barW / 2, pad.top + ch - p.evH, barW, p.evH);
        }
      });

      // Línea de errores 4xx/5xx (ámbar punteada)
      ctx.beginPath();
      ctx.setLineDash([4, 3]);
      pts.forEach((p, i) => (i === 0 ? ctx.moveTo(p.x, p.yErr) : ctx.lineTo(p.x, p.yErr)));
      ctx.strokeStyle = 'rgba(255, 153, 0, 0.85)';
      ctx.lineWidth = 1.6;
      ctx.stroke();
      ctx.setLineDash([]);

      // Línea principal de peticiones (cian neón)
      ctx.beginPath();
      pts.forEach((p, i) => (i === 0 ? ctx.moveTo(p.x, p.yReq) : ctx.lineTo(p.x, p.yReq)));
      ctx.strokeStyle = COLORS.cyan;
      ctx.lineWidth = 2.4;
      ctx.stroke();

      // Puntos y etiquetas eje X
      const maxLabels = Math.max(2, Math.floor(cw / 78));
      const labelEvery = Math.max(1, Math.ceil(series.length / maxLabels));
      ctx.textAlign = 'center';
      ctx.textBaseline = 'top';
      pts.forEach((p, i) => {
        const isHover = i === hoverIdx;
        ctx.beginPath();
        ctx.arc(p.x, p.yReq, isHover ? 5.5 : 3, 0, Math.PI * 2);
        ctx.fillStyle = isHover ? '#ffffff' : COLORS.cyan;
        ctx.fill();
        if (isHover) {
          ctx.strokeStyle = 'rgba(0, 229, 255, 0.5)';
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.moveTo(p.x, pad.top);
          ctx.lineTo(p.x, pad.top + ch);
          ctx.stroke();
        }
        if (i % labelEvery === 0 || i === series.length - 1) {
          ctx.fillStyle = COLORS.axisText;
          const shortLbl = String(p.d.label || '').length > 10 ? String(p.d.label).slice(0, 10) : String(p.d.label);
          ctx.fillText(shortLbl, p.x, pad.top + ch + 10);
        }
      });
    }

    draw(-1);

    canvas.onmousemove = function (ev) {
      const rect = canvas.getBoundingClientRect();
      const mx = ev.clientX - rect.left;
      const stepX = series.length > 1 ? cw / (series.length - 1) : cw;
      let idx = series.length > 1 ? Math.round((mx - pad.left) / stepX) : 0;
      idx = Math.max(0, Math.min(series.length - 1, idx));
      draw(idx);
      const item = series[idx];
      showTooltip(
        ev,
        `<div style="color:#00e5ff;font-weight:700;margin-bottom:3px;">📅 ${item.label}</div>` +
        `<div>🌐 Peticiones: <b>${fmtExact(item.reqs)}</b> (${item.bytes_human})</div>` +
        `<div>⚠️ Errores 4xx/5xx: <b style="color:#ff9900;">${fmtExact(item.errs)}</b></div>` +
        `<div>🚨 Incidentes: <b style="color:#ff3366;">${fmtExact(item.events)}</b></div>` +
        `<div>🛑 Bloqueos: <b style="color:#00e676;">${fmtExact(item.bans)}</b></div>`
      );
    };
    canvas.onmouseleave = function () {
      draw(-1);
      hideTooltip();
    };
  }

  // 2. CURVA HORARIA 24H (00:00 - 23:00)
  function renderHourlyBars(canvasId, hourly) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const { ctx, w, h } = setupCanvas(canvas);
    const total = (hourly || []).reduce((acc, r) => acc + Number(r.reqs || 0), 0);
    if (!hourly || !hourly.length || total === 0) {
      drawEmptyState(ctx, w, h, 'Sin actividad horaria consolidada en este periodo');
      return;
    }

    const pad = { top: 18, right: 14, bottom: 34, left: 52 };
    const cw = w - pad.left - pad.right;
    const ch = h - pad.top - pad.bottom;
    const maxReqs = Math.max(1, ...hourly.map(r => Number(r.reqs || 0)));
    const slotW = cw / hourly.length;
    const barW = Math.max(4, slotW * 0.68);

    function draw(hoverIdx) {
      ctx.clearRect(0, 0, w, h);
      ctx.font = '10.5px JetBrains Mono, monospace';
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';
      for (let i = 0; i <= 3; i++) {
        const y = pad.top + (ch * i) / 3;
        ctx.strokeStyle = COLORS.grid;
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(w - pad.right, y);
        ctx.stroke();
        ctx.fillStyle = COLORS.axisText;
        ctx.fillText(fmtNum(maxReqs * (1 - i / 3)), pad.left - 6, y);
      }

      hourly.forEach((r, i) => {
        const x = pad.left + i * slotW + (slotW - barW) / 2;
        const bh = (Number(r.reqs || 0) / maxReqs) * ch;
        const y = pad.top + ch - bh;
        const grad = ctx.createLinearGradient(0, y, 0, pad.top + ch);
        if (i === hoverIdx) {
          grad.addColorStop(0, '#ffffff');
          grad.addColorStop(1, COLORS.cyan);
        } else if (r.threats > 0) {
          grad.addColorStop(0, COLORS.crimson);
          grad.addColorStop(0.35, COLORS.cyan);
          grad.addColorStop(1, 'rgba(0, 229, 255, 0.25)');
        } else {
          grad.addColorStop(0, COLORS.cyan);
          grad.addColorStop(1, 'rgba(0, 230, 118, 0.25)');
        }
        ctx.fillStyle = grad;
        ctx.fillRect(x, y, barW, bh);

        if (i % 3 === 0 || i === 23) {
          ctx.fillStyle = COLORS.axisText;
          ctx.textAlign = 'center';
          ctx.textBaseline = 'top';
          ctx.fillText(String(r.hour).padStart(2, '0') + 'h', x + barW / 2, pad.top + ch + 8);
        }
      });
    }

    draw(-1);
    canvas.onmousemove = function (ev) {
      const rect = canvas.getBoundingClientRect();
      const mx = ev.clientX - rect.left;
      const idx = Math.max(0, Math.min(hourly.length - 1, Math.floor((mx - pad.left) / slotW)));
      draw(idx);
      const r = hourly[idx];
      showTooltip(
        ev,
        `<div style="color:#00e5ff;font-weight:700;">🕒 Franja ${r.label}</div>` +
        `<div>🌐 Peticiones: <b>${fmtExact(r.reqs)}</b></div>` +
        `<div>⚠️ Errores: <b style="color:#ff9900;">${fmtExact(r.errs)}</b></div>` +
        `<div>🚨 Amenazas: <b style="color:#ff3366;">${fmtExact(r.threats)}</b></div>`
      );
    };
    canvas.onmouseleave = function () {
      draw(-1);
      hideTooltip();
    };
  }

  // 3. DONA INTERACTIVA CON LEYENDA
  function renderDonut(canvasId, legendId, items, centerCaption) {
    const canvas = document.getElementById(canvasId);
    const legend = legendId ? document.getElementById(legendId) : null;
    if (!canvas) return;
    const { ctx, w, h } = setupCanvas(canvas);

    const valid = (items || []).filter(i => Number(i.value || 0) > 0);
    const total = valid.reduce((acc, i) => acc + Number(i.value || 0), 0);

    if (legend) {
      legend.innerHTML = (items || []).map(i => {
        const v = Number(i.value || 0);
        const pct = total > 0 ? ((v / total) * 100).toFixed(1) : '0.0';
        return (
          `<div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;font-size:0.75rem;font-family:var(--font-mono);padding:0.2rem 0;">` +
          `<span style="display:inline-flex;align-items:center;gap:0.4rem;color:var(--text-main);">` +
          `<span style="width:10px;height:10px;border-radius:2px;background:${i.color};display:inline-block;"></span>${i.label}</span>` +
          `<span style="color:var(--text-muted);">${fmtExact(v)} <strong style="color:${i.color};">(${pct}%)</strong></span>` +
          `</div>`
        );
      }).join('');
    }

    if (total === 0) {
      drawEmptyState(ctx, w, h, 'Sin datos en este periodo');
      return;
    }

    const cx = w / 2;
    const cy = h / 2;
    const outerR = Math.min(w, h) * 0.42;
    const innerR = outerR * 0.6;
    const slices = [];
    let angle = -Math.PI / 2;
    valid.forEach(item => {
      const frac = Number(item.value) / total;
      const end = angle + frac * Math.PI * 2;
      slices.push({ item, start: angle, end, frac });
      angle = end;
    });

    function draw(hoverIdx) {
      ctx.clearRect(0, 0, w, h);
      slices.forEach((s, i) => {
        const rOut = i === hoverIdx ? outerR + 5 : outerR;
        ctx.beginPath();
        ctx.arc(cx, cy, rOut, s.start, s.end);
        ctx.arc(cx, cy, innerR, s.end, s.start, true);
        ctx.closePath();
        ctx.fillStyle = s.item.color;
        ctx.fill();
      });

      ctx.fillStyle = COLORS.mainText;
      ctx.font = 'bold 17px JetBrains Mono, monospace';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(fmtNum(total), cx, cy - 8);
      ctx.fillStyle = COLORS.axisText;
      ctx.font = '10.5px Inter, sans-serif';
      ctx.fillText(centerCaption || 'TOTAL', cx, cy + 11);
    }

    draw(-1);
    canvas.onmousemove = function (ev) {
      const rect = canvas.getBoundingClientRect();
      const dx = (ev.clientX - rect.left) - cx;
      const dy = (ev.clientY - rect.top) - cy;
      const dist = Math.sqrt(dx * dx + dy * dy);
      if (dist < innerR || dist > outerR + 8) {
        draw(-1);
        hideTooltip();
        return;
      }
      let ang = Math.atan2(dy, dx);
      if (ang < -Math.PI / 2) ang += Math.PI * 2;
      const idx = slices.findIndex(s => ang >= s.start && ang <= s.end);
      if (idx >= 0) {
        draw(idx);
        const s = slices[idx];
        showTooltip(
          ev,
          `<div style="color:${s.item.color};font-weight:700;">${s.item.label}</div>` +
          `<div>Cantidad: <b>${fmtExact(s.item.value)}</b> (${(s.frac * 100).toFixed(1)}%)</div>`
        );
      }
    };
    canvas.onmouseleave = function () {
      draw(-1);
      hideTooltip();
    };
  }

  // 4. BARRAS HORIZONTALES (Top Países, Top Reglas, Precisión por Regla)
  function renderHorizontalBars(canvasId, items, opts) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const options = opts || {};
    const { ctx, w, h } = setupCanvas(canvas);
    if (!items || !items.length) {
      drawEmptyState(ctx, w, h, options.emptyText || 'Sin registros en este periodo');
      return;
    }

    const shown = items.slice(0, options.maxItems || 8);
    const maxVal = Math.max(1, ...shown.map(i => Number(i.value || 0)));
    const pad = { top: 10, right: 64, bottom: 10, left: options.leftPad || 135 };
    const cw = Math.max(60, w - pad.left - pad.right);
    const rowH = Math.max(22, (h - pad.top - pad.bottom) / shown.length);
    const barH = Math.max(10, Math.min(18, rowH * 0.58));

    function draw(hoverIdx) {
      ctx.clearRect(0, 0, w, h);
      shown.forEach((item, i) => {
        const cy = pad.top + i * rowH + rowH / 2;
        const bw = (Number(item.value || 0) / maxVal) * cw;

        ctx.fillStyle = i === hoverIdx ? '#ffffff' : COLORS.mainText;
        ctx.font = '11px JetBrains Mono, monospace';
        ctx.textAlign = 'right';
        ctx.textBaseline = 'middle';
        const lbl = String(item.label || '');
        const maxChars = Math.max(10, Math.floor((pad.left - 12) / 7));
        ctx.fillText(lbl.length > maxChars ? lbl.slice(0, maxChars - 1) + '…' : lbl, pad.left - 10, cy);

        // Fondo de barra
        ctx.fillStyle = 'rgba(30, 41, 59, 0.7)';
        ctx.fillRect(pad.left, cy - barH / 2, cw, barH);

        // Barra principal
        ctx.fillStyle = item.color || (i === hoverIdx ? '#ffffff' : COLORS.cyan);
        ctx.fillRect(pad.left, cy - barH / 2, Math.max(2, bw), barH);

        // Valor a la derecha
        ctx.fillStyle = COLORS.axisText;
        ctx.textAlign = 'left';
        ctx.fillText(item.valueLabel || fmtNum(item.value), pad.left + Math.max(2, bw) + 6, cy);
      });
    }

    draw(-1);
    canvas.onmousemove = function (ev) {
      const rect = canvas.getBoundingClientRect();
      const my = ev.clientY - rect.top;
      const idx = Math.floor((my - pad.top) / rowH);
      if (idx < 0 || idx >= shown.length) {
        draw(-1);
        hideTooltip();
        return;
      }
      draw(idx);
      const item = shown[idx];
      showTooltip(
        ev,
        `<div style="color:${item.color || '#00e5ff'};font-weight:700;">${item.fullLabel || item.label}</div>` +
        `<div>${item.tooltipDetail || ('Total: <b>' + fmtExact(item.value) + '</b>')}</div>`
      );
    };
    canvas.onmouseleave = function () {
      draw(-1);
      hideTooltip();
    };
  }

  global.MithrilCharts = {
    COLORS,
    renderTimeSeries,
    renderHourlyBars,
    renderDonut,
    renderHorizontalBars,
  };
})(window);
