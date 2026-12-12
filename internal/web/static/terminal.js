// Terminal web: xterm.js conectado por websocket a la sesión SSH del servidor.
// Entrada: mensajes binarios. Control: mensajes de texto JSON (start, resize).
(() => {
  const el = document.getElementById('term');
  const status = document.getElementById('status');
  const reconnect = document.getElementById('reconnect');
  const term = new Terminal({
    cursorBlink: true, scrollback: 5000, fontSize: 14,
    fontFamily: 'ui-monospace, Menlo, Consolas, monospace',
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(el);
  fit.fit();
  // El diseño de la página (barra + terminal a pantalla completa) termina de asentarse después.
  requestAnimationFrame(() => fit.fit());
  window.addEventListener('load', () => fit.fit());
  const enc = new TextEncoder();
  const unlimited = document.getElementById('unlimited');
  const note = document.getElementById('idle-note');
  let ws = null;
  let lastRx = 0, watchdog = null;
  // Cada pestaña tiene su sesión: el identificador vive en sessionStorage, así
  // que recargar o volver desde otra página reengancha la misma sesión, y una
  // pestaña nueva abre otra.
  const detached = Number(el.dataset.detached || 0) > 0;
  const skey = 'selene-term-' + el.dataset.ws;
  let sid = sessionStorage.getItem(skey);
  if (!sid) {
    sid = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
    sessionStorage.setItem(skey, sid);
  }
  let hadSession = sessionStorage.getItem(skey + '-used') === '1';
  let retries = 0, retryTimer = null;
  let slot = 0, take = 0; // take: terminal que se pide retomar desde la lista
  const slotLabel = document.getElementById('slot');
  const baseTitle = document.title;
  const REASONS = {
    idle: 'cerrada por inactividad',
    ping: 'conexión perdida con el navegador',
    ssh: 'conexión SSH con el cliente perdida',
    silence: 'sin respuesta del servidor',
    taken: 'sesión abierta en otra pestaña',
    closed: 'terminal cerrado desde la lista de sesiones',
    shutdown: 'Selene se reinició',
    nossh: 'sin conexión SSH: vuelve a conectar desde «Conexión»',
  };

  function showIdleNote() {
    note.textContent = unlimited.checked
      ? 'La sesión no se cierra por inactividad.'
      : `Se cierra tras ${note.dataset.minutes} min sin teclas ni salida.`;
  }
  showIdleNote();
  unlimited.addEventListener('change', () => {
    showIdleNote();
    // vale para la sesión en curso, sin reconectar
    if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: 'keepalive', unlimited: unlimited.checked }));
  });

  function setStatus(text, cls) {
    status.textContent = text;
    status.className = 'pill ' + cls;
    document.title = cls === 'block' ? '⚠ ' + baseTitle : baseTitle;
  }

  // La sesión ya no responde: se dice por qué, en la barra y en el terminal, y
  // se destaca el botón para reconectar.
  function lost(why) {
    // Con sesiones que sobreviven, un corte del canal no pierde nada: se
    // reengancha solo (unos pocos intentos, con espera creciente).
    if (detached && (why === 'ping' || why === 'silence') && retries < 6) {
      retries++;
      setStatus('reconectando…', 'pending');
      clearTimeout(retryTimer);
      retryTimer = setTimeout(() => { term.reset(); connect(); }, Math.min(500 * retries * retries, 15000));
      return;
    }
    const text = REASONS[why] || 'desconectado';
    setStatus(text, 'block');
    term.write('\r\n\x1b[31m[' + text + ': pulsa Reconectar]\x1b[0m\r\n');
    reconnect.hidden = false;
    reconnect.classList.add('primary');
  }

  function stopWatchdog() { clearInterval(watchdog); watchdog = null; }

  function connect() {
    reconnect.hidden = true;
    reconnect.classList.remove('primary');
    setStatus('conectando…', 'pending');
    let opened = false;
    ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + el.dataset.ws);
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => {
      opened = true;
      ws.send(JSON.stringify({ type: 'start', cols: term.cols, rows: term.rows, unlimited: unlimited.checked, session: sid, take }));
      take = 0;
      setStatus('conectado', 'enabled');
      term.focus();
      // El servidor manda un latido cada 30 s. Si pasa mucho sin recibir nada,
      // el canal murió en silencio (suspensión, corte de red): se avisa.
      lastRx = Date.now();
      stopWatchdog();
      watchdog = setInterval(() => {
        if (status.textContent === 'conectado' && Date.now() - lastRx > 100000) {
          const dead = ws; ws = null; stopWatchdog();
          try { dead.close(); } catch {}
          lost('silence');
        }
      }, 10000);
    };
    ws.onmessage = (ev) => {
      lastRx = Date.now();
      if (typeof ev.data !== 'string') { term.write(new Uint8Array(ev.data)); return; }
      let m; try { m = JSON.parse(ev.data); } catch { return; }
      if (m.type === 'exit') setStatus('sesión terminada', 'disabled');
      if (m.type === 'hb') return;
      if (m.type === 'attached') {
        retries = 0;
        if (m.sid && m.sid !== sid) { sid = m.sid; sessionStorage.setItem(skey, sid); } // retomó otro terminal
        if (typeof m.unlimited === 'boolean') { unlimited.checked = m.unlimited; showIdleNote(); } // el estado es de la sesión
        if (m.slot) { slot = m.slot; slotLabel.textContent = ' ' + slot; }
        if (m.resumed) term.reset(); // el servidor reenvía la salida guardada
        else if (hadSession) term.write('\x1b[33m[la sesión anterior ya no existe (terminó o venció): se abrió una nueva]\x1b[0m\r\n');
        hadSession = true;
        sessionStorage.setItem(skey + '-used', '1');
      }
      if (m.type === 'error') term.write('\r\n\x1b[31m' + m.msg + '\x1b[0m\r\n');
    };
    const mine = ws;
    ws.onclose = (ev) => {
      stopWatchdog();
      if (mine !== ws) return; // ya se avisó (watchdog) o hay una conexión nueva
      const live = status.textContent === 'conectado' || status.textContent === 'conectando…';
      if (live) {
        // 1000 con motivo: lo dijo el servidor. 1006 u otro: el canal se cortó.
        // Nunca llegó a abrir: el servidor rechazó el canal (la conexión SSH ya no existe).
        lost(!opened ? 'nossh' : REASONS[ev.reason] ? ev.reason : 'ping');
      }
      reconnect.hidden = false;
    };
  }

  // Portapapeles (la página va por HTTPS, así que navigator.clipboard está disponible).
  const copyText = (text) => {
    if (!text) return;
    navigator.clipboard.writeText(text).catch((e) => console.warn('no se pudo copiar:', e));
  };
  // Los programas con selección propia (Claude Code, Copilot CLI...) copian con
  // OSC 52: ESC ] 52 ; <destino> ; <base64> BEL. Las consultas ("?") se ignoran
  // a propósito: el programa remoto no debe poder leer el portapapeles.
  term.parser.registerOscHandler(52, (data) => {
    const b64 = data.slice(data.indexOf(';') + 1);
    if (!b64 || b64 === '?' || b64.length > 1400000) return true;
    try {
      copyText(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
    } catch { /* base64 inválido */ }
    return true;
  });
  // Ctrl+Shift+C copia la selección (sin esto el navegador abre el inspector).
  // Ctrl+Shift+V: xterm no debe mandar ^V al servidor; el pegado lo hace el
  // evento paste nativo. Ctrl+C no se toca: sigue siendo SIGINT.
  term.attachCustomKeyEventHandler((ev) => {
    if (ev.type !== 'keydown' || !ev.ctrlKey || !ev.shiftKey || ev.altKey || ev.metaKey) return true;
    const k = ev.key.toLowerCase();
    if (k === 'c') {
      ev.preventDefault();
      if (term.hasSelection()) copyText(term.getSelection());
      return false;
    }
    if (k === 'v') return false;
    return true;
  });
  // Al soltar el mouse con una selección hecha (Shift+arrastrar), se copia sola:
  // los programas que repintan sin parar la pierden enseguida.
  el.addEventListener('mouseup', () => {
    setTimeout(() => { if (term.hasSelection()) copyText(term.getSelection()); }, 0);
  });

  term.onData((d) => { if (ws && ws.readyState === 1) ws.send(enc.encode(d)); });
  term.onResize(({ cols, rows }) => {
    if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: 'resize', cols, rows }));
  });
  new ResizeObserver(() => fit.fit()).observe(el);
  reconnect.addEventListener('click', () => { retries = 0; term.reset(); connect(); });

  // Lista de terminales del cliente: retomar uno (p. ej. de una pestaña que se cerró) o cerrarlo.
  const sessions = document.getElementById('sessions');
  const list = document.getElementById('sessions-list');
  const ago = (ms) => { const s = Math.max(0, Math.round((Date.now() - ms) / 1000)); return s < 60 ? 'hace ' + s + ' s' : s < 3600 ? 'hace ' + Math.round(s / 60) + ' min' : 'hace ' + (s / 3600).toFixed(1) + ' h'; };
  const left = (s) => s < 60 ? s + ' s' : s < 3600 ? Math.round(s / 60) + ' min' : (s / 3600).toFixed(1) + ' h';
  async function refreshSessions() {
    if (!list) return;
    let items;
    try { items = await (await fetch(el.dataset.base + '/sessions', { cache: 'no-store' })).json(); } catch { list.textContent = 'No se pudo leer la lista.'; return; }
    list.replaceChildren();
    if (!items.length) { list.textContent = 'No hay terminales abiertos.'; return; }
    for (const it of items) {
      const row = document.createElement('div'); row.className = 'sess-row';
      const info = document.createElement('div'); info.className = 'grow';
      const title = document.createElement('b'); title.textContent = 'Terminal ' + it.slot + (it.slot === slot ? ' (esta pestaña)' : '');
      const meta = document.createElement('div'); meta.className = 'muted';
      meta.textContent = 'abierto ' + ago(it.started) + ', actividad ' + ago(it.last) + ', ' + (it.attached ? 'con una pestaña conectada' : 'sin pestaña, vence en ' + left(it.expires_in));
      info.append(title, meta); row.append(info);
      if (it.slot !== slot) {
        const take1 = document.createElement('button'); take1.type = 'button'; take1.textContent = 'Retomar';
        take1.title = 'Conectar esta pestaña a ese terminal' + (it.attached ? ' (la otra pestaña se desconectará)' : '');
        take1.addEventListener('click', () => {
          sessions.open = false; retries = 0; take = it.slot; term.reset();
          if (ws && ws.readyState <= 1) { const old = ws; ws = null; stopWatchdog(); old.close(); } // este terminal sigue vivo en el servidor
          connect();
        });
        row.append(take1);
      }
      const close1 = document.createElement('button'); close1.type = 'button'; close1.className = 'danger'; close1.textContent = 'Cerrar';
      close1.title = 'Termina ese terminal y lo que corra en él';
      close1.addEventListener('click', async () => {
        if (!confirm('¿Cerrar el terminal ' + it.slot + '? Lo que corra en él terminará.')) return;
        await fetch(el.dataset.base + '/sessions/' + it.slot + '/close', { method: 'POST', headers: { 'X-CSRF-Token': el.dataset.csrf } });
        refreshSessions();
      });
      row.append(close1);
      list.append(row);
    }
  }
  if (sessions) sessions.addEventListener('toggle', () => { if (sessions.open) refreshSessions(); });
  connect();
})();
