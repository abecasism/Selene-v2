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
  const baseTitle = document.title;
  const REASONS = {
    idle: 'cerrada por inactividad',
    ping: 'conexión perdida con el navegador',
    ssh: 'conexión SSH con el cliente perdida',
    silence: 'sin respuesta del servidor',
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
      ws.send(JSON.stringify({ type: 'start', cols: term.cols, rows: term.rows, unlimited: unlimited.checked }));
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

  term.onData((d) => { if (ws && ws.readyState === 1) ws.send(enc.encode(d)); });
  term.onResize(({ cols, rows }) => {
    if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: 'resize', cols, rows }));
  });
  new ResizeObserver(() => fit.fit()).observe(el);
  reconnect.addEventListener('click', () => { term.reset(); connect(); });
  connect();
})();
