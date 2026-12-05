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
  const enc = new TextEncoder();
  const unlimited = document.getElementById('unlimited');
  const note = document.getElementById('idle-note');
  let ws = null;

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
  }

  function connect() {
    reconnect.hidden = true;
    setStatus('conectando…', 'pending');
    ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + el.dataset.ws);
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => {
      ws.send(JSON.stringify({ type: 'start', cols: term.cols, rows: term.rows, unlimited: unlimited.checked }));
      setStatus('conectado', 'enabled');
      term.focus();
    };
    ws.onmessage = (ev) => {
      if (typeof ev.data !== 'string') { term.write(new Uint8Array(ev.data)); return; }
      let m; try { m = JSON.parse(ev.data); } catch { return; }
      if (m.type === 'exit') setStatus('sesión terminada', 'disabled');
      if (m.type === 'error') term.write('\r\n\x1b[31m' + m.msg + '\x1b[0m\r\n');
    };
    ws.onclose = () => {
      if (status.textContent === 'conectado' || status.textContent === 'conectando…') setStatus('desconectado', 'disabled');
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
