// Cierre del panel de reglas del registro: botón (data-close), tecla Esc y
// clic fuera de la ventana. El panel se vacía; el CSS lo oculta si no tiene contenido.
(() => {
  const panel = () => document.getElementById('rulepanel');
  const close = () => { const p = panel(); if (p) p.replaceChildren(); };
  document.addEventListener('click', (e) => {
    if (e.target.closest('[data-close]') || e.target === panel()) close();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && panel() && panel().firstChild) close();
  });
})();
