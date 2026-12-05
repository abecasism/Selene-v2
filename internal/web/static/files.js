// Navegador de archivos: muestra cuántos archivos y cuánto pesa lo elegido para
// subir, y bloquea el envío si supera el máximo (el servidor lo vuelve a comprobar).
(() => {
  const mib = (n) => (n / 1048576).toFixed(1) + ' MiB';
  document.querySelectorAll('input[type=file][data-max-mb]').forEach((input) => {
    const form = input.closest('form');
    const out = form.querySelector('[data-summary]');
    const btn = form.querySelector('button.primary');
    const max = Number(input.dataset.maxMb) * 1048576;
    input.addEventListener('change', () => {
      const files = Array.from(input.files);
      const total = files.reduce((a, f) => a + f.size, 0);
      const roots = new Set(files.map((f) => (f.webkitRelativePath || '').split('/')[0]).filter(Boolean));
      let text = files.length ? `${files.length} archivo(s), ${mib(total)}` : '';
      if (roots.size) text += ` · carpeta: ${Array.from(roots).join(', ')}`;
      const over = total > max;
      if (over) text += ` · supera el máximo de ${mib(max)}`;
      out.textContent = text;
      out.classList.toggle('bad', over);
      btn.disabled = over || files.length === 0;
    });
  });
})();
