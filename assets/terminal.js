// The portal's SSH terminal: xterm.js in the page, on the session that
// host-sign-in.js makes. Keystrokes and the host's output travel as binary
// frames, the terminal's size as JSON messages.
(() => {
  'use strict';
  const box = document.getElementById('terminal');
  if (!box || typeof Terminal !== 'function' || typeof FitAddon !== 'object') return;
  if (typeof window.hostSession !== 'function') return;

  const term = new Terminal({
    cursorBlink: true,
    fontFamily: '"Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
    fontSize: 14,
    scrollback: 5000,
    theme: { background: '#0e1013', foreground: '#e6e8ec', cursor: '#e04828' },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(box);
  fit.fit();

  const size = () => ({ cols: term.cols, rows: term.rows });
  const session = window.hostSession(box.dataset.socket, {
    extra: size,
    connected: () => {
      // The window may have changed size since the sign-in was sent.
      session.send({ type: 'resize', ...size() });
      term.focus();
    },
    bytes: (output) => term.write(output),
    ended: (message) => {
      if (message) term.writeln(`\r\n\x1b[2m${message}\x1b[0m`);
    },
  });

  // Keystrokes need no report of the user's input; the relay sees them.
  ['pointerdown', 'pointermove', 'wheel'].forEach((type) => {
    box.addEventListener(type, session.used, { capture: true, passive: true });
  });
  const encoder = new TextEncoder();
  term.onData((typed) => session.sendBytes(encoder.encode(typed)));
  term.onResize(() => session.send({ type: 'resize', ...size() }));
  new ResizeObserver(() => fit.fit()).observe(box);
})();
