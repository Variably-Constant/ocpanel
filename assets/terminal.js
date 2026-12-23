// The portal's SSH terminal: xterm.js in the page and a WebSocket to the
// portal, which keeps the SSH session. Keystrokes and the host's output
// travel as binary frames; the sign-in, the host key, the host's questions,
// the terminal's size and the user's mouse input as JSON messages. The
// sign-in's secrets go only into the message that contains them, and the
// form's fields are emptied.
(() => {
  'use strict';
  const box = document.getElementById('terminal');
  if (!box || typeof Terminal !== 'function' || typeof FitAddon !== 'object') return;

  const state = document.getElementById('term-state');
  const connectDialog = document.getElementById('term-connect-dialog');
  const connectForm = document.getElementById('term-connect-form');
  const problem = document.getElementById('term-connect-problem');
  const hostkeyDialog = document.getElementById('term-hostkey-dialog');
  const hostkeyForm = document.getElementById('term-hostkey-form');
  const promptsDialog = document.getElementById('term-prompts-dialog');
  const promptsForm = document.getElementById('term-prompts-form');
  const promptsBox = document.getElementById('term-prompts');
  const instructions = document.getElementById('term-prompts-instructions');
  const connectButton = document.getElementById('term-connect');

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

  // The least time between two reports of the user's mouse input, in
  // milliseconds: a third of the time between the relay's checks of the
  // portal session. Keystrokes need no report; the relay sees them.
  const ACTIVE_EVERY = 10000;

  let socket = null;
  let connected = false;
  // Whether the portal session ended, so that connecting again starts at the
  // portal's sign-in.
  let sessionEnded = false;
  // When the page last told the relay of the user's mouse input, which keeps
  // the portal session alive, and a report waiting out ACTIVE_EVERY.
  let reported = 0;
  let pending = null;
  const encoder = new TextEncoder();

  // The pill names the terminal's state, and Connect shows only while no
  // session is open or starting, as on the VNC and RDP pages.
  const show = (text, kind, open) => {
    state.textContent = text;
    state.className = `pill ${kind}`;
    connectButton.hidden = open;
  };
  const send = (value) => {
    if (socket && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify(value));
  };
  const report = () => {
    pending = null;
    if (!connected) return;
    reported = Date.now();
    send({ type: 'active' });
  };
  const input = () => {
    if (pending) return;
    const wait = reported + ACTIVE_EVERY - Date.now();
    if (wait <= 0) report();
    else pending = setTimeout(report, wait);
  };
  ['pointerdown', 'pointermove', 'wheel'].forEach((type) => {
    box.addEventListener(type, input, { capture: true, passive: true });
  });
  const plainText = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');
  // A problem in the sign-in dialog, with the host's own words beside it.
  const refuse = (text, detail) => {
    const said = document.createElement('span');
    said.textContent = text;
    problem.replaceChildren(said);
    if (detail) {
      const more = document.createElement('span');
      more.className = 'cell-sub';
      more.textContent = plainText(detail);
      problem.append(' ', more);
    }
    problem.hidden = false;
  };

  const pick = () => {
    const method = connectForm.elements.method.value;
    connectForm.querySelectorAll('[data-method]').forEach((field) => {
      field.hidden = field.dataset.method !== method;
    });
  };
  connectForm.querySelectorAll('input[name="method"]').forEach((input) => {
    input.addEventListener('change', pick);
  });
  pick();

  const ended = (message) => {
    connected = false;
    socket = null;
    show('Not connected', 'pill-mute', false);
    if (message) term.writeln(`\r\n\x1b[2m${plainText(message)}\x1b[0m`);
  };

  const receive = (event) => {
    if (typeof event.data !== 'string') {
      term.write(new Uint8Array(event.data));
      return;
    }
    const message = JSON.parse(event.data);
    if (message.type === 'hostkey') {
      const changed = message.changed === true;
      const pill = document.getElementById('term-hostkey-state');
      pill.textContent = changed ? 'Changed' : 'New';
      pill.className = changed ? 'pill pill-warn' : 'pill pill-info';
      document.getElementById('term-hostkey-algorithm').textContent = plainText(message.algorithm);
      document.getElementById('term-hostkey-fingerprint').textContent = plainText(message.fingerprint);
      document.getElementById('term-hostkey-hint').textContent = changed
        ? 'It differs from the key you accepted before.'
        : 'Compare it with the key the host\'s admin gives.';
      hostkeyDialog.showModal();
    } else if (message.type === 'prompts') {
      promptsBox.replaceChildren();
      const words = plainText(message.instructions || '').trim();
      instructions.textContent = words;
      instructions.hidden = words === '';
      message.prompts.forEach((asked, at) => {
        const field = document.createElement('div');
        field.className = 'field';
        const label = document.createElement('label');
        label.className = 'label';
        label.htmlFor = `term-answer-${at}`;
        label.textContent = plainText(asked.prompt).trim() || 'Answer';
        const input = document.createElement('input');
        input.className = 'input';
        input.id = `term-answer-${at}`;
        input.type = asked.echo ? 'text' : 'password';
        input.autocomplete = 'off';
        field.append(label, input);
        promptsBox.append(field);
      });
      promptsDialog.showModal();
    } else if (message.type === 'connected') {
      connected = true;
      show('Connected', 'pill-ok', true);
      term.focus();
    } else if (message.type === 'failed') {
      show('Not connected', 'pill-mute', false);
      refuse(plainText(message.message), message.detail);
      connectDialog.showModal();
    } else if (message.type === 'closed') {
      if (message.session_ended === true) sessionEnded = true;
      ended(message.message);
    }
  };

  const open = () => new Promise((resolve, reject) => {
    const url = new URL(box.dataset.socket, location.href);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const opened = new WebSocket(url);
    opened.binaryType = 'arraybuffer';
    opened.addEventListener('open', () => {
      socket = opened;
      resolve();
    }, { once: true });
    opened.addEventListener('error', () => reject(new Error('The terminal could not reach the portal.')), { once: true });
    opened.addEventListener('message', receive);
    opened.addEventListener('close', () => {
      if (socket === opened) ended('');
    });
  });

  connectForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    problem.hidden = true;
    const fields = connectForm.elements;
    const message = { type: 'connect', user: fields.user.value.trim(), cols: term.cols, rows: term.rows };
    if (fields.method.value === 'key') {
      const file = fields.key.files[0];
      if (!file) {
        refuse('Choose a key file.');
        return;
      }
      if (file.size > 16384) {
        refuse('A key file is at most 16 KB.');
        return;
      }
      message.key = await file.text();
      message.passphrase = fields.passphrase.value;
    } else {
      message.password = fields.password.value;
    }
    fields.password.value = '';
    fields.passphrase.value = '';
    fields.key.value = '';
    if (!socket) {
      try {
        await open();
      } catch (error) {
        refuse(error.message);
        return;
      }
    }
    connectDialog.close();
    show('Connecting', 'pill-info', true);
    send(message);
  });

  hostkeyForm.addEventListener('submit', (event) => {
    event.preventDefault();
    hostkeyDialog.close();
    send({ type: 'accept' });
  });
  document.getElementById('term-hostkey-decline').addEventListener('click', () => {
    hostkeyDialog.close();
    send({ type: 'decline' });
  });
  promptsForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const answers = [...promptsBox.querySelectorAll('input')].map((input) => input.value);
    promptsBox.replaceChildren();
    promptsDialog.close();
    send({ type: 'answers', answers });
  });
  document.getElementById('term-prompts-cancel').addEventListener('click', () => {
    promptsBox.replaceChildren();
    promptsDialog.close();
    if (socket) socket.close();
  });

  connectButton.addEventListener('click', (event) => {
    if (!sessionEnded) return;
    event.preventDefault();
    location.reload();
  });

  term.onData((data) => {
    if (connected && socket && socket.readyState === WebSocket.OPEN) socket.send(encoder.encode(data));
  });
  term.onResize(({ cols, rows }) => {
    if (connected) send({ type: 'resize', cols, rows });
  });
  new ResizeObserver(() => fit.fit()).observe(box);
})();
