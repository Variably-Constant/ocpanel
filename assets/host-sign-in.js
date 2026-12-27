// The sign-in to a host that the portal's SSH terminals and file pages share,
// and the WebSocket to the portal, which keeps the session with the host. The
// sign-in, the host key, the host's questions, the user's input and the end of
// the session are JSON messages; each page has messages of its own besides.
// The sign-in's secrets go only into the message that contains them, and the
// form's fields are emptied.
(() => {
  'use strict';

  // The largest key file the portal reads, in bytes.
  const KEY_FILE_MAX = 16384;

  // The least time between two reports of the user's input, in milliseconds:
  // a third of the time between the relay's checks of the portal session.
  const ACTIVE_EVERY = 10000;

  const plainText = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');

  // Makes a page's session on the WebSocket at `path`, with the dialogs of
  // host_sign_in.html. `page` has what the page does itself: `extra` returns
  // more fields for the sign-in message, `connected` takes the message of a
  // finished sign-in, `message` and `bytes` take the page's own messages, and
  // `ended` takes the sentence that says why the session ended, an empty one
  // when the user ended it.
  window.hostSession = (path, page) => {
    const named = (id) => document.getElementById(`host-${id}`);
    const state = named('state');
    const connectButton = named('connect');
    const connectDialog = named('connect-dialog');
    const connectForm = named('connect-form');
    const problem = named('connect-problem');
    const keyDialog = named('key-dialog');
    const promptsDialog = named('prompts-dialog');
    const promptsBox = named('prompts');

    let socket = null;
    let connected = false;
    // Whether a sign-in is on its way to the portal.
    let signingIn = false;
    // Whether the portal session ended, so that connecting again starts at the
    // portal's sign-in.
    let sessionEnded = false;
    // When the page last told the relay of the user's input, which keeps the
    // portal session alive, and a report waiting out ACTIVE_EVERY.
    let reported = 0;
    let pending = null;

    // The pill names the session's state, and Connect shows only while no
    // session is open or starting, as on the VNC and RDP pages.
    const show = (text, kind, open) => {
      state.textContent = text;
      state.className = `pill ${kind}`;
      connectButton.hidden = open;
    };
    const tell = (value) => {
      if (socket && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify(value));
    };
    const report = () => {
      pending = null;
      if (!connected) return;
      reported = Date.now();
      tell({ type: 'active' });
    };
    const used = () => {
      if (!connected || pending) return;
      const wait = reported + ACTIVE_EVERY - Date.now();
      if (wait <= 0) report();
      else pending = setTimeout(report, wait);
    };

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

    const method = () => {
      const choice = connectForm.elements.method;
      return choice ? choice.value : 'password';
    };
    const pick = () => {
      connectForm.querySelectorAll('[data-method]').forEach((field) => {
        field.hidden = field.dataset.method !== method();
      });
    };
    connectForm.querySelectorAll('input[name="method"]').forEach((input) => {
      input.addEventListener('change', pick);
    });
    pick();

    const end = (text) => {
      connected = false;
      socket = null;
      if (keyDialog) keyDialog.close();
      if (promptsDialog) {
        promptsBox.replaceChildren();
        promptsDialog.close();
      }
      show('Not connected', 'pill-mute', false);
      page.ended(text);
    };

    const showHostKey = (key) => {
      const changed = key.changed === true;
      const pill = named('key-state');
      pill.textContent = changed ? 'Changed' : 'New';
      pill.className = changed ? 'pill pill-warn' : 'pill pill-info';
      named('key-algorithm').textContent = plainText(key.algorithm);
      named('key-fingerprint').textContent = plainText(key.fingerprint);
      named('key-hint').textContent = changed
        ? 'It differs from the key you accepted before.'
        : 'Compare it with the key the host\'s admin gives.';
      keyDialog.showModal();
    };

    const showPrompts = (asked) => {
      const instructions = named('prompts-instructions');
      const words = plainText(asked.instructions || '').trim();
      instructions.textContent = words;
      instructions.hidden = words === '';
      promptsBox.replaceChildren(...asked.prompts.map((prompt, at) => {
        const field = document.createElement('div');
        field.className = 'field';
        const label = document.createElement('label');
        label.className = 'label';
        label.htmlFor = `host-answer-${at}`;
        label.textContent = plainText(prompt.prompt).trim() || 'Answer';
        const input = document.createElement('input');
        input.className = 'input';
        input.id = `host-answer-${at}`;
        input.type = prompt.echo ? 'text' : 'password';
        input.autocomplete = 'off';
        field.append(label, input);
        return field;
      }));
      promptsDialog.showModal();
    };

    const receive = (event) => {
      if (typeof event.data !== 'string') {
        if (page.bytes) page.bytes(new Uint8Array(event.data));
        return;
      }
      const message = JSON.parse(event.data);
      if (message.type === 'hostkey') {
        showHostKey(message);
      } else if (message.type === 'prompts') {
        showPrompts(message);
      } else if (message.type === 'connected') {
        connected = true;
        show('Connected', 'pill-ok', true);
        page.connected(message);
      } else if (message.type === 'failed') {
        show('Not connected', 'pill-mute', false);
        refuse(plainText(message.message), message.detail);
        connectDialog.showModal();
      } else if (message.type === 'closed') {
        if (message.session_ended === true) sessionEnded = true;
        end(plainText(message.message));
      } else if (message.type === 'confirm') {
        // The host needs a passkey or one-time code first, and the page's
        // address leads to the portal's page for it.
        location.reload();
      } else if (page.message) {
        page.message(message);
      }
    };

    const open = () => new Promise((resolve, reject) => {
      const url = new URL(path, location.href);
      url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
      const opened = new WebSocket(url);
      opened.binaryType = 'arraybuffer';
      opened.addEventListener('open', () => {
        socket = opened;
        resolve();
      }, { once: true });
      opened.addEventListener('error', () => {
        reject(new Error('The page could not connect to the portal. Reload it and try again.'));
      }, { once: true });
      opened.addEventListener('message', receive);
      opened.addEventListener('close', () => {
        if (socket === opened) end('The connection to the portal ended.');
      });
    });

    // Sends the sign-in the form has. An error's message is what the dialog
    // shows.
    const signIn = async () => {
      const fields = connectForm.elements;
      const message = {
        type: 'connect',
        user: fields.user.value.trim(),
        ...(page.extra ? page.extra() : {}),
      };
      if (method() === 'key') {
        const file = fields.key.files[0];
        if (!file) throw new Error('Choose a key file.');
        if (file.size > KEY_FILE_MAX) throw new Error('A key file is at most 16 KB.');
        message.key = await file.text();
        message.passphrase = fields.passphrase.value;
      } else {
        message.password = fields.password.value;
      }
      [fields.password, fields.key, fields.passphrase].forEach((field) => {
        if (field) field.value = '';
      });
      if (!socket) await open();
      connectDialog.close();
      show('Connecting', 'pill-info', true);
      tell(message);
    };
    connectForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (signingIn) return;
      signingIn = true;
      problem.hidden = true;
      try {
        await signIn();
      } catch (error) {
        refuse(error.message);
      } finally {
        signingIn = false;
      }
    });
    connectButton.addEventListener('click', (event) => {
      if (!sessionEnded) return;
      event.preventDefault();
      location.reload();
    });

    if (keyDialog) {
      const look = (type) => {
        keyDialog.close();
        tell({ type });
      };
      named('key-form').addEventListener('submit', (event) => {
        event.preventDefault();
        look('accept');
      });
      named('key-decline').addEventListener('click', () => look('decline'));
      keyDialog.addEventListener('cancel', () => look('decline'));
    }
    if (promptsDialog) {
      const leave = () => {
        if (socket) socket.close();
        end('');
      };
      named('prompts-form').addEventListener('submit', (event) => {
        event.preventDefault();
        const answers = [...promptsBox.querySelectorAll('input')].map((input) => input.value);
        promptsBox.replaceChildren();
        promptsDialog.close();
        tell({ type: 'answers', answers });
      });
      named('prompts-cancel').addEventListener('click', leave);
      promptsDialog.addEventListener('cancel', leave);
    }

    return {
      // Both send only while the user is signed in to the host.
      send: (value) => {
        if (connected) tell(value);
      },
      sendBytes: (bytes) => {
        if (connected && socket.readyState === WebSocket.OPEN) socket.send(bytes);
      },
      // Tells the relay that the user used the page, at most once in
      // ACTIVE_EVERY.
      used,
    };
  };
})();
