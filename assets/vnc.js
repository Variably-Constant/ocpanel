// The portal's VNC viewer: noVNC's RFB client in the page, over a WebSocket
// to the portal, which relays it to the desktop's VNC server. The page opens
// the socket itself, so that the relay's close frame can tell why a viewer
// ended, and sends on it the desktop key the user accepts, which the portal
// keeps, and that the user gave input, which keeps the portal session alive.
// Credentials go from the dialog to noVNC alone, and the dialog's fields are
// emptied.
import RFB from 'novnc';

// The close code the relay ends a viewer with on a problem.
const FAILED = 4000;

// The close code the relay ends a viewer with when the portal session ended.
const SESSION_ENDED = 4001;

// The close code of a desktop that needs a passkey, a one-time code or a
// compliant device first. The page's address then leads to the portal's page
// for it.
const UNCONFIRMED = 4002;

// The least time between two reports of the user's input, in milliseconds:
// a third of the time between the relay's checks of the portal session.
const ACTIVE_EVERY = 10000;

// The page events that are the user's input on the desktop.
const INPUT = ['keydown', 'pointerdown', 'pointermove', 'wheel'];

const plainText = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');

// A key's bytes in base64, as the portal keeps it.
const base64 = (bytes) => btoa(String.fromCharCode(...bytes));

// The first 8 bytes of the key's SHA-1, as RealVNC shows its signature.
const signature = async (key) => {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-1', key));
  return [...digest.slice(0, 8)].map((byte) => byte.toString(16).padStart(2, '0')).join('-');
};

const start = (box) => {
  const state = document.getElementById('vnc-state');
  const keys = document.getElementById('vnc-keys');
  const full = document.getElementById('vnc-full');
  const connect = document.getElementById('vnc-connect');
  const card = document.getElementById('vnc-card');
  const note = document.getElementById('vnc-note');
  const noteText = document.getElementById('vnc-note-text');
  const problem = document.getElementById('vnc-problem');
  const problemText = document.getElementById('vnc-problem-text');
  const problemDetail = document.getElementById('vnc-problem-detail');
  const credentialsDialog = document.getElementById('vnc-credentials-dialog');
  const credentialsForm = document.getElementById('vnc-credentials-form');
  const serverDialog = document.getElementById('vnc-server-dialog');
  const serverForm = document.getElementById('vnc-server-form');
  const serverState = document.getElementById('vnc-server-state');
  const serverType = document.getElementById('vnc-server-type');
  const fingerprint = document.getElementById('vnc-server-fingerprint');
  const serverHint = document.getElementById('vnc-server-hint');

  let rfb = null;
  let socket = null;
  // The key the user accepted for this desktop, and the one it shows now.
  let known = box.dataset.knownKey;
  let presented = '';
  // Why the page itself ended the viewer, which the disconnect then shows.
  let stopped = null;
  // When the page last told the relay of the user's input, which keeps the
  // portal session alive.
  let reported = 0;
  // Whether the portal session ended, so that connecting again starts at the
  // portal's sign-in.
  let sessionEnded = false;

  // A report waiting out ACTIVE_EVERY, so that input inside it is told too.
  let pending = null;
  const report = () => {
    pending = null;
    if (!socket || socket.readyState !== WebSocket.OPEN) return;
    reported = Date.now();
    socket.send(JSON.stringify({ type: 'active' }));
  };
  const input = () => {
    if (pending) return;
    const wait = reported + ACTIVE_EVERY - Date.now();
    if (wait <= 0) report();
    else pending = setTimeout(report, wait);
  };
  // Capturing, since noVNC stops the keys it takes from going further.
  INPUT.forEach((type) => box.addEventListener(type, input, { capture: true, passive: true }));

  const show = (text, kind) => {
    state.textContent = text;
    state.className = `pill ${kind}`;
  };
  // A notice, or a problem with the desktop's own words beside it.
  const tell = (said) => {
    note.hidden = true;
    problem.hidden = true;
    if (!said) return;
    if (said.failed) {
      problemText.textContent = plainText(said.text);
      problemDetail.textContent = plainText(said.detail || '');
      problem.hidden = false;
    } else {
      noteText.textContent = plainText(said.text);
      note.hidden = false;
    }
  };
  // The desktop's card shows while connected; noVNC rescales to it as it
  // appears.
  const controls = (connected) => {
    card.hidden = !connected;
    keys.hidden = !connected;
    full.hidden = !connected;
    connect.hidden = connected;
  };

  const open = () => {
    tell(null);
    stopped = null;
    const url = new URL(box.dataset.socket, location.href);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const opened = new WebSocket(url);
    opened.binaryType = 'arraybuffer';
    socket = opened;
    let closed = null;
    let refused = null;
    opened.addEventListener('close', (event) => {
      if (event.code === SESSION_ENDED) sessionEnded = true;
      if (event.code === UNCONFIRMED) location.reload();
      if (event.reason) closed = { text: event.reason, failed: event.code === FAILED };
    });
    show('Connecting', 'pill-info');
    connect.hidden = true;
    const viewer = new RFB(box, opened, { shared: true });
    rfb = viewer;
    viewer.scaleViewport = true;
    viewer.background = '#0e1013';
    viewer.addEventListener('connect', () => {
      show('Connected', 'pill-ok');
      controls(true);
      viewer.focus();
    });
    viewer.addEventListener('credentialsrequired', (event) => {
      const types = event.detail.types;
      let first = null;
      credentialsForm.querySelectorAll('[data-credential]').forEach((field) => {
        field.hidden = !types.includes(field.dataset.credential);
        if (!field.hidden && !first) first = field.querySelector('input');
      });
      credentialsDialog.showModal();
      if (first) first.focus();
    });
    viewer.addEventListener('serververification', (event) => {
      if (event.detail.type !== 'RSA') {
        refused = { text: 'The desktop\'s key type is not supported.', failed: true };
        viewer.disconnect();
        return;
      }
      const key = event.detail.publickey;
      presented = base64(key);
      if (known && presented === known) {
        viewer.approveServer();
        return;
      }
      const changed = Boolean(known);
      const bits = new DataView(key.buffer, key.byteOffset, 4).getUint32(0);
      signature(key).then((text) => {
        serverState.textContent = changed ? 'Changed' : 'New';
        serverState.className = changed ? 'pill pill-warn' : 'pill pill-info';
        serverType.textContent = `RSA ${bits}-bit`;
        fingerprint.textContent = text;
        serverHint.textContent = changed
          ? 'It differs from the key you accepted before.'
          : 'Compare it with the signature the desktop\'s admin gives.';
        serverDialog.showModal();
      }, (error) => {
        refused = { text: 'The desktop\'s key could not be read.', failed: true, detail: error.message };
        viewer.disconnect();
      });
    });
    viewer.addEventListener('securityfailure', (event) => {
      refused = { text: 'The desktop refused the sign-in.', failed: true, detail: event.detail.reason || '' };
    });
    viewer.addEventListener('disconnect', (event) => {
      if (rfb === viewer) {
        rfb = null;
        socket = null;
      }
      if (credentialsDialog.open) credentialsDialog.close();
      if (serverDialog.open) serverDialog.close();
      controls(false);
      show('Not connected', 'pill-mute');
      const fallback = event.detail.clean
        ? { text: 'The desktop closed the connection.', failed: false }
        : { text: 'The connection to the desktop failed.', failed: true };
      tell(stopped || refused || closed || fallback);
    });
  };
  const stop = (text) => {
    stopped = { text, failed: false };
    if (rfb) rfb.disconnect();
  };

  credentialsForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const fields = credentialsForm.elements;
    const credentials = {};
    credentialsForm.querySelectorAll('[data-credential]').forEach((field) => {
      if (!field.hidden) credentials[field.dataset.credential] = fields[field.dataset.credential].value;
    });
    fields.password.value = '';
    credentialsDialog.close();
    if (rfb) rfb.sendCredentials(credentials);
  });
  document.getElementById('vnc-credentials-cancel').addEventListener('click', () => {
    credentialsForm.elements.password.value = '';
    credentialsDialog.close();
    stop('You cancelled the sign-in.');
  });
  serverForm.addEventListener('submit', (event) => {
    event.preventDefault();
    serverDialog.close();
    if (!rfb) return;
    rfb.approveServer();
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ type: 'trust', key: presented }));
    }
    known = presented;
  });
  document.getElementById('vnc-server-decline').addEventListener('click', () => {
    serverDialog.close();
    stop('You declined the desktop\'s key.');
  });
  keys.addEventListener('click', () => {
    if (!rfb) return;
    rfb.sendCtrlAltDel();
    rfb.focus();
  });
  full.addEventListener('click', () => {
    box.requestFullscreen().then(() => {
      if (rfb) rfb.focus();
    }, () => tell({ text: 'This browser did not allow full screen.', failed: true }));
  });
  connect.addEventListener('click', () => {
    if (sessionEnded) {
      location.reload();
      return;
    }
    if (!rfb) open();
  });
  open();
};

const box = document.getElementById('desktop');
if (box) start(box);
