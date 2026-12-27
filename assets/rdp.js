// The portal's RDP viewer, whose WebSocket goes to the portal's RDCleanPath
// gateway for this desktop. ocpanel's own RDP client runs the session: for a
// whole desktop the page shows the session's screen, and for an entry that
// names a program it draws each of the program's windows on a canvas of its
// own, cut from the session's screen. The page shows a new or changed desktop
// certificate for the user to accept before the client connects, and the
// portal keeps the accepted one. The sign-in goes from the dialog to the
// client alone, and the dialog's fields are emptied. The page tells the
// portal of the user's input, which keeps the portal session alive.

// The least time between two reports of the user's input, in milliseconds:
// a third of the time between the gateway's checks of the portal session.
const ACTIVE_EVERY = 10000;

// The page events that are the user's input on the desktop.
const INPUT = ['keydown', 'pointerdown', 'pointermove', 'wheel'];

// The gateway's own RDCleanPath error codes, and the sentences for them.
const GATEWAY_ERRORS = new Map([
  [0x4000, 'The desktop\'s certificate changed.'],
  [0x4001, 'The portal does not open this kind of desktop.'],
  [0x4002, 'The desktop offers only classic RDP security.'],
  [103, 'The desktop did not respond.'],
  [105, 'The desktop\'s TLS failed.'],
]);

// The gateway's code for a desktop that needs a passkey, a one-time code or a
// compliant device first. The page's address then leads to the portal's page
// for it.
const UNCONFIRMED = 0x4003;

// The sentences for the client's own error kinds.
const ERROR_KINDS = new Map([
  [1, 'The desktop refused the user name or password.'],
  [2, 'The desktop refused the sign-in.'],
  [3, 'The desktop denied access.'],
  [5, 'The connection to the portal failed.'],
  [6, 'The desktop refused TLS and NLA.'],
]);

// RAIL's codes for a program the host did not start, and the sentences for
// them; any other code gets the general one.
const NOT_STARTED = new Map([
  [3, 'The desktop\'s RemoteApp allow list leaves out this program.'],
  [5, 'The desktop did not find the program.'],
]);

// RAIL's show states of a window the page does not draw.
const HIDDEN = 0;
const MINIMIZED = 2;

// The extended window styles that keep a window off the window list, and
// that put an owned one on it, as on the Windows taskbar.
const WS_EX_TOOLWINDOW = 0x80;
const WS_EX_APPWINDOW = 0x40000;

// One notch of the mouse wheel in RDP's units, and in the browser's pixels
// and lines.
const NOTCH = 120;
const NOTCH_PIXELS = 100;
const NOTCH_LINES = 3;

// The PS/2 scan codes of Control, Alt and Delete, pressed in this order and
// released in the reverse.
const CTRL_ALT_DEL = [0x1d, 0x38, 0xe053];

const plainText = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');

// The stage that draws the session in `box`: a layer the size of the
// session's screen, scaled to fit the box, that shows the whole screen when
// `whole`, or else a canvas for each window the host shows, cut from a copy
// of the screen kept off the page. It sends the pointer, the wheel and the
// keys to `app`, and lists a program's windows, so that a minimized one can
// be shown again.
const railStage = (box, app, size, scancodes, whole) => {
  const list = document.getElementById('rail-windows');
  const stage = document.createElement('div');
  stage.className = 'rail-stage';
  stage.style.width = `${size.width}px`;
  stage.style.height = `${size.height}px`;
  box.append(stage);
  const screen = document.createElement('canvas');
  screen.width = size.width;
  screen.height = size.height;
  const screenContext = screen.getContext('2d');
  if (whole) {
    screen.setAttribute('role', 'img');
    screen.setAttribute('aria-label', 'Desktop');
    screen.style.left = '0px';
    screen.style.top = '0px';
    stage.append(screen);
  }
  const windows = new Map();
  let listed = '';

  const fit = () => {
    const scale = Math.min(box.clientWidth / size.width, box.clientHeight / size.height);
    const left = (box.clientWidth - size.width * scale) / 2;
    const top = (box.clientHeight - size.height * scale) / 2;
    stage.style.transform = `translate(${left}px, ${top}px) scale(${scale})`;
  };
  const resized = new ResizeObserver(fit);
  resized.observe(box);

  // The part of the screen a window shows: the bounds of its visible
  // region, or the whole window until the host gives the region.
  const bounds = (one) => {
    const rects = one.visible;
    if (!rects || rects.length < 4 || one.visibleX === undefined) {
      const x = one.x ?? 0;
      const y = one.y ?? 0;
      return { left: x, top: y, right: x + (one.width ?? 0), bottom: y + (one.height ?? 0) };
    }
    const found = { left: Infinity, top: Infinity, right: -Infinity, bottom: -Infinity };
    for (let at = 0; at + 3 < rects.length; at += 4) {
      found.left = Math.min(found.left, rects[at]);
      found.top = Math.min(found.top, rects[at + 1]);
      found.right = Math.max(found.right, rects[at + 2]);
      found.bottom = Math.max(found.bottom, rects[at + 3]);
    }
    return {
      left: one.visibleX + found.left,
      top: one.visibleY + found.top,
      right: one.visibleX + found.right,
      bottom: one.visibleY + found.bottom,
    };
  };

  // The clip path of a visible region of more than one rectangle, relative
  // to its bounds `area`; none for a region of one.
  const clip = (one, area) => {
    const rects = one.visible;
    if (!rects || rects.length <= 4 || one.visibleX === undefined) return 'none';
    const x = one.visibleX - area.left;
    const y = one.visibleY - area.top;
    let path = '';
    for (let at = 0; at + 3 < rects.length; at += 4) {
      path += `M${rects[at] + x} ${rects[at + 1] + y}H${rects[at + 2] + x}V${rects[at + 3] + y}H${rects[at] + x}Z`;
    }
    return `path('${path}')`;
  };

  // Copies what lies of the screen's rectangle from (left, top) to (right,
  // bottom) in the part a window shows onto the window's canvas.
  const draw = (one, left, top, right, bottom) => {
    const area = one.area;
    const x0 = Math.max(left, area.left, 0);
    const y0 = Math.max(top, area.top, 0);
    const x1 = Math.min(right, area.right, size.width);
    const y1 = Math.min(bottom, area.bottom, size.height);
    if (x1 <= x0 || y1 <= y0) return;
    one.context.drawImage(screen, x0, y0, x1 - x0, y1 - y0, x0 - area.left, y0 - area.top, x1 - x0, y1 - y0);
  };

  // Puts a window's canvas where the window shows, and draws it whole.
  const place = (one) => {
    const area = bounds(one);
    one.area = area;
    const width = Math.max(0, area.right - area.left);
    const height = Math.max(0, area.bottom - area.top);
    if (one.canvas.width !== width) one.canvas.width = width;
    if (one.canvas.height !== height) one.canvas.height = height;
    one.canvas.style.left = `${area.left}px`;
    one.canvas.style.top = `${area.top}px`;
    one.canvas.style.clipPath = clip(one, area);
    one.canvas.hidden = one.state === HIDDEN || one.state === MINIMIZED || width === 0 || height === 0;
    one.canvas.setAttribute('aria-label', plainText(one.title ?? ''));
    draw(one, area.left, area.top, area.right, area.bottom);
  };

  // Whether the window list names a window, as the Windows taskbar would: a
  // titled window that is not hidden, owned by none and no tool window, or
  // marked as an app window.
  const named = (one) => {
    const style = one.exStyle ?? 0;
    return Boolean(one.title) && one.state !== HIDDEN
      && ((!one.owner && !(style & WS_EX_TOOLWINDOW)) || Boolean(style & WS_EX_APPWINDOW));
  };

  // The window list, shown while it helps: with two windows or more, or a
  // minimized one to show again. Choosing a window brings it to the front.
  const relist = () => {
    if (!list) return;
    const shown = [...windows.values()].filter(named);
    const key = shown.map((one) => `${one.id} ${one.state === MINIMIZED} ${one.title}`).join('\n');
    if (key === listed) return;
    listed = key;
    list.replaceChildren(...shown.map((one) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'btn btn-sm';
      button.textContent = plainText(one.title);
      button.addEventListener('click', () => {
        app.activate(one.id, one.state === MINIMIZED);
        box.focus({ preventScroll: true });
      });
      return button;
    }));
    list.hidden = !(shown.length > 1 || shown.some((one) => one.state === MINIMIZED));
  };

  const cursor = (value) => stage.style.setProperty('--rail-cursor', value);
  const view = {
    paint: (x, y, image) => {
      screenContext.putImageData(image, x, y);
      for (const one of windows.values()) {
        if (!one.canvas.hidden) draw(one, x, y, x + image.width, y + image.height);
      }
    },
    window: (id, change) => {
      let one = windows.get(id);
      if (!one) {
        const canvas = document.createElement('canvas');
        canvas.setAttribute('role', 'img');
        stage.append(canvas);
        one = { id, canvas, context: canvas.getContext('2d') };
        windows.set(id, one);
      }
      Object.assign(one, change);
      place(one);
      relist();
    },
    windowGone: (id) => {
      const one = windows.get(id);
      if (!one) return;
      one.canvas.remove();
      windows.delete(id);
      relist();
    },
    pointer: (image, x, y) => {
      const shape = document.createElement('canvas');
      shape.width = image.width;
      shape.height = image.height;
      shape.getContext('2d').putImageData(image, 0, 0);
      cursor(`url(${shape.toDataURL('image/png')}) ${x} ${y}, default`);
    },
    pointerDefault: () => cursor('default'),
    pointerHidden: () => cursor('none'),
    note: (text) => console.info('RDP:', text),
  };

  // Where an event lies on the session's screen.
  const at = (event) => {
    const area = stage.getBoundingClientRect();
    const x = Math.round((event.clientX - area.left) * size.width / area.width);
    const y = Math.round((event.clientY - area.top) * size.height / area.height);
    return {
      x: Math.min(Math.max(x, 0), size.width - 1),
      y: Math.min(Math.max(y, 0), size.height - 1),
    };
  };
  const onWindow = (event) => event.target.parentElement === stage;
  const move = (event) => {
    if (!onWindow(event)) return;
    const point = at(event);
    app.mouseMove(point.x, point.y);
  };
  const press = (down) => (event) => {
    if (!onWindow(event)) return;
    if (down) {
      event.preventDefault();
      box.focus({ preventScroll: true });
      event.target.setPointerCapture(event.pointerId);
    }
    move(event);
    app.mouseButton(event.button, down);
  };
  const turn = (event) => {
    if (!onWindow(event)) return;
    event.preventDefault();
    let step = NOTCH;
    if (event.deltaMode === WheelEvent.DOM_DELTA_PIXEL) step = NOTCH / NOTCH_PIXELS;
    if (event.deltaMode === WheelEvent.DOM_DELTA_LINE) step = NOTCH / NOTCH_LINES;
    const units = (delta) => Math.max(-32768, Math.min(32767, Math.round(delta * step)));
    move(event);
    if (event.deltaY) app.wheel(true, -units(event.deltaY));
    if (event.deltaX) app.wheel(false, units(event.deltaX));
  };
  const key = (down) => (event) => {
    const code = scancodes[event.code];
    if (code === undefined) return;
    event.preventDefault();
    app.key(code, down);
  };
  const release = () => app.releaseAll();
  const handlers = [
    [stage, 'pointermove', move],
    [stage, 'pointerdown', press(true)],
    [stage, 'pointerup', press(false)],
    [stage, 'pointercancel', release],
    [stage, 'wheel', turn, { passive: false }],
    [stage, 'contextmenu', (event) => event.preventDefault()],
    [box, 'keydown', key(true)],
    [box, 'keyup', key(false)],
    [box, 'blur', release],
  ];
  handlers.forEach(([target, type, handler, options]) => target.addEventListener(type, handler, options));

  const remove = () => {
    handlers.forEach(([target, type, handler, options]) => target.removeEventListener(type, handler, options));
    resized.disconnect();
    stage.remove();
    if (list) {
      list.replaceChildren();
      list.hidden = true;
      listed = '';
    }
  };
  return { view, remove };
};

// ocpanel's RDP client: its module, its WebAssembly, fetched with the
// integrity the page gives, and noVNC's table of the scan codes its keys are
// sent as. A page with no program opens the whole desktop.
const loadClient = async (box) => {
  const [client, { default: scancodes }] = await Promise.all([
    import('remoteapp'),
    import('xt-scancodes'),
  ]);
  await client.default({
    module_or_path: new Request(box.dataset.wasm, { integrity: box.dataset.wasmIntegrity }),
  });
  const program = box.dataset.program ?? '';
  let running = null;
  return {
    ctrlAltDel: () => {
      if (!running) return;
      CTRL_ALT_DEL.forEach((code) => running.key(code, true));
      [...CTRL_ALT_DEL].reverse().forEach((code) => running.key(code, false));
    },
    connect: async (socket, fields, size) => {
      const app = await client.connect(
        socket,
        location.host,
        'portal',
        fields.username,
        fields.password,
        fields.domain,
        program,
        size.width,
        size.height,
      );
      const stage = railStage(box, app, size, scancodes, program === '');
      return {
        run: async () => {
          box.focus({ preventScroll: true });
          running = app;
          try {
            return await app.run(stage.view);
          } finally {
            running = null;
            stage.remove();
            app.free();
          }
        },
      };
    },
  };
};

const start = async (box) => {
  const state = document.getElementById('rdp-state');
  const keys = document.getElementById('rdp-keys');
  const full = document.getElementById('rdp-full');
  const connect = document.getElementById('rdp-connect');
  const card = document.getElementById('rdp-card');
  const note = document.getElementById('rdp-note');
  const noteText = document.getElementById('rdp-note-text');
  const problem = document.getElementById('rdp-problem');
  const problemText = document.getElementById('rdp-problem-text');
  const problemDetail = document.getElementById('rdp-problem-detail');
  const credentialsDialog = document.getElementById('rdp-credentials-dialog');
  const credentialsForm = document.getElementById('rdp-credentials-form');
  const certificateDialog = document.getElementById('rdp-certificate-dialog');
  const certificateForm = document.getElementById('rdp-certificate-form');

  let accepted = box.dataset.accepted !== '';
  let viewer = null;
  let connected = false;
  let reported = 0;
  let pending = null;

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
  const controls = (open) => {
    connected = open;
    card.hidden = !open;
    if (keys) keys.hidden = !open;
    if (full) full.hidden = !open;
    connect.hidden = open;
  };
  const post = (url, body) => fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(body || {}),
    credentials: 'same-origin',
  });

  const report = () => {
    pending = null;
    if (!connected) return;
    reported = Date.now();
    post(box.dataset.active).catch((error) => console.warn('the input report failed', error));
  };
  const input = () => {
    if (pending) return;
    const wait = reported + ACTIVE_EVERY - Date.now();
    if (wait <= 0) report();
    else pending = setTimeout(report, wait);
  };
  INPUT.forEach((type) => box.addEventListener(type, input, { capture: true, passive: true }));

  // What went wrong, from the client's error: the gateway's code first, then
  // the client's own kind.
  const failure = (error) => {
    const code = error?.gatewayCode;
    if (code !== undefined && GATEWAY_ERRORS.has(code)) return { text: GATEWAY_ERRORS.get(code), failed: true };
    const kind = error?.kind;
    if (kind !== undefined && ERROR_KINDS.has(kind)) return { text: ERROR_KINDS.get(kind), failed: true };
    const notStarted = error?.notStarted;
    if (notStarted !== undefined) {
      const text = NOT_STARTED.get(notStarted) ?? 'The desktop did not start the program.';
      return { text, failed: true, detail: String(error?.message || '') };
    }
    const detail = typeof error === 'string' ? error : String(error?.message || '');
    return { text: 'The connection to the desktop failed.', failed: true, detail };
  };

  // The desktop's size: the width of the page's content, which the card fills
  // once it shows, at 16:10, and never under 640 by 480.
  const size = () => {
    const width = Math.max(640, Math.round(card.parentElement.clientWidth));
    return { width, height: Math.max(480, Math.round(width * 10 / 16)) };
  };

  // The client, once its code has loaded. Every handler is in place before
  // it loads, so the dialogs work at once.
  const loading = loadClient(box);
  loading.catch((error) => {
    console.warn('the RDP viewer did not load', error);
    tell({ text: 'The viewer did not load.', failed: true, detail: String(error?.message || error) });
  });

  const open = async (fields) => {
    if (!viewer) {
      show('Loading', 'pill-info');
      try {
        viewer = await loading;
      } catch (error) {
        show('Not connected', 'pill-mute');
        tell({ text: 'The viewer did not load.', failed: true, detail: String(error?.message || error) });
        return;
      }
    }
    tell(null);
    show('Connecting', 'pill-info');
    connect.hidden = true;
    const url = new URL(box.dataset.socket, location.href);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    try {
      const session = await viewer.connect(url.href, fields, size());
      show('Connected', 'pill-ok');
      controls(true);
      const reason = await session.run();
      controls(false);
      show('Not connected', 'pill-mute');
      tell({ text: plainText(reason) || 'The desktop closed the connection.', failed: false });
    } catch (error) {
      controls(false);
      show('Not connected', 'pill-mute');
      if (error?.gatewayCode === UNCONFIRMED) location.reload();
      else tell(failure(error));
    }
  };

  credentialsForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const fields = credentialsForm.elements;
    const typed = {
      username: fields.username.value.trim(),
      domain: fields.domain.value.trim(),
      password: fields.password.value,
    };
    fields.password.value = '';
    credentialsDialog.close();
    open(typed);
  });
  if (certificateForm) {
    certificateForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const response = await post(box.dataset.trust, { certificate: certificateForm.elements.certificate.value });
      certificateDialog.close();
      if (response.ok) {
        accepted = true;
        credentialsDialog.showModal();
      } else {
        tell({ text: (await response.text()) || 'The certificate could not be kept.', failed: true });
      }
    });
    document.getElementById('rdp-certificate-decline').addEventListener('click', () => {
      certificateDialog.close();
      tell({ text: 'You declined the desktop\'s certificate.', failed: false });
    });
  }
  if (keys) {
    keys.addEventListener('click', () => {
      if (viewer) viewer.ctrlAltDel();
      box.focus({ preventScroll: true });
    });
  }
  if (full) {
    full.addEventListener('click', () => {
      box.requestFullscreen().catch(() => tell({ text: 'This browser did not allow full screen.', failed: true }));
    });
  }
  connect.addEventListener('click', () => {
    if (!accepted && certificateDialog) {
      certificateDialog.showModal();
      return;
    }
    credentialsDialog.showModal();
  });
};

const box = document.getElementById('desktop');
if (box) start(box).catch((error) => console.error('the RDP viewer did not start', error));
