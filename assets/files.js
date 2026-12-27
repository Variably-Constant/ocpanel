// The portal's file pages: the folders of a file share, on the session that
// host-sign-in.js makes. The page sends the host work, each piece with a
// number of its own, and is told the items of a folder, how far an upload or
// a deletion is, and how each piece of work ended. The parts of an upload are
// binary frames with the upload's number in front. The browser downloads and
// shows files through links of their own.
(() => {
  'use strict';
  const box = document.getElementById('files');
  if (!box || typeof window.hostSession !== 'function') return;
  const named = (id) => document.getElementById(`files-${id}`);
  const partOf = (made, name) => made.querySelector(`[data-part="${name}"]`);

  // How many files are uploaded at a time; the rest wait for their turn.
  const UPLOADS_AT_ONCE = 4;

  // How many rows the list gets at a time, as the user scrolls down.
  const ROWS_AT_ONCE = 200;

  // In milliseconds: how long something takes before the page shows how far
  // it is, how long the page waits for more changes before it lists a folder
  // again, and how long it shows that all uploads are done.
  const SOON = 500;
  const SETTLE = 300;
  const LINGER = 8000;

  const MEGABYTE = 1024 * 1024;

  // Characters that do not show, or that turn the letters around them, so
  // that one name can look like another.
  const UNSHOWN = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
  const shownName = (name) => name.replace(UNSHOWN, '\ufffd');

  const number = (count) => count.toLocaleString('en-US');
  const counted = (count, one, many) => `${number(count)} ${count === 1 ? one : many}`;

  // An amount of bytes as the panel's other pages write it: "1.5 kB".
  const amount = (bytes) => {
    const units = [[1e12, 'TB'], [1e9, 'GB'], [1e6, 'MB'], [1e3, 'kB']];
    const [size, unit] = units.find(([least]) => bytes >= least) || [1, 'B'];
    if (size === 1) return `${bytes} B`;
    const tenths = Math.floor(bytes * 10 / size);
    return `${tenths < 100 ? (tenths / 10).toFixed(1) : Math.floor(tenths / 10)} ${unit}`;
  };

  const two = (value) => String(value).padStart(2, '0');
  const localTime = (seconds) => {
    const time = new Date(seconds * 1000);
    const day = `${time.getFullYear()}-${two(time.getMonth() + 1)}-${two(time.getDate())}`;
    return `${day} ${two(time.getHours())}:${two(time.getMinutes())}`;
  };

  // Whether the user is signed in to the host, what the finished sign-in told
  // the page, and what the user may do in the share.
  let connected = false;
  let link = { key: '', part: 0, ahead: 0 };
  let rules = { read_only: true, upload_limit: null };

  // The work that is going, by its number: what the page does at each kind of
  // reply, and at `lost`, when the connection ends first.
  const work = new Map();
  let lastId = 0;
  const begin = (what, on) => {
    lastId += 1;
    work.set(lastId, on);
    session.send({ type: 'work', id: lastId, work: what });
    return lastId;
  };
  const stop = (id) => session.send({ type: 'stop', id });

  // Has the host make one change; resolves to why it did not, or to nothing.
  const change = (what) => new Promise((resolve) => {
    begin(what, {
      done: () => resolve(''),
      problem: ({ message }) => resolve(message),
      lost: () => resolve('The connection ended.'),
    });
  });

  const tellProblem = (text) => {
    named('problem-text').textContent = text;
    named('problem').hidden = text === '';
  };
  named('problem-close').addEventListener('click', () => tellProblem(''));

  // The folder the page shows: the way to it from the share's top folder,
  // each folder on it with its name and key, whether it is listed yet, and
  // its items, in order and then those the search leaves.
  let way = [];
  let known = false;
  let items = [];
  let ordered = [];
  let listed = [];
  let order = { by: 'name', down: false };
  const path = (names) => names.map((item) => item.key).join('.');

  const table = named('table');
  const rows = named('rows');
  const more = named('more');
  const find = named('find');
  const orderChoice = named('order');
  const pathBox = named('path');
  const count = named('count');
  const pageTitle = document.title;

  const collator = new Intl.Collator(undefined, { numeric: true });
  const byName = (a, b) => collator.compare(a.name, b.name);
  const ORDERS = {
    name: byName,
    size: (a, b) => (a.size ?? -1) - (b.size ?? -1),
    modified: (a, b) => (a.modified ?? Number.MIN_SAFE_INTEGER) - (b.modified ?? Number.MIN_SAFE_INTEGER),
  };
  // Folders come first in every order.
  const compare = (a, b) => {
    const folders = (b.kind === 'folder') - (a.kind === 'folder');
    if (folders !== 0) return folders;
    const by = ORDERS[order.by](a, b) || byName(a, b);
    return order.down ? -by : by;
  };

  const showCount = () => {
    if (!known) {
      count.textContent = '';
      return;
    }
    const folders = items.filter((item) => item.kind === 'folder').length;
    const files = items.length - folders;
    count.textContent = find.value.trim() === ''
      ? `${counted(folders, 'folder', 'folders')}, ${counted(files, 'file', 'files')}`
      : `${number(listed.length)} of ${counted(items.length, 'item', 'items')}`;
  };

  const address = (how, item) => {
    const place = path([...way, item]);
    return `${box.dataset.files}${how}/${link.key}/${place}/${encodeURIComponent(item.name)}`;
  };

  // The deletions that are going, by the path of what they delete.
  const deleting = new Map();

  const rowShape = named('row').content.firstElementChild;
  const itemOf = new WeakMap();
  const makeRow = (item) => {
    const row = rowShape.cloneNode(true);
    itemOf.set(row, item);
    const name = shownName(item.name);
    const size = item.size === null ? '' : amount(item.size);
    const modified = item.modified === null ? '' : localTime(item.modified);
    const busy = deleting.has(path([...way, item]));
    const [folder, file] = [item.kind === 'folder', item.kind === 'file'];
    const mayChange = !rules.read_only && !busy;
    const has = {
      folder,
      file: !folder,
      enter: folder,
      get: file,
      name: !folder && !file,
      link: item.link,
      'read-only': item.read_only,
      size: true,
      modified: true,
      busy,
      show: file && item.opens && !busy,
      download: file && !busy,
      rename: mayChange,
      delete: mayChange,
    };
    const parts = {};
    Object.keys(has).forEach((part) => {
      const element = partOf(row, part);
      if (has[part]) parts[part] = element;
      else element.remove();
    });
    (parts.enter || parts.get || parts.name).textContent = name;
    parts.size.textContent = size;
    parts.modified.textContent = modified;
    if (parts.get) {
      parts.get.href = address(item.opens ? 'open' : 'download', item);
      if (item.opens) {
        parts.get.target = '_blank';
        parts.get.rel = 'noopener';
      } else {
        parts.get.download = '';
      }
    }
    if (parts.show) parts.show.href = address('open', item);
    if (parts.download) parts.download.href = address('download', item);
    const labels = { show: 'Open', download: 'Download', rename: 'Rename', delete: 'Delete' };
    Object.keys(labels).forEach((part) => {
      if (parts[part]) parts[part].setAttribute('aria-label', `${labels[part]} ${name}`);
    });
    return row;
  };

  // The list gets more rows when its end comes near the window.
  const watcher = new IntersectionObserver((entries) => {
    if (entries.some((entry) => entry.isIntersecting)) addRows(ROWS_AT_ONCE);
  }, { rootMargin: '600px' });
  const addRows = (most) => {
    const from = rows.childElementCount;
    const added = document.createDocumentFragment();
    listed.slice(from, from + most).forEach((item) => added.append(makeRow(item)));
    rows.append(added);
    watcher.unobserve(more);
    if (rows.childElementCount < listed.length) watcher.observe(more);
  };

  const focusPath = () => pathBox.querySelector('[aria-current]').focus();

  // Shows the items. With `keep` the list stays as long as it was and the
  // focus where it was, for the same folder listed again.
  const render = (keep) => {
    const words = find.value.trim().toLocaleLowerCase();
    listed = words === ''
      ? ordered
      : ordered.filter((item) => item.name.toLocaleLowerCase().includes(words));
    const active = document.activeElement;
    const activeRow = keep && rows.contains(active) ? active.closest('tr') : null;
    const least = keep ? rows.childElementCount : 0;
    rows.replaceChildren();
    addRows(Math.max(least, ROWS_AT_ONCE));
    named('none').hidden = !known || listed.length > 0;
    named('none').textContent = words === '' ? 'This folder is empty.' : 'No item matches.';
    showCount();
    if (activeRow) {
      const { key } = itemOf.get(activeRow);
      const row = [...rows.children].find((made) => itemOf.get(made).key === key);
      const again = row && partOf(row, active.dataset.part);
      if (again) again.focus();
      else focusPath();
    }
  };
  const showItems = (keep) => {
    ordered = [...items].sort(compare);
    render(keep);
  };
  const forgetItems = () => {
    known = false;
    items = [];
    showItems(false);
  };

  const setOrder = (by, down) => {
    order = { by, down };
    orderChoice.value = down ? `${by}-down` : by;
    table.querySelectorAll('[data-sort]').forEach((head) => {
      const icon = head.querySelector('.sort-ic');
      const chosen = head.dataset.sort === by;
      icon.style.visibility = chosen ? '' : 'hidden';
      icon.firstElementChild.setAttribute('d', down ? table.dataset.down : table.dataset.up);
      if (chosen) head.setAttribute('aria-sort', down ? 'descending' : 'ascending');
      else head.removeAttribute('aria-sort');
    });
    showItems(false);
  };
  table.querySelectorAll('[data-sort]').forEach((head) => {
    head.querySelector('button').addEventListener('click', () => {
      const by = head.dataset.sort;
      setOrder(by, order.by === by && !order.down);
    });
  });
  orderChoice.addEventListener('change', () => {
    const [by, down] = orderChoice.value.split('-');
    setOrder(by, down === 'down');
  });
  find.addEventListener('input', () => render(false));

  const stepShape = named('step').content.firstElementChild;
  const showPath = () => {
    const steps = [{ name: box.dataset.title }, ...way];
    pathBox.replaceChildren(...steps.map((folder, at) => {
      const step = stepShape.cloneNode(true);
      const button = step.querySelector('button');
      if (at === 0) step.querySelector('svg').remove();
      if (at < way.length) {
        button.textContent = shownName(folder.name);
        button.addEventListener('click', () => visit(way.slice(0, at)));
        return step;
      }
      const here = document.createElement('span');
      here.textContent = shownName(folder.name);
      here.tabIndex = -1;
      here.setAttribute('aria-current', 'page');
      button.replaceWith(here);
      return step;
    }));
    const last = way.at(-1);
    document.title = last ? `${shownName(last.name)} - ${pageTitle}` : pageTitle;
  };

  // The listing on its way: its number and folder, and whether that changed
  // since it began.
  let listing = null;
  const endListing = () => {
    clearTimeout(listing.timer);
    work.delete(listing.id);
    listing = null;
    table.removeAttribute('aria-busy');
  };
  const nameOf = (to) => shownName(to.length > 0 ? to.at(-1).name : box.dataset.title);

  // Lists the folder at the end of the way `to`, which `shown` then shows.
  // `failed` takes the sentence that says why it was not listed.
  const list = (to, shown, failed) => {
    if (listing) {
      stop(listing.id);
      endListing();
    }
    const found = [];
    const mine = { to: path(to), slow: false, changed: false };
    const showReading = () => {
      count.textContent = `Reading ${nameOf(to)}: ${counted(found.length, 'item', 'items')} so far`;
    };
    listing = mine;
    mine.timer = setTimeout(() => {
      mine.slow = true;
      showReading();
    }, SOON);
    table.setAttribute('aria-busy', 'true');
    mine.id = begin({ list: { folder: mine.to } }, {
      listed: (message) => {
        message.items.forEach((item) => found.push(item));
        if (mine.slow) showReading();
      },
      done: () => {
        endListing();
        way = to;
        known = true;
        items = found;
        shown();
        if (mine.changed) refresh();
      },
      problem: ({ message }) => {
        endListing();
        showCount();
        failed(`${nameOf(to)}: ${message}`);
      },
      lost: endListing,
    });
  };

  // Tells this load of the page from others in the tab's history.
  const visitId = performance.timeOrigin;
  const visit = (to, push = true) => {
    list(to, () => {
      if (push) history.pushState({ visit: visitId, way: to }, '');
      find.value = '';
      tellProblem('');
      showPath();
      showItems(false);
      focusPath();
    }, tellProblem);
  };
  history.replaceState({ visit: visitId, way: [] }, '');
  window.addEventListener('popstate', (event) => {
    if (!event.state || event.state.visit !== visitId) return;
    closeDialogs();
    if (connected) visit(event.state.way, false);
    else way = event.state.way;
  });

  const listAgain = () => list(way, () => showItems(true), tellProblem);
  named('again').addEventListener('click', listAgain);

  // Lists the folder again soon, once for all changes that come together.
  let settling = null;
  const refresh = () => {
    if (settling !== null) return;
    settling = setTimeout(() => {
      settling = null;
      if (!connected) return;
      if (listing) listing.changed = true;
      else listAgain();
    }, SETTLE);
  };
  // Something changed in the folder at the end of the way `where`.
  const changed = (where) => {
    const place = path(where);
    if (place === path(way) || (listing && place === listing.to)) refresh();
  };

  // The uploads and deletions the user started. `jobs` has those with a row
  // of their own, `queue` the uploads that wait for their turn, and `asked`
  // those whose name is taken, until the user has decided. `tally` counts the
  // uploads since the page last closed the list of them.
  const jobs = new Set();
  const queue = [];
  const asked = [];
  const uploading = new Set();
  let tally = { files: 0, done: 0 };
  // What the user decided for all files whose names are taken.
  let forAll = null;
  // How many parts of uploads are on their way.
  let flying = 0;

  const openUploads = () => uploading.size + queue.length + asked.length;
  const workBox = named('work');
  const jobList = named('jobs');
  const jobShape = named('job').content.firstElementChild;
  const jobOf = new WeakMap();

  const stateOf = (job) => {
    if (job.state === 'failed') return job.message;
    if (job.state === 'stopping') return 'Stopping';
    if (job.state === 'asked') return 'The name is taken.';
    if (job.file ? !job.ready : job.gone === 0) return 'Starting';
    if (!job.file) return `${counted(job.gone, 'item', 'items')} deleted`;
    if (job.taken === job.file.size) return 'Finishing';
    return `${amount(job.taken)} of ${amount(job.file.size)}`;
  };

  const changedJobs = new Set();
  const showJob = (job) => {
    if (!jobs.has(job)) return;
    if (!job.row) {
      job.row = jobShape.cloneNode(true);
      jobOf.set(job.row, job);
      partOf(job.row, 'name').textContent = shownName(job.name);
      jobList.append(job.row);
    }
    const failed = job.state === 'failed';
    const name = shownName(job.name);
    const end = partOf(job.row, 'end');
    const again = partOf(job.row, 'again');
    const meter = partOf(job.row, 'meter');
    job.row.classList.toggle('files-job-bad', failed);
    partOf(job.row, 'state').textContent = stateOf(job);
    meter.toggleAttribute('hidden', failed || !job.file);
    if (job.file && job.file.size > 0) {
      meter.lastElementChild.setAttribute('width', String(100 * job.taken / job.file.size));
    }
    again.hidden = !failed || !job.file;
    again.setAttribute('aria-label', `Try again: ${name}`);
    end.dataset.tip = failed ? 'Close' : 'Stop';
    end.setAttribute('aria-label', `${end.dataset.tip}: ${name}`);
  };
  const redraw = (job) => {
    if (changedJobs.size === 0) {
      requestAnimationFrame(() => {
        changedJobs.forEach(showJob);
        changedJobs.clear();
      });
    }
    changedJobs.add(job);
  };
  const hideJob = (job) => {
    jobs.delete(job);
    if (job.row) job.row.remove();
    job.row = null;
  };

  const workTitle = (open) => {
    if (tally.files === 0) return deleting.size > 0 ? 'Deleting' : 'Not deleted';
    if (tally.files > 1) return `${number(tally.done)} of ${number(tally.files)} files uploaded`;
    if (open > 0) return 'Uploading 1 file';
    return tally.done > 0 ? '1 file uploaded' : '1 file not uploaded';
  };
  let lingering = null;
  const closeWork = () => {
    [...jobs].forEach(hideJob);
    tally = { files: 0, done: 0 };
    showWork();
  };
  const showWork = () => {
    const open = openUploads();
    const going = open + deleting.size;
    if (open === 0) forAll = null;
    workBox.hidden = jobs.size === 0 && tally.files === 0;
    const title = workBox.hidden ? '' : workTitle(open);
    if (named('work-title').textContent !== title) named('work-title').textContent = title;
    named('work-waits').hidden = connected || open === 0;
    const end = named('work-end');
    end.dataset.tip = going > 0 ? 'Stop all' : 'Close';
    end.setAttribute('aria-label', end.dataset.tip);
    clearTimeout(lingering);
    if (going === 0 && jobs.size === 0 && tally.files > 0) lingering = setTimeout(closeWork, LINGER);
  };

  const fail = (job, message) => {
    job.state = 'failed';
    job.message = message;
    jobs.add(job);
    redraw(job);
    showWork();
  };
  // Takes a job out of the list as if it had not been started.
  const drop = (job) => {
    hideJob(job);
    if (job.file) tally.files -= 1;
    showWork();
  };

  // An upload that is over at the host. The host dropped the parts of it that
  // were on their way before it said so.
  const release = (job) => {
    flying -= job.flying;
    Object.assign(job, { id: 0, flying: 0, ready: false });
    uploading.delete(job);
  };
  const wait = (job) => {
    hideJob(job);
    job.state = 'waiting';
    queue.unshift(job);
  };
  const decide = (job, replace) => {
    if (!replace) return drop(job);
    job.replace = true;
    return wait(job);
  };

  const frame = (id, bytes) => {
    const made = new Uint8Array(4 + bytes.byteLength);
    new DataView(made.buffer).setUint32(0, id);
    made.set(new Uint8Array(bytes), 4);
    return made;
  };
  // Sends the next part of an upload after those before it.
  const sendPart = (job) => {
    const { id, file, sent } = job;
    job.sent = Math.min(sent + link.part, file.size);
    job.flying += 1;
    flying += 1;
    const read = file.slice(sent, job.sent).arrayBuffer().catch(() => null);
    job.sending = job.sending.then(async () => {
      const bytes = await read;
      if (job.id !== id || job.state !== 'going') return;
      if (bytes === null) stopJob(job, 'The browser could not read the file.');
      else session.sendBytes(frame(id, bytes));
    });
  };
  // Sends parts of the uploads in turn while the host has room for them.
  const pump = () => {
    while (flying < link.ahead) {
      const ready = (job) => job.ready && job.sent < job.file.size;
      const job = [...uploading].find(ready);
      if (!job) return;
      uploading.delete(job);
      uploading.add(job);
      sendPart(job);
    }
  };

  const upload = (job) => {
    Object.assign(job, { state: 'going', sent: 0, taken: 0, why: '' });
    uploading.add(job);
    jobs.add(job);
    redraw(job);
    const over = (then) => {
      release(job);
      job.leftover = null;
      then();
      pump();
      startUploads();
    };
    const stopped = () => {
      if (job.why === '') drop(job);
      else fail(job, job.why);
    };
    const what = {
      folder: path(job.way),
      name: job.name,
      size: job.file.size,
      replace: job.replace,
      leftover: job.leftover,
    };
    job.id = begin({ upload: what }, {
      go: ({ temporary }) => {
        job.leftover = temporary;
        job.ready = job.state === 'going';
        redraw(job);
        pump();
      },
      taken: ({ bytes }) => {
        job.flying -= 1;
        flying -= 1;
        job.taken += bytes;
        redraw(job);
        pump();
      },
      done: () => over(() => {
        hideJob(job);
        tally.done += 1;
        changed(job.way);
      }),
      stopped: () => over(() => {
        stopped();
        changed(job.way);
      }),
      problem: ({ message }) => over(() => {
        fail(job, message);
        changed(job.way);
      }),
      exists: () => over(() => {
        if (forAll !== null) {
          decide(job, forAll);
          return;
        }
        job.state = 'asked';
        asked.push(job);
        redraw(job);
        askNext();
      }),
      lost: () => {
        release(job);
        if (job.state === 'stopping') stopped();
        else wait(job);
      },
    });
  };
  const startUploads = () => {
    while (connected && queue.length > 0 && uploading.size < UPLOADS_AT_ONCE) upload(queue.shift());
    showWork();
  };
  const addFiles = (files) => {
    if (openUploads() === 0 && jobs.size === 0) tally = { files: 0, done: 0 };
    // `leftover` is the name of the temporary file an upload goes into, until
    // the upload ends. The next try after a lost connection removes that file.
    files.forEach((file) => queue.push({
      file,
      name: file.name,
      way,
      replace: false,
      leftover: null,
      state: 'waiting',
      id: 0,
      flying: 0,
      ready: false,
      sending: Promise.resolve(),
      row: null,
    }));
    tally.files += files.length;
    startUploads();
  };

  // Ends a job early; `why` stays with one that ends for a reason the user
  // did not choose.
  const stopJob = (job, why = '') => {
    if (job.state !== 'going') return;
    Object.assign(job, { state: 'stopping', ready: false, why });
    stop(job.id);
    redraw(job);
  };
  const stopAll = () => {
    const waiting = [...queue.splice(0), ...asked.splice(0)];
    waiting.forEach(drop);
    [...uploading, ...deleting.values()].forEach((job) => stopJob(job));
    showWork();
  };
  named('work-end').addEventListener('click', () => {
    if (openUploads() + deleting.size > 0) stopAll();
    else closeWork();
  });
  jobList.addEventListener('click', (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    const job = jobOf.get(button.closest('li'));
    if (job.state !== 'failed') {
      stopJob(job);
    } else if (button.dataset.part === 'again') {
      wait(job);
      startUploads();
    } else {
      drop(job);
    }
  });

  const remove = (item, where) => {
    const place = path([...where, item]);
    const job = { name: item.name, state: 'going', gone: 0, row: null };
    const soon = setTimeout(() => {
      jobs.add(job);
      redraw(job);
      showWork();
    }, SOON);
    const over = (then) => {
      clearTimeout(soon);
      deleting.delete(place);
      then();
      changed(where);
    };
    deleting.set(place, job);
    job.id = begin({ delete: { item: place } }, {
      gone: (message) => {
        job.gone = message.count;
        redraw(job);
      },
      done: () => over(() => drop(job)),
      stopped: () => over(() => drop(job)),
      problem: ({ message }) => over(() => fail(job, message)),
      lost: () => over(() => drop(job)),
    });
    render(true);
  };

  // The dialogs. Each is about the item, in the folder at the end of the way,
  // that it was opened for.
  const newDialog = named('new-dialog');
  const renameDialog = named('rename-dialog');
  const deleteDialog = named('delete-dialog');
  const replaceDialog = named('replace-dialog');
  const dialogs = [newDialog, renameDialog, deleteDialog, replaceDialog];
  const closeDialogs = () => dialogs.forEach((dialog) => dialog.close());
  let target = { item: null, way: [] };

  // Has the dialog's form make the change that `what` returns for the name
  // typed in it, and closes the dialog once the host has made it.
  const nameForm = (dialog, what) => {
    const form = dialog.querySelector('form');
    const problem = dialog.querySelector('[role="alert"]');
    const button = dialog.querySelector('[type="submit"]');
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (button.disabled) return;
      const opened = target;
      const name = form.elements.name.value.trim();
      if (opened.item && name === opened.item.name) {
        dialog.close();
        return;
      }
      button.disabled = true;
      problem.hidden = true;
      const why = await change(what(name));
      button.disabled = false;
      changed(opened.way);
      if (target !== opened) return;
      problem.textContent = why;
      problem.hidden = why === '';
      if (why === '') dialog.close();
    });
  };
  const openNameDialog = (dialog, name) => {
    const input = dialog.querySelector('input');
    dialog.querySelector('[role="alert"]').hidden = true;
    input.value = name;
    dialog.showModal();
    const ending = name.lastIndexOf('.');
    const whole = ending <= 0 || !target.item || target.item.kind === 'folder';
    input.setSelectionRange(0, whole ? name.length : ending);
  };
  nameForm(newDialog, (name) => ({ make_folder: { folder: path(target.way), name } }));
  nameForm(renameDialog, (name) => ({ rename: { item: path([...target.way, target.item]), name } }));
  named('new').addEventListener('click', () => {
    target = { item: null, way };
    openNameDialog(newDialog, '');
  });
  deleteDialog.querySelector('form').addEventListener('submit', (event) => {
    event.preventDefault();
    deleteDialog.close();
    remove(target.item, target.way);
  });
  rows.addEventListener('click', (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    const item = itemOf.get(button.closest('tr'));
    const name = shownName(item.name);
    target = { item, way };
    if (button.dataset.part === 'enter') {
      visit([...way, { name: item.name, key: item.key }]);
    } else if (button.dataset.part === 'rename') {
      named('rename-title').textContent = `Rename ${name}`;
      openNameDialog(renameDialog, item.name);
    } else {
      const folder = item.kind === 'folder' && !item.link;
      named('delete-title').textContent = `Delete ${name}?`;
      named('delete-folder').hidden = !folder;
      named('delete-file').hidden = folder || item.read_only;
      named('delete-read-only').hidden = !item.read_only;
      deleteDialog.showModal();
    }
  });

  // Asks what happens to the next file whose name is taken, once no other
  // dialog is open.
  const askNext = () => {
    if (!connected || asked.length === 0 || document.querySelector('dialog[open]')) return;
    named('replace-title').textContent = `Replace ${shownName(asked[0].name)}?`;
    replaceDialog.querySelector('form').reset();
    named('replace-all').hidden = openUploads() === 1;
    replaceDialog.showModal();
  };
  const answer = (replace) => {
    const all = replaceDialog.querySelector('[name="all"]').checked;
    replaceDialog.close();
    if (all) forAll = replace;
    asked.splice(0, all ? asked.length : 1).forEach((job) => decide(job, replace));
    startUploads();
  };
  replaceDialog.querySelector('form').addEventListener('submit', (event) => {
    event.preventDefault();
    answer(true);
  });
  named('replace-skip').addEventListener('click', () => answer(false));
  replaceDialog.addEventListener('cancel', (event) => {
    event.preventDefault();
    answer(false);
  });
  document.querySelectorAll('dialog').forEach((dialog) => {
    dialog.addEventListener('close', askNext);
  });

  const mayUpload = () => connected && !rules.read_only;
  const chosen = named('chosen');
  named('upload').addEventListener('click', () => chosen.click());
  chosen.addEventListener('change', () => {
    if (mayUpload()) addFiles([...chosen.files]);
    chosen.value = '';
  });

  // Files dragged anywhere onto the page are uploaded to the folder it shows,
  // and never opened in place of the page. The sign-in's key file field takes
  // a file dragged onto it itself.
  const draggedFiles = (event) => event.dataTransfer
    && event.dataTransfer.types.includes('Files')
    && !(event.target instanceof Element && event.target.closest('input[type="file"]'));
  const mayDrop = () => mayUpload() && !document.querySelector('dialog[open]');
  document.addEventListener('dragover', (event) => {
    if (!draggedFiles(event)) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = mayDrop() ? 'copy' : 'none';
    named('card').classList.toggle('files-drop', mayDrop());
  });
  document.addEventListener('dragleave', (event) => {
    if (!event.relatedTarget) named('card').classList.remove('files-drop');
  });
  document.addEventListener('drop', (event) => {
    if (!draggedFiles(event)) return;
    event.preventDefault();
    named('card').classList.remove('files-drop');
    if (!mayDrop()) return;
    const files = [];
    let folders = 0;
    [...event.dataTransfer.items].forEach((item) => {
      const entry = item.webkitGetAsEntry();
      if (entry && entry.isDirectory) folders += 1;
      else if (item.kind === 'file') files.push(item.getAsFile());
    });
    if (folders > 0) {
      tellProblem('Folders cannot be uploaded. Create the folder here, then upload its files.');
    }
    if (files.length > 0) addFiles(files);
  });

  const takeRules = (now) => {
    rules = now;
    named('read-only').hidden = !now.read_only;
    named('new').hidden = now.read_only;
    named('upload').hidden = now.read_only;
    const limit = now.upload_limit / MEGABYTE;
    const most = limit % 1024 === 0 ? `${limit / 1024} GB` : `${limit} MB`;
    named('limit').textContent = now.read_only || limit === 0 ? '' : `Largest upload: ${most}`;
  };

  window.addEventListener('beforeunload', (event) => {
    if (openUploads() > 0) event.preventDefault();
  });

  const session = window.hostSession(box.dataset.socket, {
    connected: (message) => {
      link = message;
      connected = true;
      box.hidden = false;
      tellProblem('');
      takeRules(message.rules);
      showPath();
      const shown = () => {
        showPath();
        showItems(false);
      };
      list(way, shown, (problem) => {
        tellProblem(problem);
        if (way.length > 0) list([], shown, tellProblem);
      });
      startUploads();
      askNext();
    },
    message: (message) => {
      if (message.type === 'rules') {
        takeRules(message.rules);
        render(true);
        return;
      }
      if (message.type === 'notice') {
        tellProblem(message.message);
        return;
      }
      const on = work.get(message.id);
      if (!on) return;
      if (['done', 'stopped', 'exists', 'problem'].includes(message.type)) work.delete(message.id);
      if (on[message.type]) on[message.type](message);
    },
    ended: (message) => {
      connected = false;
      box.hidden = true;
      closeDialogs();
      const cut = [...work.values()];
      work.clear();
      cut.forEach((on) => on.lost());
      forgetItems();
      tellProblem(message);
      showWork();
    },
  });
  ['pointerdown', 'pointermove', 'wheel', 'keydown'].forEach((type) => {
    document.addEventListener(type, session.used, { capture: true, passive: true });
  });
  setOrder('name', false);
})();
