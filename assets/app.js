(function () {
  'use strict';

  var root = document.documentElement;
  var KEY = 'ocpanel-theme';
  var SUN = 'M120,40V16a8,8,0,0,1,16,0V40a8,8,0,0,1-16,0Zm72,88a64,64,0,1,1-64-64A64.07,64.07,0,0,1,192,128Zm-16,0a48,48,0,1,0-48,48A48.05,48.05,0,0,0,176,128ZM58.34,69.66A8,8,0,0,0,69.66,58.34l-16-16A8,8,0,0,0,42.34,53.66Zm0,116.68-16,16a8,8,0,0,0,11.32,11.32l16-16a8,8,0,0,0-11.32-11.32ZM192,72a8,8,0,0,0,5.66-2.34l16-16a8,8,0,0,0-11.32-11.32l-16,16A8,8,0,0,0,192,72Zm5.66,114.34a8,8,0,0,0-11.32,11.32l16,16a8,8,0,0,0,11.32-11.32ZM48,128a8,8,0,0,0-8-8H16a8,8,0,0,0,0,16H40A8,8,0,0,0,48,128Zm80,80a8,8,0,0,0-8,8v24a8,8,0,0,0,16,0V216A8,8,0,0,0,128,208Zm112-88H216a8,8,0,0,0,0,16h24a8,8,0,0,0,0-16Z';
  var SVG = 'http://www.w3.org/2000/svg';
  var MOON = 'M233.54,142.23a8,8,0,0,0-8-2,88.08,88.08,0,0,1-109.8-109.8,8,8,0,0,0-10-10,104.84,104.84,0,0,0-52.91,37A104,104,0,0,0,136,224a103.09,103.09,0,0,0,62.52-20.88,104.84,104.84,0,0,0,37-52.91A8,8,0,0,0,233.54,142.23ZM188.9,190.34A88,88,0,0,1,65.66,67.11a89,89,0,0,1,31.4-26A106,106,0,0,0,96,56,104.11,104.11,0,0,0,200,160a106,106,0,0,0,14.92-1.06A89,89,0,0,1,188.9,190.34Z';

  // What the parts of this script tell each other: that a page's content was
  // brought up to date in place, and that the page is about to load again,
  // which a part with changes not yet saved can stop.
  var REFRESHED = 'ocpanel:refreshed';
  var LEAVES = 'ocpanel:leaves';

  // What this browser keeps in its storage, 'localStorage' for good and
  // 'sessionStorage' for the tab. A browser can refuse storage, as in a
  // private window; a choice then lasts for the page only.
  function kept(storage, key) {
    try {
      return window[storage].getItem(key);
    } catch (error) {
      return null;
    }
  }

  function keep(storage, key, value) {
    try {
      window[storage].setItem(key, value);
    } catch (error) {
      return;
    }
  }

  function effective() {
    var theme = root.getAttribute('data-theme');
    if (theme === 'dark' || theme === 'light') {
      return theme;
    }
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  var chosen = kept('localStorage', KEY);
  if (chosen === 'dark' || chosen === 'light') {
    root.setAttribute('data-theme', chosen);
  }

  // The sidebar as a rail of icons, each browser's own choice, kept as the
  // theme is and applied before the page draws.
  var SIDEBAR = 'ocpanel-sidebar';
  if (kept('localStorage', SIDEBAR) === 'rail') {
    root.setAttribute('data-sidebar', 'rail');
  }

  function describe(button) {
    var dark = effective() === 'dark';
    var text = dark ? 'Switch to the light theme' : 'Switch to the dark theme';
    button.setAttribute('aria-label', text);
    button.setAttribute('data-tip', text);
    var path = button.querySelector('path');
    if (path) {
      path.setAttribute('d', dark ? SUN : MOON);
    }
  }

  // A dialog the page shows as it opens, such as one for a certificate to
  // trust before a web app is saved, opens as a modal on load.
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('dialog[data-open-on-load]').forEach(function (dialog) {
      dialog.showModal();
    });
  });

  // A form a page only passes on, such as the one that opens a web app at
  // its own host name, is sent as soon as the page is there.
  document.addEventListener('DOMContentLoaded', function () {
    var form = document.querySelector('form[data-submit-on-load]');
    if (form) { form.submit(); }
  });

  // An identity provider's dialog shows the fields its kind of provider, its
  // source of groups and where it signs people in use. A new kind picks the
  // groups source it most often has: Microsoft Graph for Entra ID, the Admin
  // SDK for Google, a claim for the others.
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('form[data-provider-form]').forEach(function (form) {
      var preset = form.querySelector('[data-provider-preset]');
      var groups = form.querySelector('[data-provider-groups]');
      var applies = form.querySelector('[data-provider-applies]');
      if (!preset || !groups) { return; }
      var show = function () {
        form.querySelectorAll('[data-groups-field]').forEach(function (field) {
          field.hidden = field.getAttribute('data-groups-field') !== groups.value;
        });
        form.querySelectorAll('[data-preset-field]').forEach(function (field) {
          field.hidden = field.getAttribute('data-preset-field') !== preset.value;
        });
        var where = applies ? applies.value : 'panel';
        form.querySelectorAll('[data-applies-field]').forEach(function (field) {
          field.hidden = where !== 'both' && where !== field.getAttribute('data-applies-field');
        });
      };
      preset.addEventListener('change', function () {
        var usual = { entra: 'microsoft_graph', google: 'google_admin' };
        groups.value = usual[preset.value] || 'claim';
        show();
      });
      groups.addEventListener('change', show);
      if (applies) { applies.addEventListener('change', show); }
      show();
    });
  });

  // An LDAP directory's dialog shows the fields its way of checking
  // passwords, its source of groups and where it signs people in use. A
  // groups field lists, space-separated, every source that uses it.
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('form[data-directory-form]').forEach(function (form) {
      var bind = form.querySelector('[data-directory-bind]');
      var groups = form.querySelector('[data-directory-groups]');
      var applies = form.querySelector('[data-directory-applies]');
      if (!bind || !groups) { return; }
      var show = function () {
        form.querySelectorAll('[data-bind-field]').forEach(function (field) {
          field.hidden = field.getAttribute('data-bind-field') !== bind.value;
        });
        form.querySelectorAll('[data-ldap-groups-field]').forEach(function (field) {
          field.hidden = field.getAttribute('data-ldap-groups-field').split(' ').indexOf(groups.value) < 0;
        });
        var where = applies ? applies.value : 'panel';
        form.querySelectorAll('[data-applies-field]').forEach(function (field) {
          field.hidden = where !== 'both' && where !== field.getAttribute('data-applies-field');
        });
      };
      bind.addEventListener('change', show);
      groups.addEventListener('change', show);
      if (applies) { applies.addEventListener('change', show); }
      show();
    });
  });

  // The Alerts page's dialog for a new channel shows the fields of the kind
  // chosen. The other kinds' fields are disabled, so they are neither checked
  // nor sent, and a field marked data-required is required while it shows.
  // Each audit log area's summary counts the actions ticked in it.
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('form[data-channel-form]').forEach(function (form) {
      var kind = form.querySelector('[data-channel-kind]');
      if (!kind) { return; }
      var show = function () {
        form.querySelectorAll('[data-kind-field]').forEach(function (field) {
          var off = field.getAttribute('data-kind-field') !== kind.value;
          field.hidden = off;
          field.querySelectorAll('input, select, textarea').forEach(function (input) {
            input.disabled = off;
            input.required = !off && input.hasAttribute('data-required');
          });
        });
      };
      kind.addEventListener('change', show);
      show();
    });
    document.querySelectorAll('details.event-area').forEach(function (area) {
      var count = area.querySelector('summary .cell-sub');
      var boxes = area.querySelectorAll('input[type="checkbox"]');
      if (!count) { return; }
      area.addEventListener('change', function () {
        var ticked = 0;
        boxes.forEach(function (box) { if (box.checked) { ticked += 1; } });
        count.textContent = ticked + ' of ' + boxes.length;
      });
    });
  });

  // The button on the sidebar's edge collapses it to the rail and expands it
  // again. It needs script, so it shows only with it. The rail slides out
  // while the pointer or keyboard focus is in it, until Escape. The pointer
  // on the button alone does not slide it out: the button moves with the
  // edge, and would leave the pointer before a click.
  document.addEventListener('DOMContentLoaded', function () {
    var toggle = document.querySelector('[data-sidebar-toggle]');
    if (!toggle) {
      return;
    }
    var sidebar = toggle.closest('.sidebar');
    var slide = function (out) { sidebar.toggleAttribute('data-out', out); };
    var labelToggle = function () {
      var rail = root.getAttribute('data-sidebar') === 'rail';
      var text = rail ? 'Expand the menu' : 'Collapse the menu';
      toggle.setAttribute('aria-label', text);
      toggle.setAttribute('data-tip', text);
    };
    toggle.hidden = false;
    labelToggle();
    toggle.addEventListener('click', function () {
      if (root.getAttribute('data-sidebar') === 'rail') {
        root.removeAttribute('data-sidebar');
        keep('localStorage', SIDEBAR, 'full');
      } else {
        root.setAttribute('data-sidebar', 'rail');
        keep('localStorage', SIDEBAR, 'rail');
      }
      slide(false);
      labelToggle();
    });
    sidebar.addEventListener('pointerover', function (event) {
      if (!toggle.contains(event.target)) { slide(true); }
    });
    sidebar.addEventListener('pointerleave', function () {
      if (!sidebar.querySelector(':focus-visible')) { slide(false); }
    });
    sidebar.addEventListener('focusin', function (event) {
      if (focusVisible(event.target)) { slide(true); }
    });
    sidebar.addEventListener('focusout', function (event) {
      if (!sidebar.contains(event.relatedTarget) && !sidebar.matches(':hover')) { slide(false); }
    });
    sidebar.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') { slide(false); }
    });
  });

  // The portal's account menu is open in the header on wide screens and
  // folds behind its button at phone widths.
  document.addEventListener('DOMContentLoaded', function () {
    var phone = window.matchMedia('(max-width: 839px)');
    var fold = function () {
      document.querySelectorAll('.portal-menu').forEach(function (menu) {
        menu.open = !phone.matches;
      });
    };
    fold();
    phone.addEventListener('change', fold);
  });

  document.addEventListener('DOMContentLoaded', function () {
    var button = document.getElementById('theme-toggle');
    if (!button) {
      return;
    }
    describe(button);
    button.addEventListener('click', function () {
      var next = effective() === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      keep('localStorage', KEY, next);
      describe(button);
      if (tooltip.owner() === button) { tooltip.show(button, false); }
    });
  });

  // Icon buttons keep their words in data-tip, shown in the panel's own
  // tooltip: after HOVER_MS of hovering, at once on keyboard focus, after
  // PRESS_MS of a still finger on a touch screen, and on right-click, except
  // on a link, whose right-click keeps the browser's menu. Words that a
  // press or a right-click brings up stay until the next touch, a scroll or
  // Escape, and the press itself does not act. The words take the first
  // place where they cover no other control, trying above, below, left and
  // right of the icon and then of the row of icons it is in, else the
  // place that covers least, and they never take a touch.
  var HOVER_MS = 400;
  var PRESS_MS = 500;
  var PRESS_SLOP = 10;
  var CONTROLS = 'a[href],button,input,select,textarea,summary,[tabindex]';
  var GROUPS = '.row-actions,.act-row,.card-f,.kit-actions,.copy-row,.settings-actions,.pager,.seg-tabs';
  var tooltip = {
    show: function () { return; },
    hide: function () { return; },
    owner: function () { return null; }
  };

  function focusVisible(element) {
    try {
      return element.matches(':focus-visible');
    } catch (error) {
      return true;
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    var tip = document.createElement('div');
    tip.className = 'tip';
    tip.setAttribute('aria-hidden', 'true');
    var layered = typeof tip.showPopover === 'function';
    if (layered) {
      tip.setAttribute('popover', 'manual');
    } else {
      tip.hidden = true;
    }
    document.body.appendChild(tip);
    var owner = null;
    var pinned = false;
    var waiting = 0;
    var press = null;
    var swallow = null;

    function overlap(box, rect) {
      var wide = Math.min(box.right, rect.right) - Math.max(box.left, rect.left);
      var tall = Math.min(box.bottom, rect.bottom) - Math.max(box.top, rect.top);
      return wide > 0 && tall > 0 ? wide * tall : 0;
    }

    function place(target) {
      var at = target.getBoundingClientRect();
      var width = tip.offsetWidth;
      var height = tip.offsetHeight;
      var gap = 8;
      var edge = 8;
      var scope = target.closest('dialog[open]') || document;
      var others = [at];
      scope.querySelectorAll(CONTROLS).forEach(function (control) {
        if (control === target || target.contains(control) || control.contains(target)) { return; }
        var rect = control.getBoundingClientRect();
        if (rect.width && rect.height) { others.push(rect); }
      });
      var spots = [
        [at.left + (at.width - width) / 2, at.top - gap - height],
        [at.left + (at.width - width) / 2, at.bottom + gap],
        [at.left - gap - width, at.top + (at.height - height) / 2],
        [at.right + gap, at.top + (at.height - height) / 2]
      ];
      // In a row of icons, such as a table row's actions, every side of
      // the icon meets another control, so the sides of the whole row are
      // tried too.
      var group = target.closest(GROUPS);
      if (group) {
        var row = group.getBoundingClientRect();
        spots.push(
          [row.left - gap - width, at.top + (at.height - height) / 2],
          [row.right + gap, at.top + (at.height - height) / 2],
          [at.left + (at.width - width) / 2, row.top - gap - height],
          [at.left + (at.width - width) / 2, row.bottom + gap]
        );
      }
      var best = null;
      spots.forEach(function (spot) {
        var left = Math.max(edge, Math.min(spot[0], root.clientWidth - edge - width));
        var top = Math.max(edge, Math.min(spot[1], root.clientHeight - edge - height));
        var box = { left: left, top: top, right: left + width, bottom: top + height };
        var cost = 0;
        others.forEach(function (rect) { cost += overlap(box, rect); });
        if (best === null || cost < best.cost) { best = { left: left, top: top, cost: cost }; }
      });
      tip.style.left = Math.round(best.left) + 'px';
      tip.style.top = Math.round(best.top) + 'px';
    }

    function show(target, keep) {
      var words = target.getAttribute('data-tip');
      if (!words) { return; }
      window.clearTimeout(waiting);
      owner = target;
      pinned = keep;
      tip.textContent = words;
      if (layered) {
        if (!tip.matches(':popover-open')) { tip.showPopover(); }
      } else {
        (target.closest('dialog[open]') || document.body).appendChild(tip);
        tip.hidden = false;
      }
      place(target);
    }

    function hide() {
      window.clearTimeout(waiting);
      owner = null;
      pinned = false;
      if (layered) {
        if (tip.matches(':popover-open')) { tip.hidePopover(); }
      } else {
        tip.hidden = true;
      }
    }

    function tipped(event) {
      var element = event.target;
      return element && element.closest ? element.closest('[data-tip]') : null;
    }

    function release() {
      if (press) {
        window.clearTimeout(press.timer);
        press = null;
      }
    }

    document.addEventListener('pointerover', function (event) {
      if (event.pointerType === 'touch') { return; }
      var target = tipped(event);
      if (!target || target === owner) { return; }
      window.clearTimeout(waiting);
      waiting = window.setTimeout(function () { show(target, false); }, HOVER_MS);
    });
    document.addEventListener('pointerout', function (event) {
      var target = tipped(event);
      if (!target || target.contains(event.relatedTarget)) { return; }
      window.clearTimeout(waiting);
      if (target === owner && !pinned) { hide(); }
    });
    document.addEventListener('focusin', function (event) {
      var target = tipped(event);
      if (target && target === event.target && focusVisible(target)) { show(target, false); }
    });
    document.addEventListener('focusout', function (event) {
      var target = tipped(event);
      if (target && target === owner && !pinned) { hide(); }
    });
    document.addEventListener('pointerdown', function (event) {
      swallow = null;
      window.clearTimeout(waiting);
      if (owner) { hide(); }
      if (event.pointerType !== 'touch') { return; }
      var target = tipped(event);
      if (!target) { return; }
      press = { x: event.clientX, y: event.clientY, timer: 0 };
      press.timer = window.setTimeout(function () {
        swallow = target;
        show(target, true);
      }, PRESS_MS);
    }, true);
    document.addEventListener('pointermove', function (event) {
      if (press && Math.hypot(event.clientX - press.x, event.clientY - press.y) > PRESS_SLOP) { release(); }
    }, true);
    document.addEventListener('pointerup', release, true);
    document.addEventListener('pointercancel', release, true);
    // A press that brought up words does not also press the button.
    document.addEventListener('click', function (event) {
      var target = swallow;
      swallow = null;
      if (target && target.contains(event.target)) {
        event.preventDefault();
        event.stopPropagation();
      }
    }, true);
    document.addEventListener('contextmenu', function (event) {
      var target = tipped(event);
      if (!target) { return; }
      if (press !== null || event.pointerType === 'touch') {
        event.preventDefault();
        return;
      }
      if (target.closest('a[href]')) { return; }
      event.preventDefault();
      show(target, true);
    });
    document.addEventListener('keydown', function (event) {
      swallow = null;
      if (event.key === 'Escape' && owner) { hide(); }
    }, true);
    window.addEventListener('scroll', function () { if (owner) { hide(); } }, true);
    window.addEventListener('resize', function () { if (owner) { hide(); } });
    tooltip.show = show;
    tooltip.hide = hide;
    tooltip.owner = function () { return owner; };
  });

  // The dashboard's charts: the history from /api/history drawn as SVG with
  // attributes and classes only, then extended at every refresh.
  var MEGABIT = 125000;
  var CHARTS = {
    sessions: {
      integer: true,
      series: [{ name: 'Connected', key: 'sessions', css: 's1', scale: 1 }],
      format: function (value) { return String(Math.round(value)); },
      words: function (value) {
        var count = Math.round(value);
        return count + (count === 1 ? ' session' : ' sessions');
      }
    },
    throughput: {
      integer: false,
      series: [
        { name: 'To clients', key: 'to_clients', css: 's1', scale: 1 / MEGABIT },
        { name: 'From clients', key: 'from_clients', css: 's2', scale: 1 / MEGABIT }
      ],
      format: function (value) { return value.toFixed(value < 10 ? 1 : 0); },
      words: function (value) {
        return value.toFixed(value < 10 ? 1 : 0) + ' Mbps';
      }
    }
  };
  var history = null;
  var limit = 0;

  function node(name, attributes, parent) {
    var created = document.createElementNS(SVG, name);
    Object.keys(attributes).forEach(function (key) {
      created.setAttribute(key, attributes[key]);
    });
    parent.appendChild(created);
    return created;
  }

  function clockText(seconds) {
    var date = new Date(seconds * 1000);
    return String(date.getHours()).padStart(2, '0') + ':' +
      String(date.getMinutes()).padStart(2, '0');
  }

  function niceStep(max, integer) {
    var raw = max / 4;
    var power = Math.pow(10, Math.floor(Math.log10(raw)));
    var step = [1, 2, 5, 10].map(function (m) { return m * power; })
      .filter(function (s) { return s >= raw; })[0];
    return integer ? Math.max(1, Math.ceil(step)) : step;
  }

  function seriesValues(spec) {
    return spec.series.map(function (series) {
      return history[series.key].map(function (value) {
        return value === null ? null : value * series.scale;
      });
    });
  }

  // Fills a chart's row of figures: each series now, and the first series'
  // busiest sample with its time; until there is a sample, the status line
  // shows that the history is still filling in.
  function figures(card, spec, values) {
    var status = card.querySelector('[data-summary]');
    var row = card.querySelector('[data-figures]');
    var last = history.time.length - 1;
    var main = values[0];
    var busiest = -1;
    main.forEach(function (value, index) {
      if (value !== null && (busiest < 0 || value > main[busiest])) { busiest = index; }
    });
    if (busiest < 0 || main[last] === null) {
      status.textContent = 'The history fills in as the server is sampled.';
      status.hidden = false;
      row.hidden = true;
      return;
    }
    values.forEach(function (list, at) {
      var now = row.querySelector('[data-now="' + at + '"]');
      if (now) { now.textContent = list[last] === null ? 'No rate yet' : spec.format(list[last]); }
    });
    row.querySelector('[data-busiest]').textContent = spec.format(main[busiest]);
    row.querySelector('[data-busiest-at]').textContent = 'at ' + clockText(history.time[busiest]);
    status.hidden = true;
    row.hidden = false;
  }

  function draw(card) {
    var spec = CHARTS[card.getAttribute('data-chart')];
    var plot = card.querySelector('[data-plot]');
    var count = history.time.length;
    var values = seriesValues(spec);
    figures(card, spec, values);
    plot.textContent = '';
    if (count < 2) { return; }
    var width = Math.max(plot.clientWidth, 260);
    var height = 220;
    var left = 44;
    var right = 64;
    var top = 14;
    var bottom = 26;
    var max = 0;
    values.forEach(function (list) {
      list.forEach(function (value) { if (value !== null && value > max) { max = value; } });
    });
    var step = niceStep(max || 1, spec.integer);
    var ceiling = Math.max(step, Math.ceil((max || 1) / step) * step);
    var first = history.time[0];
    var span = Math.max(history.time[count - 1] - first, 1);
    var at = function (time) { return left + (time - first) / span * (width - left - right); };
    // One point per 3 pixels, each the average of its samples, so a day of
    // samples reads as a line rather than a band.
    var buckets = Math.max(2, Math.min(count, Math.floor((width - left - right) / 3)));
    var points = [];
    for (var b = 0; b < buckets; b++) {
      var from = Math.floor(b * count / buckets);
      var to = Math.max(from + 1, Math.floor((b + 1) * count / buckets));
      points.push({
        first: from,
        last: to - 1,
        values: values.map(function (list) {
          var sum = 0;
          var seen = 0;
          for (var k = from; k < to; k++) {
            if (list[k] !== null) { sum += list[k]; seen += 1; }
          }
          return seen ? sum / seen : null;
        })
      });
    }
    var x = function (point) { return at((history.time[point.first] + history.time[point.last]) / 2); };
    var y = function (value) { return top + (1 - value / ceiling) * (height - top - bottom); };
    var svg = node('svg', { viewBox: '0 0 ' + width + ' ' + height, width: width, height: height, class: 'chart-svg', 'aria-hidden': 'true' }, plot);
    // Every tick shows the decimals its step needs, so 0 and 10 read alike.
    var decimals = Math.max(0, -Math.floor(Math.log10(step)));
    for (var tick = 0; tick <= ceiling + step / 2; tick += step) {
      node('line', { x1: left, x2: width - right, y1: y(tick), y2: y(tick), class: 'chart-grid' }, svg);
      node('text', { x: left - 8, y: y(tick) + 4, 'text-anchor': 'end', class: 'chart-axis' }, svg)
        .textContent = tick.toFixed(decimals);
    }
    [0, 0.25, 0.5, 0.75, 1].forEach(function (share, at) {
      var time = first + span * share;
      node('text', { x: left + share * (width - left - right), y: height - 6, 'text-anchor': at === 0 ? 'start' : (at === 4 ? 'end' : 'middle'), class: 'chart-axis' }, svg)
        .textContent = clockText(time);
    });
    var ends = [];
    values.forEach(function (list, which) {
      var path = '';
      var drawing = false;
      points.forEach(function (point) {
        var value = point.values[which];
        if (value === null) { drawing = false; return; }
        path += (drawing ? 'L' : 'M') + x(point).toFixed(1) + ',' + y(value).toFixed(1);
        drawing = true;
      });
      node('path', { d: path, class: 'chart-line ' + spec.series[which].css }, svg);
      var tail = points[points.length - 1].values[which];
      if (tail !== null && list[count - 1] !== null) {
        ends.push({ y: y(tail) + 4, text: spec.format(list[count - 1]) });
      }
    });
    ends.sort(function (a, b) { return a.y - b.y; });
    ends.forEach(function (end, at) {
      if (at > 0 && end.y - ends[at - 1].y < 14) { end.y = ends[at - 1].y + 14; }
      node('text', { x: width - right + 8, y: end.y, class: 'chart-end' }, svg).textContent = end.text;
    });
    var cross = node('g', { class: 'chart-cross', visibility: 'hidden' }, svg);
    var rule = node('line', { y1: top, y2: height - bottom, class: 'chart-rule' }, cross);
    var dots = spec.series.map(function (series) {
      return node('circle', { r: 4, class: 'chart-dot ' + series.css }, cross);
    });
    var tip = node('g', { class: 'chart-tip' }, cross);
    var box = node('rect', { rx: 6, height: 20 + 16 * spec.series.length, class: 'chart-tip-box' }, tip);
    var lines = [node('text', { x: 10, y: 18, class: 'chart-tip-time' }, tip)].concat(spec.series.map(function (series, at) {
      node('line', { x1: 10, x2: 22, y1: 32 + 16 * at, y2: 32 + 16 * at, class: 'chart-key ' + series.css }, tip);
      return node('text', { x: 28, y: 36 + 16 * at, class: 'chart-tip-text' }, tip);
    }));
    var live = card.querySelector('[data-live]');
    var shown = points.length - 1;
    function when(point) {
      var start = clockText(history.time[point.first]);
      var end = clockText(history.time[point.last]);
      return start === end ? start : start + ' to ' + end + ', on average';
    }
    function show(index, speak) {
      shown = Math.max(0, Math.min(points.length - 1, index));
      var point = points[shown];
      var spot = x(point);
      rule.setAttribute('x1', spot);
      rule.setAttribute('x2', spot);
      lines[0].textContent = when(point);
      spec.series.forEach(function (series, which) {
        var value = point.values[which];
        dots[which].setAttribute('visibility', value === null ? 'hidden' : 'visible');
        if (value !== null) {
          dots[which].setAttribute('cx', spot);
          dots[which].setAttribute('cy', y(value));
        }
        lines[which + 1].textContent = (value === null ? 'No rate yet' : spec.format(value)) + '  ' + series.name;
      });
      var widest = Math.max.apply(null, lines.map(function (line) { return line.getComputedTextLength(); }));
      box.setAttribute('width', widest + 38);
      var tipX = spot + 12 + widest + 38 > width - right ? spot - 12 - widest - 38 : spot + 12;
      tip.setAttribute('transform', 'translate(' + tipX + ',' + top + ')');
      cross.setAttribute('visibility', 'visible');
      if (speak) {
        live.textContent = when(point) + ': ' + spec.series.map(function (series, which) {
          var value = point.values[which];
          return (value === null ? 'no rate yet' : spec.words(value)) +
            (spec.series.length === 1 ? '' : ' ' + series.name.toLowerCase());
        }).join(', ');
      }
    }
    function nearest(clientX) {
      var bounds = svg.getBoundingClientRect();
      var share = (clientX - bounds.left - left) / (width - left - right);
      return Math.round(share * (points.length - 1));
    }
    svg.addEventListener('pointermove', function (event) { show(nearest(event.clientX), false); });
    svg.addEventListener('pointerleave', function () { cross.setAttribute('visibility', 'hidden'); });
    plot.onkeydown = function (event) {
      var moves = { ArrowLeft: shown - 1, ArrowRight: shown + 1, Home: 0, End: points.length - 1 };
      if (moves[event.key] === undefined) { return; }
      event.preventDefault();
      show(moves[event.key], true);
    };
    plot.onfocus = function () { show(shown, true); };
    plot.onblur = function () { cross.setAttribute('visibility', 'hidden'); };
    fillTable(card, spec, values);
  }

  function fillTable(card, spec, values) {
    var tableBox = card.querySelector('[data-table]');
    var every = Math.max(1, Math.round(900 / history.interval));
    var rows = ['<table class="t t-keep"><thead><tr><th scope="col">Time</th>'];
    spec.series.forEach(function (series) { rows.push('<th scope="col">' + series.name + '</th>'); });
    rows.push('</tr></thead><tbody>');
    for (var index = history.time.length - 1; index >= 0; index -= every) {
      rows.push('<tr><td>' + clockText(history.time[index]) + '</td>');
      values.forEach(function (list) {
        rows.push('<td>' + (list[index] === null ? 'No rate yet' : spec.format(list[index])) + '</td>');
      });
      rows.push('</tr>');
    }
    rows.push('</tbody></table>');
    tableBox.innerHTML = rows.join('');
  }

  function drawAll() {
    document.querySelectorAll('[data-chart]').forEach(draw);
  }

  function failed(text) {
    document.querySelectorAll('[data-chart] [data-summary]').forEach(function (summary) {
      summary.textContent = text;
      summary.hidden = false;
    });
  }

  function load(since) {
    var url = '/api/history' + (since ? '?since=' + since : '');
    return fetch(url, { credentials: 'same-origin', cache: 'no-store' }).then(function (response) {
      if (response.status === 401) { throw new Error('Sign in again to see the history.'); }
      if (!response.ok) { throw new Error('The history could not be loaded (' + response.status + ').'); }
      return response.json();
    });
  }

  function extend(fresh) {
    ['time', 'sessions', 'to_clients', 'from_clients'].forEach(function (key) {
      history[key] = history[key].concat(fresh[key]).slice(-limit);
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    var cards = document.querySelectorAll('[data-chart]');
    if (!cards.length) { return; }
    cards.forEach(function (card) {
      var toggle = card.querySelector('[data-toggle-table]');
      toggle.addEventListener('click', function () {
        var table = card.querySelector('[data-table]');
        var showing = table.hidden;
        table.hidden = !showing;
        card.querySelector('[data-plot]').hidden = showing;
        var words = showing ? 'Show the chart' : 'Show as a table';
        toggle.setAttribute('aria-label', words);
        toggle.setAttribute('data-tip', words);
        toggle.querySelector('path').setAttribute('d',
          toggle.getAttribute(showing ? 'data-chart-icon' : 'data-table-icon'));
        if (tooltip.owner() === toggle) { tooltip.show(toggle, false); }
      });
    });
    load(0).then(function (first) {
      history = first;
      limit = Math.max(first.time.length, Math.round(86400 / first.interval));
      drawAll();
      new ResizeObserver(drawAll).observe(cards[0]);
      document.addEventListener(REFRESHED, function () {
        var last = history.time.length ? history.time[history.time.length - 1] : 0;
        load(last).then(function (fresh) {
          if (fresh.time.length) { extend(fresh); drawAll(); }
        }).catch(function (error) { failed(error.message); });
      });
    }).catch(function (error) { failed(error.message); });
  });

  // The helper reads new events every 2 seconds, so a poll every 3 seconds
  // shows an event within 5 seconds of ocserv reporting it.
  var EVENT_POLL_MS = 3000;

  function two(number) {
    return String(number).padStart(2, '0');
  }

  // The time of day of `date`, to the second.
  function clockOf(date) {
    return two(date.getHours()) + ':' + two(date.getMinutes()) + ':' + two(date.getSeconds());
  }

  // Shows each time in the browser's time zone, with its date when it is on
  // another day than today or marked with "date".
  function localTimes(scope) {
    var today = new Date().toDateString();
    scope.querySelectorAll('time[data-local-time]').forEach(function (time) {
      var date = new Date(time.getAttribute('datetime'));
      if (isNaN(date.getTime())) { return; }
      var clock = clockOf(date);
      time.textContent = time.getAttribute('data-local-time') === 'date' || date.toDateString() !== today
        ? date.getFullYear() + '-' + two(date.getMonth() + 1) + '-' + two(date.getDate()) + ' ' + clock
        : clock;
      time.title = date.toLocaleString();
    });
  }

  // One part of an event row's details line, as event_row.html shows it.
  function rowPart(part) {
    if (part.kind === 'text') { return document.createTextNode(part.text); }
    var element = document.createElement('span');
    if (part.kind === 'place') {
      element.className = 'place';
      if (part.flag) {
        var flag = document.createElement('img');
        flag.className = 'flag';
        flag.src = part.flag;
        flag.alt = '';
        element.appendChild(flag);
      }
      element.appendChild(document.createTextNode(part.text));
    } else if (part.kind === 'score') {
      element.className = 'score score-' + part.level;
      var label = document.createElement('span');
      label.className = 'sr-only';
      label.textContent = 'Score ';
      element.appendChild(label);
      element.appendChild(document.createTextNode(part.text));
    } else {
      element.className = 'mono';
      element.textContent = part.text;
    }
    return element;
  }

  // The button that opens the Live events page's mute dialog for an
  // intrusion alert's signature, drawn with `icon`.
  function muteButton(mute, icon) {
    var actions = document.createElement('div');
    actions.className = 'ev-act';
    var button = document.createElement('button');
    button.className = 'btn btn-sm btn-icon';
    button.type = 'button';
    button.setAttribute('commandfor', 'mute-dialog');
    button.setAttribute('command', 'show-modal');
    button.dataset.muteSid = String(mute.sid);
    button.dataset.muteSignature = mute.signature;
    button.setAttribute('aria-label', 'Mute signature ' + mute.sid);
    button.dataset.tip = 'Mute';
    node('path', { d: icon }, node('svg', { 'class': 'ic', viewBox: '0 0 256 256', 'aria-hidden': 'true' }, button));
    actions.appendChild(button);
    return actions;
  }

  // An event row as the page draws it; `muteIcon` is set where the admin
  // may mute an intrusion alert's signature.
  function eventItem(row, muteIcon) {
    var item = document.createElement('li');
    item.className = 'ev';
    item.id = 'event:' + row.number;
    item.dataset.kind = row.kind;
    var icon = document.createElement('span');
    icon.className = 'ev-ic ' + row.tone;
    node('path', { d: row.icon }, node('svg', { 'class': 'ic-sm', viewBox: '0 0 256 256', 'aria-hidden': 'true' }, icon));
    item.appendChild(icon);
    var body = document.createElement('div');
    body.className = 'ev-body';
    var title = document.createElement('p');
    title.className = 'ev-t';
    var name = document.createElement('strong');
    if (row.name_mono) { name.className = 'mono'; }
    name.textContent = row.name;
    if (row.user_link) {
      var link = document.createElement('a');
      link.className = 'ev-name';
      link.href = row.user_link;
      link.appendChild(name);
      title.appendChild(link);
    } else {
      title.appendChild(name);
    }
    var state = document.createElement('span');
    state.className = 'pill ' + row.state.class;
    state.textContent = row.state.label;
    title.appendChild(document.createTextNode(' '));
    title.appendChild(state);
    if (row.muted) {
      var muted = document.createElement('span');
      muted.className = 'pill pill-mute';
      muted.textContent = 'Muted';
      title.appendChild(document.createTextNode(' '));
      title.appendChild(muted);
    }
    body.appendChild(title);
    if (row.parts.length) {
      var meta = document.createElement('p');
      meta.className = 'ev-m';
      row.parts.forEach(function (part, index) {
        if (index) { meta.appendChild(document.createTextNode(' · ')); }
        if (part.label) { meta.appendChild(document.createTextNode(part.label + ' ')); }
        meta.appendChild(rowPart(part));
      });
      body.appendChild(meta);
    }
    if (row.reasons && row.reasons.length) {
      var reasons = document.createElement('ul');
      reasons.className = 'reasons';
      row.reasons.forEach(function (reason) {
        var line = document.createElement('li');
        line.textContent = reason;
        reasons.appendChild(line);
      });
      body.appendChild(reasons);
    }
    if (muteIcon && row.mute && !row.muted) {
      body.appendChild(muteButton(row.mute, muteIcon));
    }
    item.appendChild(body);
    var time = document.createElement('time');
    time.className = 'ev-time';
    time.setAttribute('datetime', row.stamp);
    time.setAttribute('data-local-time', '');
    time.textContent = row.clock + ' UTC';
    item.appendChild(time);
    localTimes(item);
    return item;
  }

  // A mute button fills the Live events page's one mute dialog with its
  // signature before the dialog opens.
  document.addEventListener('click', function (event) {
    var button = event.target.closest ? event.target.closest('[data-mute-sid]') : null;
    var dialog = document.getElementById('mute-dialog');
    if (!button || !dialog) { return; }
    dialog.querySelector('[data-mute-sid-input]').value = button.dataset.muteSid;
    dialog.querySelector('[data-mute-title]').textContent = 'Mute signature ' + button.dataset.muteSid;
    dialog.querySelector('[data-mute-signature-text]').textContent = button.dataset.muteSignature;
  });

  document.addEventListener('DOMContentLoaded', function () {
    localTimes(document);
    var list = document.querySelector('[data-events]');
    if (!list) { return; }
    var after = Number(list.dataset.after) || 0;
    var most = Number(list.dataset.most);
    var muteIcon = list.dataset.muteIcon || '';
    var empty = document.querySelector('[data-events-empty]');
    var announce = document.querySelector('[data-events-announce]');
    var pill = document.querySelector('[data-events-live-pill]');
    var pager = document.querySelector('[data-events-pager]');
    var older = document.querySelector('[data-events-older]');
    var waiting = false;
    pill.hidden = false;

    // Takes the oldest rows off a list longer than the page shows. They are
    // the first the link to older events leads to.
    function trim() {
      if (list.children.length <= most) { return; }
      while (list.children.length > most) { list.removeChild(list.lastElementChild); }
      older.href = older.dataset.eventsOlder + list.lastElementChild.id.slice('event:'.length);
      pager.hidden = false;
    }

    var timer = window.setInterval(function () {
      if (waiting) { return; }
      waiting = true;
      fetch(list.dataset.events + after, { credentials: 'same-origin', cache: 'no-store' }).then(function (response) {
        if (response.status === 401) { throw new Error('Sign in again to see new events.'); }
        if (!response.ok) { throw new Error('New events could not be loaded (' + response.status + ').'); }
        return response.json();
      }).then(function (came) {
        waiting = false;
        after = came.last;
        came.rows.forEach(function (row) {
          list.insertBefore(eventItem(row, muteIcon), list.firstChild);
        });
        if (came.rows.length) {
          trim();
          empty.hidden = true;
          announce.textContent = came.rows.length === 1 ? '1 new event' : came.rows.length + ' new events';
        }
      }).catch(function (error) {
        window.clearInterval(timer);
        pill.className = 'pill pill-warn';
        pill.textContent = 'Not updating';
        pill.title = error.message;
        announce.textContent = error.message;
      });
    }, EVENT_POLL_MS);
  });

  // Notifications. The bell's popover lists the admin's notifications not
  // archived, and opening it marks them seen; a row's close button archives
  // it, and Archive all archives every row shown. Every EVENT_POLL_MS the
  // page requests newer ones and shows each as a toast at the bottom right
  // for TOAST_MS, kept while the pointer or keyboard focus is on it; past
  // TOASTS_SHOWN at once, one card counts the rest.
  var TOAST_MS = 8000;
  var TOASTS_SHOWN = 3;

  document.addEventListener('DOMContentLoaded', function () {
    var button = document.querySelector('[data-notify-button]');
    var pop = document.querySelector('[data-notify-pop]');
    var toasts = document.querySelector('[data-toasts]');
    if (!button || !pop || !toasts) { return; }
    var count = button.querySelector('[data-notify-count]');
    var list = pop.querySelector('[data-notify-list]');
    var empty = pop.querySelector('[data-notify-empty]');
    var problem = pop.querySelector('[data-notify-problem]');
    var clear = pop.querySelector('[data-notify-clear]');
    var csrf = pop.getAttribute('data-csrf');
    var closeIcon = pop.getAttribute('data-close-icon');
    var newest = Number(pop.getAttribute('data-newest')) || 0;

    function setUnread(unread) {
      count.textContent = String(unread);
      count.hidden = unread === 0;
      button.setAttribute('aria-label', unread ? 'Notifications, ' + unread + ' unread' : 'Notifications');
    }

    function report(message) {
      problem.textContent = message;
      problem.hidden = !message;
    }

    function load(after) {
      var query = after > 0 ? '?after=' + after : '';
      return fetch('/api/notifications' + query, { credentials: 'same-origin', cache: 'no-store' }).then(function (response) {
        if (response.status === 401) { throw new Error('Sign in again to see new notifications.'); }
        if (!response.ok) { throw new Error('Notifications could not be loaded (' + response.status + ').'); }
        return response.json();
      });
    }

    function send(path, fields) {
      var body = new URLSearchParams();
      body.append('csrf', csrf);
      fields.forEach(function (field) { body.append(field[0], field[1]); });
      return fetch(path, { method: 'POST', credentials: 'same-origin', body: body }).then(function (response) {
        if (!response.ok) { throw new Error('The change was not saved (' + response.status + ').'); }
      });
    }

    function svg(path) {
      var space = 'http://www.w3.org/2000/svg';
      var icon = document.createElementNS(space, 'svg');
      icon.setAttribute('class', 'ic');
      icon.setAttribute('viewBox', '0 0 256 256');
      icon.setAttribute('aria-hidden', 'true');
      var shape = document.createElementNS(space, 'path');
      shape.setAttribute('d', path);
      icon.appendChild(shape);
      return icon;
    }

    // A notification as notifications.html draws a row: its icon, title,
    // words, time and link, and a button labeled `label` that calls `close`.
    function card(row, tag, label, close) {
      var item = document.createElement(tag);
      item.className = 'notify-row' + (row.seen || row.archived ? '' : ' unseen');
      var mark = document.createElement('span');
      mark.className = 'notify-ic';
      mark.setAttribute('aria-hidden', 'true');
      mark.appendChild(svg(row.icon));
      var body = document.createElement('div');
      body.className = 'notify-body';
      var title = document.createElement('div');
      title.className = 'notify-title';
      title.textContent = row.title;
      var text = document.createElement('div');
      text.className = 'notify-text';
      text.textContent = row.text;
      var meta = document.createElement('div');
      meta.className = 'notify-meta';
      var time = document.createElement('time');
      time.setAttribute('datetime', row.iso);
      time.setAttribute('data-local-time', 'date');
      time.textContent = row.when + ' UTC';
      var link = document.createElement('a');
      link.href = row.href;
      link.textContent = row.link;
      meta.appendChild(time);
      meta.appendChild(link);
      body.appendChild(title);
      body.appendChild(text);
      body.appendChild(meta);
      var shut = document.createElement('button');
      shut.type = 'button';
      shut.className = 'btn btn-ghost btn-sm btn-icon';
      shut.setAttribute('aria-label', label);
      shut.setAttribute('data-tip', label);
      shut.appendChild(svg(closeIcon));
      shut.addEventListener('click', close);
      item.appendChild(mark);
      item.appendChild(body);
      item.appendChild(shut);
      localTimes(item);
      return item;
    }

    function settled() {
      empty.hidden = list.children.length > 0;
      clear.hidden = list.children.length === 0;
    }

    function archive(numbers) {
      return send('/notifications/archive', numbers.map(function (number) { return ['number', String(number)]; }));
    }

    function fill(rows) {
      list.replaceChildren();
      rows.filter(function (row) { return !row.archived; }).forEach(function (row) {
        var item = card(row, 'li', 'Archive', function () {
          archive([row.number]).then(function () {
            item.remove();
            settled();
            report('');
          }).catch(function (error) { report(error.message); });
        });
        item.setAttribute('data-number', String(row.number));
        list.appendChild(item);
      });
      settled();
    }

    // Fills the open popover and marks everything in it seen.
    function refresh() {
      return load(0).then(function (data) {
        fill(data.notifications);
        report('');
        var top = data.notifications.length ? data.notifications[0].number : 0;
        newest = Math.max(newest, top);
        if (data.unread === 0) { return; }
        return send('/notifications/seen', [['through', String(top)]]).then(function () { setUnread(0); });
      }).catch(function (error) { report(error.message); });
    }

    pop.addEventListener('toggle', function (event) {
      if (event.newState === 'open') { refresh(); }
    });

    clear.addEventListener('click', function () {
      var numbers = Array.prototype.map.call(list.children, function (item) {
        return Number(item.getAttribute('data-number'));
      });
      archive(numbers).then(function () {
        list.replaceChildren();
        settled();
        report('');
      }).catch(function (error) { report(error.message); });
    });

    var shown = [];
    var more = null;
    var unshown = 0;

    // Calls `done` TOAST_MS after the pointer and keyboard focus last left
    // `item`.
    function timed(item, done) {
      var timer = 0;
      function start() {
        window.clearTimeout(timer);
        timer = window.setTimeout(done, TOAST_MS);
      }
      function stop() { window.clearTimeout(timer); }
      item.addEventListener('pointerenter', stop);
      item.addEventListener('pointerleave', function () {
        if (!item.contains(document.activeElement)) { start(); }
      });
      item.addEventListener('focusin', stop);
      item.addEventListener('focusout', function (event) {
        if (!item.contains(event.relatedTarget) && !item.matches(':hover')) { start(); }
      });
      start();
    }

    function dropMore() {
      if (!more) { return; }
      more.remove();
      more = null;
      unshown = 0;
    }

    function countMore() {
      if (!more) {
        more = document.createElement('button');
        more.type = 'button';
        more.className = 'toast toast-more';
        more.addEventListener('click', function () {
          dropMore();
          pop.showPopover();
        });
        toasts.appendChild(more);
        timed(more, dropMore);
      }
      more.textContent = unshown === 1 ? '1 more notification' : unshown + ' more notifications';
    }

    function toast(row) {
      if (shown.length >= TOASTS_SHOWN) {
        unshown += 1;
        countMore();
        return;
      }
      var item = card(row, 'div', 'Close', function () { dismiss(); });
      function dismiss() {
        var at = shown.indexOf(item);
        if (at < 0) { return; }
        shown.splice(at, 1);
        item.remove();
      }
      item.classList.add('toast');
      toasts.insertBefore(item, more);
      shown.push(item);
      timed(item, dismiss);
    }

    var timer = window.setInterval(function () {
      load(newest).then(function (data) {
        setUnread(data.unread);
        if (!data.notifications.length) { return; }
        newest = Math.max(newest, data.notifications[0].number);
        var room = Math.max(TOASTS_SHOWN - shown.length, 0);
        var older = data.notifications.length - room;
        if (older > 0) {
          unshown += older;
          countMore();
        }
        data.notifications.slice(0, room).reverse().forEach(toast);
        if (pop.matches(':popover-open')) { refresh(); }
      }).catch(function (error) {
        report(error.message);
        if (/Sign in again/.test(error.message)) { window.clearInterval(timer); }
      });
    }, EVENT_POLL_MS);
  });

  // The refresh button in the top bar. A page whose content has
  // data-refreshes is brought up to date in place; every other page loads
  // again, at the place it was scrolled to. The former also refreshes itself,
  // as often as the menu beside the button has it, which each browser keeps
  // for each page; until someone chooses, data-refreshes has the seconds. The
  // automatic refresh waits while the tab is hidden and while someone uses the
  // page: with a dialog or a menu open, the pointer on a control or just
  // moved, a field in use or text selected.
  var EVERY = 'ocpanel-refresh:';
  var PLACE = 'ocpanel-place';
  var REST_MS = 1000;
  var TURN_MS = 500;
  var LOOK_MS = 500;

  // Whether a refresh keeps the element `one` for `other` of the new copy.
  function alike(one, other) {
    return one.nodeName === other.nodeName && (one.nodeType !== Node.ELEMENT_NODE ||
      (one.id === other.id && one.getAttribute('class') === other.getAttribute('class')));
  }

  // Changes `now` into `fresh`, its new copy from the server, and keeps each
  // element that both have, with its focus and its open parts. Elements with
  // data-own, which a script keeps current, buttons that copy, which a script
  // shows, and forms with fields to fill in stay as they are.
  function follow(now, fresh) {
    if (now.nodeType !== Node.ELEMENT_NODE) {
      if (now.nodeValue !== fresh.nodeValue) { now.nodeValue = fresh.nodeValue; }
      return;
    }
    if (now.isEqualNode(fresh) || now.matches('[data-own],[data-copy]') ||
      (now.nodeName === 'FORM' && now.querySelector('input:not([type="hidden"]),select,textarea'))) {
      return;
    }
    Array.prototype.slice.call(now.attributes).forEach(function (attribute) {
      if (attribute.name !== 'open' && !fresh.hasAttribute(attribute.name)) { now.removeAttribute(attribute.name); }
    });
    Array.prototype.forEach.call(fresh.attributes, function (attribute) {
      if (now.getAttribute(attribute.name) !== attribute.value) { now.setAttribute(attribute.name, attribute.value); }
    });
    var at = now.firstChild;
    var drop = function () {
      var gone = at;
      at = at.nextSibling;
      now.removeChild(gone);
    };
    Array.prototype.forEach.call(fresh.childNodes, function (wanted) {
      var found = at;
      if (wanted.nodeType === Node.ELEMENT_NODE) {
        while (found && !alike(found, wanted)) { found = found.nextSibling; }
      } else if (found && !alike(found, wanted)) {
        found = null;
      }
      if (!found) {
        now.insertBefore(document.importNode(wanted, true), at);
        return;
      }
      while (at !== found) { drop(); }
      at = found.nextSibling;
      follow(found, wanted);
    });
    while (at) { drop(); }
  }

  document.addEventListener('DOMContentLoaded', function () {
    var box = document.querySelector('[data-refresh]');
    var main = document.querySelector('main.content');
    if (!box || !main) { return; }
    var button = box.querySelector('[data-refresh-now]');
    var menu = box.querySelector('[data-refresh-menu]');
    var pop = box.querySelector('[data-refresh-pop]');
    var status = box.querySelector('[data-refresh-status]');
    var live = main.hasAttribute('data-refreshes');
    // The page's address without the notice of a change just made, and with
    // the tab shown where the address names only the page.
    var address = new URL(window.location.href);
    var tab = main.querySelector('.seg [aria-current="page"]');
    address.searchParams.delete('done');
    var here = address.pathname + address.search;
    if (tab && tab.pathname.indexOf(address.pathname + '/') === 0) { here = tab.pathname + tab.search; }
    var every = 0;
    var due = 0;
    var moved = 0;
    var loading = false;

    function loadAgain() {
      keep('sessionStorage', PLACE, JSON.stringify({ page: here, top: window.scrollY, focus: focusVisible(button) }));
      window.location.assign(here);
    }

    function tell(words) {
      button.setAttribute('data-tip', words);
      if (tooltip.owner() === button) { tooltip.show(button, false); }
    }

    // Puts the new copy of the page's content in place. An automatic refresh
    // keeps the notice of what the admin did last.
    function put(text, asked) {
      var fresh = new DOMParser().parseFromString(text, 'text/html').querySelector('main.content');
      if (!fresh) { throw new Error('The page could not be refreshed: the reply is another page.'); }
      var notice = main.querySelector(':scope > .callout[role="status"]:not(.attention,.read-only)');
      var head = fresh.querySelector(':scope > .page-h');
      if (!asked && notice && head && !fresh.querySelector(':scope > .callout[role="status"]:not(.attention,.read-only)')) {
        head.after(document.importNode(notice, true));
      }
      follow(main, fresh);
      localTimes(main);
      if (tooltip.owner() && !document.contains(tooltip.owner())) { tooltip.hide(); }
      document.dispatchEvent(new CustomEvent(REFRESHED));
    }

    // Requests the page again. An address that only a form is sent to has no
    // page of its own, so the menu's current page opens instead.
    function request(asked) {
      return fetch(here, { credentials: 'same-origin', cache: 'no-store' }).then(function (response) {
        if (response.redirected) { loadAgain(); return; }
        if (asked && (response.status === 404 || response.status === 405)) {
          var current = document.querySelector('.side-nav [aria-current="page"]');
          window.location.assign(current ? current.href : '/');
          return;
        }
        if (!response.ok) { throw new Error('The page could not be refreshed (' + response.status + ').'); }
        if (!live) { loadAgain(); return; }
        return response.text().then(function (text) {
          put(text, asked);
          if (asked && here !== window.location.pathname + window.location.search) {
            window.history.replaceState(null, '', here);
          }
        });
      });
    }

    function refresh(asked) {
      if (loading) { return; }
      loading = true;
      if (asked) {
        button.setAttribute('aria-busy', 'true');
        status.textContent = '';
      }
      var turned = new Promise(function (done) { window.setTimeout(done, asked ? TURN_MS : 0); });
      Promise.all([request(asked), turned]).then(function () {
        button.classList.remove('refresh-bad');
        if (live) { tell('Refresh (updated ' + clockOf(new Date()) + ')'); }
        status.textContent = asked && live ? 'Refreshed' : '';
      }, function (error) {
        var words = error instanceof TypeError ? 'The page could not be refreshed: the server did not reply.' : error.message;
        button.classList.add('refresh-bad');
        tell(words);
        if (status.textContent !== words) { status.textContent = words; }
        if (asked) { tooltip.show(button, true); }
      }).then(function () {
        loading = false;
        due = Date.now() + every * 1000;
        button.removeAttribute('aria-busy');
      });
    }

    box.hidden = false;
    button.addEventListener('click', function () {
      var leaves = new CustomEvent(LEAVES, { cancelable: true, detail: here });
      if (live || document.dispatchEvent(leaves)) { refresh(true); }
    });

    var place = JSON.parse(kept('sessionStorage', PLACE));
    keep('sessionStorage', PLACE, 'null');
    if (place && place.page === here) {
      window.scrollTo(0, place.top);
      if (place.focus) { button.focus({ preventScroll: true }); }
    }
    if (!live || !menu || !pop) { return; }

    var choices = Array.prototype.slice.call(pop.querySelectorAll('[data-refresh-every]'));
    function choose(seconds) {
      every = seconds;
      due = Date.now() + every * 1000;
      choices.forEach(function (choice) {
        var on = Number(choice.getAttribute('data-refresh-every')) === seconds;
        choice.setAttribute('aria-pressed', String(on));
        if (!on) { return; }
        var words = 'Refresh automatically: ' + choice.textContent.trim().toLowerCase();
        menu.setAttribute('aria-label', words);
        menu.setAttribute('data-tip', words);
        menu.querySelector('[data-refresh-word]').textContent = choice.getAttribute('data-word');
      });
    }
    choices.forEach(function (choice) {
      choice.addEventListener('click', function () {
        var seconds = Number(choice.getAttribute('data-refresh-every'));
        choose(seconds);
        keep('localStorage', EVERY + window.location.pathname, String(seconds));
        pop.hidePopover();
      });
    });
    var chosen = kept('localStorage', EVERY + window.location.pathname);
    var known = choices.some(function (choice) { return choice.getAttribute('data-refresh-every') === chosen; });
    choose(Number(known ? chosen : main.getAttribute('data-refreshes')));

    var pointed = CONTROLS.split(',').map(function (control) { return control + ':hover'; }).join(',');
    function inUse() {
      var field = document.activeElement;
      var selection = window.getSelection();
      return document.hidden || Date.now() - moved < REST_MS ||
        document.querySelector('dialog[open],:popover-open:not(.tip)') !== null ||
        main.querySelector(pointed) !== null ||
        (main.contains(field) && field.matches('input,select,textarea')) ||
        (selection !== null && !selection.isCollapsed && main.contains(selection.anchorNode));
    }
    main.addEventListener('pointermove', function () { moved = Date.now(); }, { passive: true });
    window.setInterval(function () {
      if (every && !loading && Date.now() >= due && !inUse()) { refresh(false); }
    }, LOOK_MS);
  });

  // Passkeys. The panel gives the browser's passkey prompt its options as
  // JSON with binary fields in unpadded base64url, and takes the browser's
  // reply in the same form; the browser's API works in array buffers.
  function fromBase64url(text) {
    var base64 = text.replace(/-/g, '+').replace(/_/g, '/');
    while (base64.length % 4) { base64 += '='; }
    var binary = window.atob(base64);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) { bytes[i] = binary.charCodeAt(i); }
    return bytes.buffer;
  }

  function toBase64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = '';
    for (var i = 0; i < bytes.length; i++) { binary += String.fromCharCode(bytes[i]); }
    return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // Options the panel leaves unset arrive as null, which the browser's API
  // refuses where it expects the member to be absent.
  function withoutNulls(value) {
    if (Array.isArray(value)) { return value.map(withoutNulls); }
    if (value === null || typeof value !== 'object') { return value; }
    var kept = {};
    Object.keys(value).forEach(function (key) {
      if (value[key] !== null) { kept[key] = withoutNulls(value[key]); }
    });
    return kept;
  }

  // Passkeys belong to one host name, `host`, and the browser refuses their
  // prompt on a page at any other. The page then names that host.
  function atPasskeyHost(host) {
    if (window.location.hostname !== host) {
      throw new Error('Passkeys work only at ' + host + '. Open this page there to use one.');
    }
  }

  function creationOptions(json) {
    var options = withoutNulls(json).publicKey;
    atPasskeyHost(options.rp.id);
    options.challenge = fromBase64url(options.challenge);
    options.user.id = fromBase64url(options.user.id);
    (options.excludeCredentials || []).forEach(function (credential) {
      credential.id = fromBase64url(credential.id);
    });
    return { publicKey: options };
  }

  function requestOptions(json) {
    var options = withoutNulls(json).publicKey;
    atPasskeyHost(options.rpId);
    options.challenge = fromBase64url(options.challenge);
    (options.allowCredentials || []).forEach(function (credential) {
      credential.id = fromBase64url(credential.id);
    });
    return { publicKey: options };
  }

  function registration(credential) {
    var response = credential.response;
    return {
      id: credential.id,
      rawId: toBase64url(credential.rawId),
      type: credential.type,
      response: {
        attestationObject: toBase64url(response.attestationObject),
        clientDataJSON: toBase64url(response.clientDataJSON),
        transports: typeof response.getTransports === 'function' ? response.getTransports() : []
      },
      extensions: credential.getClientExtensionResults()
    };
  }

  function assertion(credential) {
    var response = credential.response;
    return {
      id: credential.id,
      rawId: toBase64url(credential.rawId),
      type: credential.type,
      response: {
        authenticatorData: toBase64url(response.authenticatorData),
        clientDataJSON: toBase64url(response.clientDataJSON),
        signature: toBase64url(response.signature),
        userHandle: response.userHandle ? toBase64url(response.userHandle) : null
      },
      extensions: credential.getClientExtensionResults()
    };
  }

  // Posts form fields and reads the panel's JSON reply: the passkey
  // prompt's options, {"next": page} or {"error": message}.
  function post(url, fields) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields).toString()
    }).then(function (response) {
      var type = response.headers.get('Content-Type') || '';
      if (type.indexOf('application/json') !== 0) {
        throw new Error('The panel could not finish this step (' + response.status + ').');
      }
      return response.json().then(function (body) {
        if (body.error) { throw new Error(body.error); }
        return body;
      });
    });
  }

  // How the browser's passkey prompt ended, in words. NotAllowedError is a
  // prompt closed or left to run out of time, or one that found no passkey
  // on the device; `closed` words that for the page when it gives it.
  function promptProblem(error, closed) {
    if (error.name === 'NotAllowedError') {
      return closed || 'The passkey prompt was closed or ran out of time. Try again when you are ready.';
    }
    if (error.name === 'InvalidStateError') {
      return 'This device already has one of your passkeys. Use another device or security key.';
    }
    if (error.name === 'SecurityError') {
      return 'This browser refused a passkey for this address: ' + error.message;
    }
    return error.message;
  }

  function showProblem(box, text) {
    box.querySelector('span').textContent = text;
    box.hidden = false;
  }

  document.addEventListener('DOMContentLoaded', function () {
    var box = document.querySelector('[data-passkey-error]');
    var add = document.querySelector('[data-passkey-add]');
    var use = document.querySelector('[data-passkey-sign-in]');
    if (!box || (!add && !use)) {
      return;
    }
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showProblem(box, 'This browser cannot use passkeys.');
      return;
    }
    if (add) {
      add.hidden = false;
      add.addEventListener('submit', function (event) {
        event.preventDefault();
        var button = add.querySelector('button[type="submit"]');
        var csrf = add.elements.namedItem('csrf').value;
        var name = add.elements.namedItem('name').value;
        box.hidden = true;
        button.disabled = true;
        post('/account/passkeys/start', { csrf: csrf, name: name }).then(function (options) {
          return navigator.credentials.create(creationOptions(options));
        }).then(function (credential) {
          return post('/account/passkeys', {
            csrf: csrf,
            credential: JSON.stringify(registration(credential))
          });
        }).then(function (reply) {
          window.location.assign(reply.next);
        }).catch(function (error) {
          button.disabled = false;
          showProblem(box, promptProblem(error));
        });
      });
    }
    if (use) {
      // The button's data-start and data-finish name where its prompt starts
      // and where the reply goes, the second-factor page's by default;
      // data-name-field names the input whose user name the prompt is for;
      // data-csrf and data-to go along with both.
      var choice = use.closest('[data-passkey-choice]');
      if (choice) {
        choice.hidden = false;
      }
      var along = {};
      ['csrf', 'to'].forEach(function (field) {
        if (use.hasAttribute('data-' + field)) {
          along[field] = use.getAttribute('data-' + field);
        }
      });
      use.hidden = false;
      use.addEventListener('click', function () {
        var fields = Object.assign({}, along);
        var nameField = use.getAttribute('data-name-field');
        if (nameField) {
          var input = document.getElementById(nameField);
          var name = input ? input.value.trim() : '';
          if (!name) {
            showProblem(box, 'Enter your user name first.');
            if (input) {
              input.focus();
            }
            return;
          }
          fields.name = name;
        }
        box.hidden = true;
        use.disabled = true;
        post(use.getAttribute('data-start') || '/second-factor/passkey/start', fields).then(function (options) {
          return navigator.credentials.get(requestOptions(options));
        }).then(function (credential) {
          return post(use.getAttribute('data-finish') || '/second-factor/passkey', Object.assign({
            credential: JSON.stringify(assertion(credential))
          }, along));
        }).then(function (reply) {
          window.location.assign(reply.next);
        }).catch(function (error) {
          use.disabled = false;
          showProblem(box, promptProblem(error, use.getAttribute('data-closed')));
        });
      });
    }
  });

  // The firewall's rules table: its headers sort the rules, and while they
  // are in the order they are checked in, a row dropped in a new place
  // moves the rule there in the draft, as its arrows do. The End row stays
  // last.
  document.addEventListener('DOMContentLoaded', function () {
    var table = document.querySelector('[data-rules-table]');
    if (!table) {
      return;
    }
    var body = table.tBodies[0];
    var end = body.querySelector('[data-rule-end]');
    var rows = Array.prototype.slice.call(body.querySelectorAll('[data-rule-row]'));
    var drop = document.getElementById('rule-drop');
    var heads = Array.prototype.slice.call(table.querySelectorAll('th[data-sort]'));
    var svg = 'http://www.w3.org/2000/svg';
    var keys = {
      order: function (row) { return Number(row.getAttribute('data-order')); },
      id: function (row) { return Number(row.getAttribute('data-id')); },
      rule: function (row) { return row.cells[2].textContent.trim().toLowerCase(); },
      hits: function (row) { return Number(row.getAttribute('data-hits')); },
      state: function (row) { return Number(row.getAttribute('data-state')); }
    };
    function draggable(on) {
      rows.forEach(function (row) {
        row.draggable = on;
        var handle = row.querySelector('.drag-handle');
        if (handle) {
          handle.hidden = !on;
        }
      });
      table.classList.toggle('rules-draggable', on);
    }
    function arrange(key, descending) {
      var by = keys[key];
      rows.slice().sort(function (a, b) {
        var x = by(a);
        var y = by(b);
        var order = x < y ? -1 : (x > y ? 1 : 0);
        if (order === 0) {
          order = keys.order(a) - keys.order(b);
        }
        return descending ? -order : order;
      }).forEach(function (row) {
        body.insertBefore(row, end);
      });
      heads.forEach(function (head) {
        var path = head.querySelector('.sort-ic path');
        if (head.getAttribute('data-sort') === key) {
          head.setAttribute('aria-sort', descending ? 'descending' : 'ascending');
          path.setAttribute('d', table.getAttribute(descending ? 'data-down' : 'data-up'));
          path.parentNode.style.visibility = '';
        } else {
          head.removeAttribute('aria-sort');
          path.parentNode.style.visibility = 'hidden';
        }
      });
      draggable(Boolean(drop) && key === 'order' && !descending);
    }
    heads.forEach(function (head) {
      var button = document.createElement('button');
      button.type = 'button';
      button.className = 'th-sort';
      while (head.firstChild) {
        button.appendChild(head.firstChild);
      }
      var icon = document.createElementNS(svg, 'svg');
      icon.setAttribute('class', 'sort-ic');
      icon.setAttribute('viewBox', '0 0 256 256');
      icon.setAttribute('aria-hidden', 'true');
      icon.appendChild(document.createElementNS(svg, 'path'));
      button.appendChild(icon);
      head.appendChild(button);
      button.addEventListener('click', function () {
        arrange(head.getAttribute('data-sort'), head.getAttribute('aria-sort') === 'ascending');
      });
    });
    var dragged = null;
    function clear() {
      rows.forEach(function (row) {
        row.classList.remove('drop-before', 'drop-after');
      });
    }
    function below(row, event) {
      var box = row.getBoundingClientRect();
      return event.clientY > box.top + box.height / 2;
    }
    rows.forEach(function (row) {
      row.addEventListener('dragstart', function (event) {
        dragged = row;
        row.classList.add('dragging');
        event.dataTransfer.effectAllowed = 'move';
        event.dataTransfer.setData('text/plain', row.getAttribute('data-id'));
      });
      row.addEventListener('dragend', function () {
        row.classList.remove('dragging');
        dragged = null;
        clear();
      });
      row.addEventListener('dragover', function (event) {
        if (!dragged || dragged === row) {
          return;
        }
        event.preventDefault();
        clear();
        row.classList.add(below(row, event) ? 'drop-after' : 'drop-before');
      });
      row.addEventListener('drop', function (event) {
        if (!dragged || dragged === row) {
          return;
        }
        event.preventDefault();
        var from = keys.order(dragged) - 1;
        var to = keys.order(row) - 1 + (below(row, event) ? 1 : 0);
        if (from < to) {
          to -= 1;
        }
        clear();
        if (to === from) {
          return;
        }
        drop.querySelector('[name=id]').value = dragged.getAttribute('data-id');
        drop.querySelector('[name=to]').value = String(to);
        drop.submit();
      });
    });
    arrange('order', false);
  });

  // The portal's Apps search narrows every view as the user types: an app
  // shows while its title or description contains every word, a section while
  // it shows an app, and the Recent row only while the box is empty. The
  // form submits the same search to the server without this script.
  document.addEventListener('DOMContentLoaded', function () {
    var box = document.querySelector('[data-app-search]');
    if (!box) {
      return;
    }
    var count = document.getElementById('app-count');
    var none = document.getElementById('app-none');
    var recent = document.querySelector('[data-app-recent]');
    var apps = Array.prototype.slice.call(document.querySelectorAll('[data-app-words]'));
    var sections = document.querySelectorAll('[data-app-section]');
    function narrow() {
      var words = box.value.toLowerCase().split(/\s+/).filter(Boolean);
      var shown = 0;
      apps.forEach(function (app) {
        var appWords = app.getAttribute('data-app-words');
        var match = words.every(function (word) { return appWords.indexOf(word) !== -1; });
        app.hidden = !match;
        if (match) { shown += 1; }
      });
      sections.forEach(function (section) {
        section.hidden = !section.querySelector('[data-app-words]:not([hidden])');
      });
      if (recent) { recent.hidden = words.length > 0; }
      count.hidden = words.length === 0;
      count.textContent = shown + ' of ' + apps.length + ' apps';
      none.hidden = shown > 0;
    }
    box.addEventListener('input', narrow);
    box.form.addEventListener('submit', function (event) {
      event.preventDefault();
      narrow();
    });
  });

  // The VPN users page's selection: the header box picks every user shown,
  // each [data-bulk-count] says how many are picked, and the bulk actions
  // wait until one is.
  document.addEventListener('DOMContentLoaded', function () {
    var picks = Array.prototype.slice.call(document.querySelectorAll('[data-bulk-pick]'));
    if (picks.length === 0) {
      return;
    }
    var all = document.querySelector('[data-bulk-all]');
    var counts = document.querySelectorAll('[data-bulk-count]');
    var actions = document.querySelectorAll('[data-bulk-action]');
    document.querySelectorAll('[data-bulk-status]').forEach(function (status) {
      status.hidden = false;
    });
    function update() {
      var picked = picks.filter(function (box) { return box.checked; }).length;
      counts.forEach(function (count) {
        count.textContent = picked === 1 ? '1 user' : picked + ' users';
      });
      actions.forEach(function (action) { action.disabled = picked === 0; });
      if (all) {
        all.checked = picked === picks.length;
        all.indeterminate = picked > 0 && picked < picks.length;
      }
    }
    if (all) {
      all.addEventListener('change', function () {
        picks.forEach(function (box) { box.checked = all.checked; });
        update();
      });
    }
    picks.forEach(function (box) { box.addEventListener('change', update); });
    update();
  });

  // The buttons that copy the text of another element work only with this
  // script, so they show only with it. A refresh can bring new ones.
  function copyButtons() {
    if (!navigator.clipboard || !window.isSecureContext) { return; }
    document.querySelectorAll('[data-copy][hidden]').forEach(function (button) {
      var source = function () { return document.getElementById(button.getAttribute('data-copy')); };
      var label = button.getAttribute('aria-label');
      var words = button.getAttribute('data-tip');
      if (!source()) { return; }
      button.hidden = false;
      button.addEventListener('click', function () {
        navigator.clipboard.writeText(source().textContent).then(function () {
          button.setAttribute('aria-label', 'Copied');
          button.setAttribute('data-tip', 'Copied');
          tooltip.show(button, false);
          window.setTimeout(function () {
            button.setAttribute('aria-label', label);
            button.setAttribute('data-tip', words);
            if (tooltip.owner() === button) { tooltip.hide(); }
          }, 2000);
        }, function (error) {
          button.setAttribute('data-tip', 'Could not copy: ' + error.message);
          tooltip.show(button, false);
        });
      });
    });
  }
  document.addEventListener('DOMContentLoaded', copyButtons);
  document.addEventListener(REFRESHED, copyButtons);

  // The onboarding kit: Print works only with this script, so it shows only
  // with it, and the client sections become tabs.
  document.addEventListener('DOMContentLoaded', function () {
    var print = document.querySelector('[data-print]');
    if (print) {
      print.hidden = false;
      print.addEventListener('click', function () {
        window.print();
      });
    }
    document.querySelectorAll('[data-tab-set]').forEach(function (set) {
      var tabs = set.querySelector('[data-tabs]');
      if (!tabs) {
        return;
      }
      var buttons = Array.prototype.slice.call(tabs.querySelectorAll('[role="tab"]'));
      function show(chosen) {
        buttons.forEach(function (button) {
          var on = button === chosen;
          button.classList.toggle('on', on);
          button.setAttribute('aria-selected', on ? 'true' : 'false');
          button.tabIndex = on ? 0 : -1;
          document.getElementById(button.getAttribute('aria-controls')).hidden = !on;
        });
      }
      buttons.forEach(function (button, index) {
        button.addEventListener('click', function () {
          show(button);
        });
        button.addEventListener('keydown', function (event) {
          var step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0;
          if (step) {
            var next = buttons[(index + step + buttons.length) % buttons.length];
            show(next);
            next.focus();
            event.preventDefault();
          }
        });
      });
      tabs.hidden = false;
      set.classList.add('tabs-on');
      show(buttons[0]);
    });
    document.querySelectorAll('[data-password-choice]').forEach(function (set) {
      var typed = set.querySelector('[data-typed-password]');
      var box = set.querySelector('[data-typed-box]') || typed;
      var linkEmail = set.form ? set.form.querySelector('[data-link-email]') : null;
      function update() {
        var chosen = set.querySelector('input[name="password_choice"]:checked');
        var typing = Boolean(chosen) && chosen.value === 'type';
        box.hidden = !typing;
        typed.required = typing;
        if (!typing) {
          typed.value = '';
          typed.dispatchEvent(new Event('input'));
        }
        // The form's email is needed for a setup link alone.
        if (linkEmail) {
          linkEmail.required = Boolean(chosen) && chosen.value === 'link';
        }
      }
      set.addEventListener('change', update);
      update();
    });
    // A typed password's checklist marks each rule met or not as it is
    // typed, counting characters as the server does.
    document.querySelectorAll('[data-password-rules]').forEach(function (list) {
      var input = document.getElementById(list.getAttribute('data-password-rules'));
      if (!input) {
        return;
      }
      function check() {
        var length = Array.from(input.value).length;
        list.querySelectorAll('li[data-min]').forEach(function (rule) {
          var met = length >= Number(rule.getAttribute('data-min'));
          rule.classList.toggle('rule-ok', met);
          rule.querySelector('path').setAttribute(
            'd', list.getAttribute(met ? 'data-ok-icon' : 'data-bad-icon'));
        });
      }
      input.addEventListener('input', check);
      check();
    });
    // A rule end's typed network shows, and is required, only while its list
    // chooses another network.
    document.querySelectorAll('select[data-other]').forEach(function (select) {
      var field = document.getElementById(select.getAttribute('data-other'));
      var typed = field && field.querySelector('input');
      if (!typed) {
        return;
      }
      function update() {
        var other = select.value === 'other';
        field.hidden = !other;
        typed.required = other;
        if (!other) {
          typed.value = '';
        }
      }
      select.addEventListener('change', update);
      update();
    });
    // An image file larger than its field takes is refused as it is chosen,
    // in the server's words and units: KB below a megabyte, else MB to one
    // decimal place, each rounded up.
    document.querySelectorAll('input[type=file][data-max-bytes]').forEach(function (input) {
      var most = Number(input.getAttribute('data-max-bytes'));
      var role = input.getAttribute('data-role');
      function amount(bytes) {
        if (bytes < 1048576) {
          return Math.ceil(bytes / 1024) + ' KB';
        }
        var tenths = Math.ceil(bytes * 10 / 1048576);
        return (tenths % 10 === 0 ? String(tenths / 10) : (tenths / 10).toFixed(1)) + ' MB';
      }
      input.addEventListener('change', function () {
        var file = input.files && input.files[0];
        input.setCustomValidity(file && file.size > most
          ? 'The ' + role + ' image is ' + amount(file.size) + ', over the ' + amount(most) + ' limit.'
          : '');
        input.reportValidity();
      });
    });
  });

  // An app's dialog shows a last day for each user and group its form names,
  // and follows the two lists as they change. A date typed for a name stays
  // with it while the dialog is open.
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-last-days]').forEach(function (set) {
      var form = set.closest('form');
      var rows = set.querySelector('[data-last-day-rows]');
      var lists = [
        { names: form.elements.namedItem('users'), kind: 'User', prefix: 'user_last_day:' },
        { names: form.elements.namedItem('groups'), kind: 'Group', prefix: 'group_last_day:' }
      ];
      var made = Object.create(null);
      rows.querySelectorAll('input').forEach(function (input) {
        made[input.name] = input.parentNode;
      });
      function row(kind, name, field) {
        if (!made[field]) {
          var label = document.createElement('label');
          var words = document.createElement('span');
          var input = document.createElement('input');
          label.className = 'field';
          words.className = 'label';
          words.textContent = kind + ' ' + name;
          input.className = 'input';
          input.type = 'date';
          input.name = field;
          label.appendChild(words);
          label.appendChild(input);
          made[field] = label;
        }
        return made[field];
      }
      function update() {
        rows.textContent = '';
        lists.forEach(function (list) {
          list.names.value.split(',').forEach(function (typed) {
            var name = typed.trim();
            if (name) {
              rows.appendChild(row(list.kind, name, list.prefix + name));
            }
          });
        });
        set.hidden = !rows.firstChild;
      }
      lists.forEach(function (list) { list.names.addEventListener('change', update); });
      update();
    });
  });

  // Each tab of the Settings page saves its own section, so choosing another
  // tab or refreshing the page while this one has changes not yet saved asks
  // first, in a dialog, whether to save them; saving then opens the chosen
  // tab, or this one again.
  document.addEventListener('DOMContentLoaded', function () {
    var form = document.querySelector('[data-settings-form]');
    var dialog = document.querySelector('[data-unsaved-dialog]');
    if (!form || !dialog || typeof dialog.showModal !== 'function') { return; }
    var target = null;
    // Whether a field has a value other than the one the page was served with;
    // a field changed and changed back has none.
    function changed() {
      return Array.prototype.some.call(form.elements, function (field) {
        if (field.disabled || field.type === 'hidden') { return false; }
        if (field.tagName === 'SELECT') {
          var served = Array.prototype.findIndex.call(field.options, function (option) {
            return option.defaultSelected;
          });
          return field.selectedIndex !== Math.max(served, 0);
        }
        if (field.type === 'checkbox' || field.type === 'radio') {
          return field.checked !== field.defaultChecked;
        }
        return 'defaultValue' in field && field.value !== field.defaultValue;
      });
    }
    // `next` is the tab a save opens, none for the one shown.
    function ask(event, address, next) {
      event.preventDefault();
      target = { address: address, next: next };
      dialog.showModal();
    }
    document.querySelectorAll('.seg-tabs a').forEach(function (link) {
      link.addEventListener('click', function (event) {
        if (link.getAttribute('aria-current') === 'page' || !changed()) { return; }
        var address = link.getAttribute('href');
        ask(event, address, address.split('/').pop());
      });
    });
    document.addEventListener(LEAVES, function (event) {
      if (changed()) { ask(event, event.detail, ''); }
    });
    dialog.querySelector('[data-unsaved-save]').addEventListener('click', function () {
      form.querySelector('[data-settings-next]').value = target.next;
      if (typeof form.requestSubmit === 'function') { form.requestSubmit(); } else { form.submit(); }
    });
    dialog.querySelector('[data-unsaved-discard]').addEventListener('click', function () {
      window.location.assign(target.address);
    });
  });

  // The backup dialog's Create a passphrase button fills the passphrase field
  // with the passphrase the page was served with, shown so it can be copied.
  // Once a download has started, the dialog closes and forgets the passphrase.
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-make-passphrase]').forEach(function (button) {
      var field = document.getElementById(button.getAttribute('data-for'));
      if (!field) { return; }
      button.hidden = false;
      button.addEventListener('click', function () {
        field.value = button.getAttribute('data-make-passphrase');
        field.type = 'text';
        field.focus();
        field.select();
      });
    });
    document.querySelectorAll('[data-backup-form]').forEach(function (form) {
      var dialog = form.closest('dialog');
      form.addEventListener('submit', function () {
        window.setTimeout(function () {
          form.reset();
          form.querySelectorAll('input[name="passphrase"]').forEach(function (field) {
            field.type = 'password';
          });
          if (dialog) { dialog.close(); }
        }, 0);
      });
    });
  });

  // Row actions open in dialogs through the command attribute, which needs
  // no script; a browser without it opens and closes them here.
  if (!('command' in HTMLButtonElement.prototype)) {
    document.addEventListener('click', function (event) {
      var button = event.target.closest('button[commandfor]');
      if (!button) { return; }
      var dialog = document.getElementById(button.getAttribute('commandfor'));
      if (!dialog || typeof dialog.showModal !== 'function') { return; }
      if (button.getAttribute('command') === 'show-modal') {
        dialog.showModal();
      } else if (button.getAttribute('command') === 'close') {
        dialog.close();
      }
    });
  }

  // The element the address's fragment names, a search hit's row, heading
  // or setting: scrolled to the middle of the view and lit for half a
  // second, on load and whenever the fragment changes.
  var FLASH_MS = 500;
  var flashTarget = function () {
    var id = window.location.hash.slice(1);
    var target = id ? document.getElementById(id) : null;
    if (!target) { return; }
    target.scrollIntoView({ block: 'center' });
    target.classList.remove('search-flash');
    void target.offsetWidth;
    target.classList.add('search-flash');
    window.setTimeout(function () { target.classList.remove('search-flash'); }, FLASH_MS);
  };
  window.addEventListener('hashchange', flashTarget);
  document.addEventListener('DOMContentLoaded', flashTarget);

  // The top bar's search box. Each change requests what matches from
  // /api/search, dropping the reply to an earlier change, and the drop-down
  // lists every hit best first. The arrow keys pick a hit, Enter follows
  // it, Escape closes the list, and Ctrl+K or / focuses the box unless the
  // cursor is already in a field.
  document.addEventListener('DOMContentLoaded', function () {
    var searchBox = document.querySelector('[data-search]');
    if (!searchBox) { return; }
    var searchInput = searchBox.querySelector('[data-search-input]');
    var searchPop = searchBox.querySelector('[data-search-pop]');
    var searchList = searchBox.querySelector('[data-search-results]');
    var searchStatus = searchBox.querySelector('[data-search-status]');
    var searching = null;
    var picked = -1;

    var searchOpen = function (open) {
      searchPop.hidden = !open;
      searchInput.setAttribute('aria-expanded', open ? 'true' : 'false');
    };

    var searchHits = function () {
      return searchList.querySelectorAll('[role="option"]');
    };

    var pick = function (index) {
      var hits = searchHits();
      picked = index;
      hits.forEach(function (hit, at) {
        hit.setAttribute('aria-selected', at === index ? 'true' : 'false');
      });
      if (index >= 0 && hits[index]) {
        searchInput.setAttribute('aria-activedescendant', hits[index].id);
        hits[index].scrollIntoView({ block: 'nearest' });
      } else {
        searchInput.removeAttribute('aria-activedescendant');
      }
    };

    var statusLine = function (text, problem) {
      var line = document.createElement('span');
      if (problem) { line.className = 'search-problem'; }
      line.textContent = text;
      searchStatus.appendChild(line);
    };

    var searchShow = function (found) {
      searchList.textContent = '';
      searchStatus.textContent = '';
      found.hits.forEach(function (hit, at) {
        var link = document.createElement('a');
        link.className = 'search-hit';
        link.id = 'search-hit-' + at;
        link.href = hit.href;
        link.tabIndex = -1;
        link.setAttribute('role', 'option');
        link.setAttribute('aria-selected', 'false');
        [['search-title', hit.title], ['search-kind', hit.label], ['search-detail', hit.detail]].forEach(function (part) {
          var span = document.createElement('span');
          span.className = part[0];
          span.textContent = part[1];
          link.appendChild(span);
        });
        searchList.appendChild(link);
      });
      var count = found.hits.length;
      statusLine(count === 0 ? 'Nothing matches.' : count === 1 ? '1 result' : count + ' results', false);
      found.problems.forEach(function (problem) { statusLine(problem, true); });
      pick(-1);
      searchOpen(true);
    };

    var searchFailed = function (text) {
      searchList.textContent = '';
      searchStatus.textContent = '';
      statusLine(text, true);
      pick(-1);
      searchOpen(true);
    };

    var searchAsk = function () {
      var query = searchInput.value.trim();
      if (searching) {
        searching.abort();
        searching = null;
      }
      if (!query) {
        searchList.textContent = '';
        searchStatus.textContent = '';
        searchOpen(false);
        return;
      }
      var asked = new AbortController();
      searching = asked;
      fetch('/api/search?q=' + encodeURIComponent(query), {
        credentials: 'same-origin',
        headers: { Accept: 'application/json' },
        signal: asked.signal
      }).then(function (response) {
        if (response.status === 401) { throw new Error('Sign in again to search.'); }
        if (!response.ok) { throw new Error('The search failed: the panel returned ' + response.status + '.'); }
        return response.json();
      }).then(function (found) {
        if (searching !== asked) { return; }
        searching = null;
        searchShow(found);
      }).catch(function (error) {
        if (asked.signal.aborted) { return; }
        searching = null;
        searchFailed(error.message);
      });
    };

    // Follows `hit`: to another page, or on this page to its fragment,
    // lighting the target again when the address already names it.
    var follow = function (hit) {
      searchOpen(false);
      var target = new URL(hit.href, window.location.href);
      var here = window.location;
      if (target.pathname !== here.pathname || target.search !== here.search || !target.hash) {
        here.assign(target.href);
      } else if (target.hash === here.hash) {
        flashTarget();
      } else {
        here.hash = target.hash;
      }
    };

    searchInput.addEventListener('input', searchAsk);
    searchInput.addEventListener('keydown', function (event) {
      var hits = searchHits();
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        if (searchPop.hidden) { searchAsk(); } else if (hits.length) { pick((picked + 1) % hits.length); }
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        if (hits.length) { pick(picked <= 0 ? hits.length - 1 : picked - 1); }
      } else if (event.key === 'Enter') {
        var chosen = hits[picked >= 0 ? picked : 0];
        if (chosen) {
          event.preventDefault();
          follow(chosen);
        }
      } else if (event.key === 'Escape' && !searchPop.hidden) {
        event.preventDefault();
        searchOpen(false);
      }
    });
    searchInput.addEventListener('focus', function () {
      if (searchInput.value.trim() && searchStatus.childElementCount) { searchOpen(true); }
    });
    searchList.addEventListener('click', function (event) {
      var hit = event.target.closest('.search-hit');
      if (!hit || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) { return; }
      event.preventDefault();
      follow(hit);
    });
    document.addEventListener('pointerdown', function (event) {
      if (!event.target.closest('[data-search]')) { searchOpen(false); }
    });
    document.addEventListener('keydown', function (event) {
      if (event.defaultPrevented || event.altKey) { return; }
      if (event.target.closest('input,textarea,select,[contenteditable]')) { return; }
      var slash = event.key === '/' && !event.ctrlKey && !event.metaKey;
      var commandK = (event.ctrlKey || event.metaKey) && (event.key === 'k' || event.key === 'K');
      if (slash || commandK) {
        event.preventDefault();
        searchInput.focus();
        searchInput.select();
      }
    });
  });

  // A setting's ? shows its help on hover or keyboard focus while the
  // pointer or focus stays on it or its help, and a click or tap pins it
  // until Escape, a press elsewhere or another click on the ?.
  document.addEventListener('DOMContentLoaded', function () {
    var buttons = document.querySelectorAll('[data-help]');
    if (!buttons.length) { return; }
    var open = null;
    var pinned = false;
    var waiting = 0;

    function popOf(button) {
      return document.getElementById(button.getAttribute('aria-controls'));
    }

    function place(button, pop) {
      var at = button.getBoundingClientRect();
      var edge = 8;
      var left = Math.max(edge, Math.min(at.left, root.clientWidth - edge - pop.offsetWidth));
      var top = at.bottom + 6;
      if (top + pop.offsetHeight > root.clientHeight - edge) {
        top = Math.max(edge, at.top - 6 - pop.offsetHeight);
      }
      pop.style.left = Math.round(left) + 'px';
      pop.style.top = Math.round(top) + 'px';
    }

    function hide() {
      window.clearTimeout(waiting);
      if (!open) { return; }
      var pop = popOf(open);
      if (pop && pop.matches(':popover-open')) { pop.hidePopover(); }
      open.setAttribute('aria-expanded', 'false');
      open = null;
      pinned = false;
    }

    function show(button, keep) {
      window.clearTimeout(waiting);
      if (open && open !== button) { hide(); }
      var pop = popOf(button);
      if (!pop) { return; }
      if (!pop.matches(':popover-open')) { pop.showPopover(); }
      place(button, pop);
      button.setAttribute('aria-expanded', 'true');
      open = button;
      pinned = keep;
    }

    function within(node) {
      return Boolean(open && node && (open.contains(node) || popOf(open).contains(node)));
    }

    buttons.forEach(function (button) {
      button.addEventListener('click', function () {
        if (open === button && pinned) { hide(); } else { show(button, true); }
      });
      button.addEventListener('pointerenter', function (event) {
        if (event.pointerType === 'touch') { return; }
        window.clearTimeout(waiting);
        waiting = window.setTimeout(function () {
          if (open !== button) { show(button, false); }
        }, HOVER_MS);
      });
      button.addEventListener('pointerleave', function (event) {
        window.clearTimeout(waiting);
        if (open === button && !pinned && !within(event.relatedTarget)) { hide(); }
      });
      button.addEventListener('focus', function () {
        if (open !== button && focusVisible(button)) { show(button, false); }
      });
      button.addEventListener('blur', function (event) {
        if (open === button && !pinned && !within(event.relatedTarget)) { hide(); }
      });
    });
    document.querySelectorAll('.help-pop').forEach(function (pop) {
      pop.addEventListener('pointerleave', function (event) {
        if (open && !pinned && !within(event.relatedTarget)) { hide(); }
      });
    });
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && open) { hide(); }
    });
    document.addEventListener('pointerdown', function (event) {
      if (open && !within(event.target)) { hide(); }
    }, true);
    window.addEventListener('resize', function () {
      if (open) { place(open, popOf(open)); }
    });
    window.addEventListener('scroll', function () {
      if (open) { place(open, popOf(open)); }
    }, true);
  });
})();
