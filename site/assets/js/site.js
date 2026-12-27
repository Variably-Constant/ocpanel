(function () {
  'use strict';

  var root = document.documentElement;
  var KEY = 'ocpanel-theme';
  var DARK = '(prefers-color-scheme: dark)';

  // Storage can be refused, as in a private window; the theme then lasts
  // for the page only.
  function save(theme) {
    try {
      window.localStorage.setItem(KEY, theme);
    } catch (error) {
      return;
    }
  }

  function effective() {
    var theme = root.getAttribute('data-theme');
    if (theme === 'dark' || theme === 'light') {
      return theme;
    }
    return window.matchMedia(DARK).matches ? 'dark' : 'light';
  }

  // Points every screenshot's dark sources at the theme in force: the
  // system's while none is chosen, the chosen one after the switch.
  function syncPictures() {
    var chosen = root.getAttribute('data-theme');
    var media = chosen === 'dark' ? 'all' : chosen === 'light' ? 'not all' : DARK;
    document.querySelectorAll('source[data-scheme="dark"]').forEach(function (source) {
      if (source.media !== media) {
        source.media = media;
      }
    });
  }

  function describe() {
    var button = document.getElementById('theme-toggle');
    if (!button) {
      return;
    }
    var text = effective() === 'dark' ? 'Switch to the light theme' : 'Switch to the dark theme';
    button.setAttribute('aria-label', text);
    button.setAttribute('title', text);
  }

  // Copies the text of the element a button's data-copy names, or selects
  // it where the clipboard is refused, and says which in the button's label.
  function copy(button) {
    var target = document.getElementById(button.getAttribute('data-copy'));
    var label = button.querySelector('.copy-label');
    if (!target || !label) {
      return;
    }
    function show(text) {
      label.textContent = text;
      window.setTimeout(function () {
        label.textContent = 'Copy';
      }, 2000);
    }
    function select() {
      var range = document.createRange();
      range.selectNodeContents(target);
      var selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      show('Selected');
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(target.innerText).then(function () {
        show('Copied');
      }, select);
    } else {
      select();
    }
  }

  document.addEventListener('click', function (event) {
    if (event.target.closest('#theme-toggle')) {
      var next = effective() === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      save(next);
      syncPictures();
      describe();
      return;
    }
    var copyButton = event.target.closest('button[data-copy]');
    if (copyButton) {
      copy(copyButton);
    }
  });

  function ready() {
    syncPictures();
    describe();
    document.querySelectorAll('button[data-copy][hidden]').forEach(function (button) {
      button.hidden = false;
    });
  }

  // Marks the system whose steps htmx has just put in the install panel.
  document.addEventListener('htmx:afterSwap', function (event) {
    var detail = event.detail || {};
    if (!detail.target || detail.target.id !== 'install-panel' || !detail.requestConfig) {
      return;
    }
    var chosen = detail.requestConfig.elt;
    document.querySelectorAll('.systems a[hx-target="#install-panel"]').forEach(function (link) {
      if (link === chosen) {
        link.setAttribute('aria-current', 'true');
      } else {
        link.removeAttribute('aria-current');
      }
    });
  });

  // A view transition cannot run on a hidden page: one started there fails
  // with InvalidStateError, so a swap while the page is hidden goes without.
  document.addEventListener('htmx:beforeTransition', function (event) {
    if (document.hidden) {
      event.preventDefault();
    }
  });

  document.addEventListener('DOMContentLoaded', ready);
  document.addEventListener('htmx:afterSettle', ready);
  document.addEventListener('htmx:historyRestore', ready);
  window.matchMedia(DARK).addEventListener('change', describe);
})();
