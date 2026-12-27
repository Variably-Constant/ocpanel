(function () {
  try {
    var theme = window.localStorage.getItem('ocpanel-theme');
    if (theme === 'dark' || theme === 'light') {
      document.documentElement.setAttribute('data-theme', theme);
    }
  } catch (error) {
    return;
  }
})();
