(function () {
  var allowed = ['light', 'dark', 'system'];
  var stored = null;
  try {
    stored = window.localStorage.getItem('solen.theme');
  } catch (_err) {
    stored = null;
  }
  var preference = allowed.indexOf(stored) >= 0 ? stored : 'system';
  var resolved = preference;
  if (preference === 'system') {
    var dark = false;
    try {
      dark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    } catch (_err) {
      dark = false;
    }
    resolved = dark ? 'dark' : 'light';
  }
  document.documentElement.dataset.theme = resolved;
  document.documentElement.dataset.themePreference = preference;
})();
