(function () {
  var allowed = ["light", "dark", "system"];
  var stored = null;
  try {
    stored = window.localStorage.getItem("solen.theme");
  } catch (error) {
    stored = null;
  }
  var theme = allowed.indexOf(stored) >= 0 ? stored : "system";
  if (theme === "system") {
    theme = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  document.documentElement.dataset.theme = theme;
})();
