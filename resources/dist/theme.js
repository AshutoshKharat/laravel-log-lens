/* Applies the saved theme before the page paints (loaded in <head>, no flash). */
(function () {
    try {
        var theme = localStorage.getItem('log-lens-theme');
        if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
    } catch (e) { /* storage not available: follow the system theme */ }
})();
