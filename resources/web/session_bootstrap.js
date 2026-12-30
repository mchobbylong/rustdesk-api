(function () {
  'use strict';
  window.RustDeskSession = window.createRustDeskSession({
    api: () => localStorage.getItem('api-server') || location.origin,
  });
  window.RustDeskSession.installHttpHooks();
})();
