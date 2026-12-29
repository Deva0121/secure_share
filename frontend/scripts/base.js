/* Progressive enhancement only: every page works with JavaScript disabled. */
(function () {
  "use strict";
  var meta = document.querySelector('meta[name="csrf-token"]');
  var token = meta ? meta.getAttribute("content") : "";

  /* CSRF header for same-origin fetch calls. */
  window.ssFetch = function (url, opts) {
    opts = opts || {};
    opts.method = opts.method || "POST";
    opts.credentials = "same-origin";
    opts.headers = Object.assign({ "X-CSRF-Token": token, "Accept": "application/json" }, opts.headers || {});
    return fetch(url, opts);
  };

  /* Confirm dialogs: <form data-confirm="..."> and <button data-confirm-click="..."> */
  document.addEventListener("submit", function (e) {
    var msg = e.target.getAttribute && e.target.getAttribute("data-confirm");
    var btn = e.submitter;
    var bmsg = btn && btn.getAttribute("data-confirm-click");
    if ((bmsg && !window.confirm(bmsg)) || (msg && !window.confirm(msg))) {
      e.preventDefault();
    }
  });

  /* Toast dismiss. */
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("[data-dismiss]");
    if (b) { var t = b.closest(".toast"); if (t) { t.remove(); } }
  });
})();
