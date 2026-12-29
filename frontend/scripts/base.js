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

  /* Confirm before anything that can't be undone:
     <form data-confirm="Question? What happens."> or <button data-confirm-click="Question? What happens."> */
  function ask(message, action, go) {
    var cut = message.indexOf("?") + 1;
    var box = document.createElement("dialog");
    if (!box.showModal) { if (window.confirm(message)) { go(); } return; }
    function add(parent, tag, cls, text) { var e = document.createElement(tag); if (cls) { e.className = cls; } e.textContent = text; parent.appendChild(e); return e; }
    box.className = "dialog";
    box.setAttribute("aria-labelledby", "dialog-title");
    add(box, "h2", "", message.slice(0, cut)).id = "dialog-title";
    add(box, "p", "", message.slice(cut).trim());
    var row = add(box, "div", "row", "");
    var cancel = add(row, "button", "btn", "Cancel");
    var ok = add(row, "button", "btn btn-destroy", action);
    cancel.type = ok.type = "button";
    cancel.addEventListener("click", function () { box.close(); });
    ok.addEventListener("click", function () { box.close(); go(); });
    box.addEventListener("click", function (e) { if (e.target === box) { box.close(); } });
    box.addEventListener("close", function () { box.remove(); });
    document.body.appendChild(box);
    box.showModal();
    cancel.focus();
  }
  document.addEventListener("submit", function (e) {
    var form = e.target, btn = e.submitter;
    if (form.confirmed) { form.confirmed = false; return; }
    var msg = (btn && btn.getAttribute("data-confirm-click")) || form.getAttribute("data-confirm");
    if (!msg) { return; }
    e.preventDefault();
    ask(msg, btn ? btn.textContent.trim() : "Continue", function () { form.confirmed = true; form.requestSubmit(btn || undefined); });
  });

  /* Toast dismiss. */
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("[data-dismiss]");
    if (b) { var t = b.closest(".toast"); if (t) { t.remove(); } }
  });
})();
