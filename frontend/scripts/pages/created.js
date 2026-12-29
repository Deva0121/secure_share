/* Copy the access key. Without clipboard access, one click on the key still selects all of it. */
(function () {
  "use strict";
  var btn = document.getElementById("copy-key");
  var key = document.getElementById("access-key");
  if (!btn || !key || !navigator.clipboard || !window.isSecureContext) { return; }
  btn.hidden = false;
  btn.addEventListener("click", function () {
    navigator.clipboard.writeText(key.textContent).then(function () { btn.textContent = "Copied"; })
      .catch(function () { btn.textContent = "Couldn't copy. Select it instead."; });
  });
})();
