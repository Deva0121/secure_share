/* Timed reveal: countdown, hide on tab switch, destroy + lock POST at zero, audited copy. */
(function () {
  "use strict";
  var box = document.getElementById("reveal");
  if (!box) { return; }
  var total = parseInt(box.getAttribute("data-seconds"), 10) || 30;
  var lockUrl = box.getAttribute("data-lock-url");
  var copiedUrl = box.getAttribute("data-copied-url");
  var closedUrl = box.getAttribute("data-closed-url");
  var valueEl = document.getElementById("secret-value");
  var numEl = document.getElementById("countdown");
  var meter = document.getElementById("meter");
  var copyBtn = document.getElementById("copy-btn");
  var deadline = Date.now() + total * 1000;
  var done = false;
  var maskBtn = document.getElementById("mask-btn");
  var masked = false;   /* chosen by the person; looking away masks it as well */
  var away = false;
  var copiedValue = null;

  if (meter && meter.animate) {
    meter.animate([{ transform: "scaleX(1)" }, { transform: "scaleX(0)" }], { duration: total * 1000, fill: "forwards", easing: "linear" });
  }

  function destroy() {
    if (done) { return; }
    done = true;
    if (valueEl) { valueEl.textContent = ""; }
    box.classList.add("destroyed");
    clearClipboard();
    window.ssFetch(lockUrl).catch(function () {}).then(function () { window.location.replace(closedUrl); });
  }

  function clearClipboard() {
    if (copiedValue === null || !navigator.clipboard) { return; }
    /* Only overwrite if we can't read it, or it still holds our value. */
    var v = copiedValue;
    copiedValue = null;
    if (navigator.clipboard.readText) {
      navigator.clipboard.readText().then(function (cur) {
        if (cur === v) { navigator.clipboard.writeText(""); }
      }).catch(function () { navigator.clipboard.writeText("").catch(function () {}); });
    } else {
      navigator.clipboard.writeText("").catch(function () {});
    }
  }

  function tick() {
    var left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
    if (numEl) {
      numEl.textContent = String(left);
      if (left <= 5) { numEl.parentNode.classList.add("low"); }
    }
    if (left <= 0) { destroy(); return; }
    window.setTimeout(tick, 250);
  }
  tick();

  function paint() { box.classList.toggle("concealed", masked || away); }
  if (maskBtn) {
    maskBtn.hidden = false;
    maskBtn.addEventListener("click", function () {
      masked = !masked;
      maskBtn.textContent = masked ? "Show" : "Hide";
      maskBtn.setAttribute("aria-pressed", String(masked));
      paint();
    });
  }
  document.addEventListener("visibilitychange", function () {
    away = document.hidden; paint();
  });
  window.addEventListener("blur", function () { away = true; paint(); });
  window.addEventListener("focus", function () { away = false; paint(); });
  window.addEventListener("pagehide", function () { if (valueEl) { valueEl.textContent = ""; } });

  if (copyBtn && navigator.clipboard && window.isSecureContext) {
    copyBtn.hidden = false;
    copyBtn.addEventListener("click", function () {
      var v = valueEl ? valueEl.textContent : "";
      window.ssFetch(copiedUrl).then(function (r) {
        if (!r.ok) { throw new Error("denied"); }
        return navigator.clipboard.writeText(v);
      }).then(function () {
        copiedValue = v;
        copyBtn.querySelector("span").textContent = "Copied";
        window.setTimeout(clearClipboard, 30000);
      }).catch(function () { copyBtn.disabled = true; });
    });
  }
})();
