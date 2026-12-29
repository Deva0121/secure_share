/* Share a secret: keep the value hidden unless asked, and keep "What happens next" true to the form. */
(function () {
  "use strict";
  var form = document.getElementById("compose");
  if (!form) { return; }
  var value = document.getElementById("value");
  var show = document.getElementById("show-value");
  var note = document.getElementById("value-note");
  var slip = document.getElementById("slip");

  function setShown(on) {
    value.classList.toggle("shown", on);
    show.textContent = on ? "Hide" : "Show";
    show.setAttribute("aria-pressed", String(on));
  }
  show.hidden = false;
  show.addEventListener("click", function () { setShown(!value.classList.contains("shown")); });
  /* Never leave it readable on a screen nobody is looking at. */
  window.addEventListener("blur", function () { setShown(false); });
  form.addEventListener("submit", function () { setShown(false); });

  function step(name, on) { slip.querySelector('[data-step="' + name + '"]').hidden = !on; }
  function text(id, t) { document.getElementById(id).textContent = t; }

  function sync() {
    var f = form.elements;
    var who = f.recipients.value.split(/[\s,;]+/).filter(Boolean);
    text("slip-who", who.length === 1 ? who[0] : who.length ? who.length + " people" : "The people you name");
    step("ask", f.require_approval.checked);
    step("open", !f.require_approval.checked);
    step("pin", f.generate_pin.checked || f.pin.value !== "");
    step("fresh", f.require_fresh_auth.checked);
    text("slip-times", f.one_time.checked ? "once" : "as often as they need");
    text("slip-seconds", f.view_seconds.value);
    text("slip-minutes", f.expires_minutes.value);
    document.getElementById("slip-sooner").hidden = !f.one_time.checked;
    f.pin.disabled = f.generate_pin.checked;
    note.textContent = f.type.value === "password"
      ? "Passwords are never inspected. Every other type is."
      : "The antivirus checks this before it's shared. It's inspected in memory and never written to disk unencrypted.";
  }
  form.addEventListener("input", sync);
  form.addEventListener("change", sync);
  sync();
})();
