/* Files: one request per file, so each has its own progress, scan result and error. Without JavaScript the
   form still works as a normal upload. */
(function () {
  "use strict";
  var form = document.getElementById("upload");
  if (!form || !window.FormData || !window.DataTransfer) { return; }
  var input = document.getElementById("files");
  var drop = document.getElementById("drop");
  var list = document.getElementById("queue");
  var send = document.getElementById("send");
  var max = Number(form.getAttribute("data-max-bytes"));
  var maxFiles = Number(form.getAttribute("data-max-files"));
  var engine = form.getAttribute("data-engine");
  var token = document.querySelector('meta[name="csrf-token"]').getAttribute("content");
  var items = [];
  var busy = false;
  form.classList.add("js-drop");
  input.required = false;

  function size(n) {
    var u = ["B", "KB", "MB", "GB"], i = 0;
    while (n >= 1024 && i < 3) { n /= 1024; i += 1; }
    return (i ? n.toFixed(1).replace(/\.0$/, "") : n) + " " + u[i];
  }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) { e.className = cls; } if (text) { e.textContent = text; } return e; }
  function say(it, text, cls) { it.state.textContent = text; it.row.className = cls || ""; }

  function add(files) {
    Array.prototype.forEach.call(files, function (f) {
      if (items.length >= maxFiles) { return; }
      var it = { file: f, row: el("li"), state: el("span", "state"), done: false };
      it.row.appendChild(el("span", "name", f.name));
      it.remove = el("button", "text-btn", "Remove");
      it.remove.type = "button";
      it.remove.setAttribute("aria-label", "Remove " + f.name);
      it.remove.addEventListener("click", function () { items.splice(items.indexOf(it), 1); it.row.remove(); list.hidden = !items.length; });
      it.row.appendChild(it.remove);
      it.row.appendChild(it.state);
      say(it, size(f.size));
      if (f.size > max) { it.done = true; say(it, "Too large. The limit is " + size(max) + ".", "bad"); }
      if (f.size === 0) { it.done = true; say(it, "This file is empty, so it can't be shared.", "bad"); }
      items.push(it);
      list.appendChild(it.row);
    });
    list.hidden = !items.length;
    input.value = "";
  }

  function upload(it) {
    return new Promise(function (resolve) {
      var data = new FormData();
      data.append("recipients", form.elements.recipients.value);
      data.append("expires_hours", form.elements.expires_hours.value);
      data.append("files", it.file, it.file.name);
      var bar = el("progress");
      bar.max = 100; bar.value = 0;
      bar.setAttribute("aria-label", "Uploading " + it.file.name);
      it.row.appendChild(bar);
      it.remove.hidden = true;
      var x = new XMLHttpRequest();
      x.open("POST", form.action);
      x.setRequestHeader("X-CSRF-Token", token);
      x.setRequestHeader("Accept", "application/json");
      x.upload.onprogress = function (e) { if (e.lengthComputable) { bar.value = e.loaded / e.total * 100; say(it, "Uploading " + size(e.loaded) + " of " + size(e.total)); } };
      x.upload.onload = function () { bar.removeAttribute("value"); say(it, engine + " is scanning it. Large files can take a few minutes."); };
      function end(text, ok, fatal) { bar.remove(); it.done = ok || !fatal; it.ok = ok; it.remove.hidden = ok; say(it, text, ok ? "good" : "bad"); resolve(!fatal); }
      x.onload = function () {
        var r = null;
        try { r = JSON.parse(x.responseText); } catch (e) { r = null; }
        if (r && r.results && r.results[0]) { end(r.results[0].message, r.results[0].ok, false); }
        else if (r && r.error) { end(r.error, false, true); }
        else { end(x.status === 413 ? "This file is larger than the limit." : "The upload didn't finish. Reload the page and try again.", false, true); }
      };
      x.onerror = function () { end("The connection was lost. Check it and try again.", false, true); };
      x.send(data);
    });
  }

  input.addEventListener("change", function () { if (!busy) { add(input.files); } });
  ["dragenter", "dragover"].forEach(function (n) { drop.addEventListener(n, function (e) { e.preventDefault(); drop.classList.add("over"); }); });
  ["dragleave", "drop"].forEach(function (n) { drop.addEventListener(n, function (e) { e.preventDefault(); drop.classList.remove("over"); }); });
  drop.addEventListener("drop", function (e) { if (!busy) { add(e.dataTransfer.files); } });

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var todo = items.filter(function (it) { return !it.done; });
    if (busy) { return; }
    if (!todo.length) { input.focus(); drop.classList.add("over"); return; }
    busy = true; send.disabled = true; send.textContent = "Sharing";
    todo.reduce(function (p, it) { return p.then(function (go) { return go ? upload(it) : false; }); }, Promise.resolve(true)).then(function () {
      busy = false; send.disabled = false; send.textContent = "Scan and share";
      if (items.length && items.every(function (it) { return it.ok; })) { window.setTimeout(function () { window.location.reload(); }, 1800); }
    });
  });
  window.addEventListener("beforeunload", function (e) { if (busy) { e.preventDefault(); } });
})();
