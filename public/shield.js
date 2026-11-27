/* Cesspronet shield: deters casual inspection on customer pages (not admin). Deterrent only; real protection is server-side. */
(function () {
  "use strict";
  var armed = false, locked = false;
  function msg() { try { console.clear(); console.log("%cSTOP", "color:#e11d48;font:800 42px sans-serif"); console.log("This is a protected platform. Inspecting or tampering with it is monitored and may be prosecuted."); } catch (e) {} }
  function lock() {
    if (locked || !armed) return; locked = true;
    try { window.fetch = function () { return Promise.reject(new Error("blocked")); }; window.XMLHttpRequest = function () { throw new Error("blocked"); }; } catch (e) {}
    function paint() {
      var d = document.documentElement;
      d.innerHTML = '<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Protected</title></head><body style="margin:0;background:#070c19;color:#fff;font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;text-align:center;padding:24px"><div><h1 style="font-size:22px;margin:0 0 8px">Developer tools are not allowed</h1><p style="color:#9fb0d0;margin:0">Close them and refresh this page to continue.</p></div></body>';
    }
    paint();
    try { new MutationObserver(function () { if (!document.getElementById("sx-locked") && document.body && document.body.children.length !== 1) paint(); }).observe(document.documentElement, { childList: true, subtree: true }); } catch (e) {}
  }
  function block(e) { if (armed) { e.preventDefault(); e.stopPropagation(); return false; } }
  document.addEventListener("contextmenu", block, true);
  document.addEventListener("dragstart", block, true);
  document.addEventListener("keydown", function (e) {
    if (!armed) return;
    var k = (e.key || "").toLowerCase(), c = e.ctrlKey || e.metaKey;
    if (e.keyCode === 123 || (c && e.shiftKey && "ijckm".indexOf(k) > -1) || (c && (k === "u" || k === "s")) || (e.metaKey && e.altKey && "iuj".indexOf(k) > -1)) { e.preventDefault(); e.stopPropagation(); }
  }, true);
  function open() {
    if (!armed || locked) return;
    var fine = window.matchMedia && matchMedia("(pointer:fine)").matches;
    if (fine && window.outerHeight - window.innerHeight > 260) return lock();   // width is ignored on purpose: browser side panels would lock real customers
    var seen = false, el = new Image();
    Object.defineProperty(el, "id", { get: function () { seen = true; return ""; } });
    console.debug(el); console.clear();
    if (seen) lock();
  }
  function arm() { armed = true; msg(); open(); setInterval(open, 600); window.addEventListener("resize", open); }
  // Admins are exempt, verified by the server (editing local storage cannot fake it).
  var tok = ""; try { var s = JSON.parse(localStorage.getItem("sx_session") || "null"); tok = (s && s.token) || ""; } catch (e) {}
  if (!tok) return arm();
  var done = false, t = setTimeout(function () { if (!done) { done = true; arm(); } }, 2500);
  fetch("/api", { method: "POST", headers: { "Content-Type": "text/plain" }, body: JSON.stringify({ action: "accountMe", token: tok }) })
    .then(function (r) { return r.json(); })
    .then(function (d) { if (done) return; done = true; clearTimeout(t); if (d && d.ok && d.user && d.user.role === "admin") return; arm(); })
    .catch(function () { if (!done) { done = true; clearTimeout(t); arm(); } });
})();
