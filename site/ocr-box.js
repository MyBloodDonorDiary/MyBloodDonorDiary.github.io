// Runs tesseract.js inside a sandboxed frame. Receives cleaned-up page images, returns their text.
(function () {
  "use strict";
  // refuse to run unless this page is really inside the app's sandboxed frame (opaque origin, framed)
  var APP = new URL(location.href).origin;
  if (self.origin !== "null" || window.parent === window) { document.documentElement.textContent = ""; return; }
  var worker = null;
  function abs(p) { return new URL(p, location.href).href; }
  // load the engine only after the sandbox check above passed
  var engine = new Promise(function (resolve) {
    var sc = document.createElement("script"); sc.src = "vendor/tesseract/tesseract.min.js";
    sc.onload = function () { resolve(!!window.Tesseract); }; sc.onerror = function () { resolve(false); };
    document.head.appendChild(sc);
  });
  async function getWorker() {
    if (worker) return worker;
    if (!window.Tesseract) throw new Error("ocr_load");
    worker = await Tesseract.createWorker("eng", 1, {
      workerPath: abs("vendor/tesseract/worker.min.js"), corePath: abs("vendor/tesseract/core"), langPath: abs("vendor/tesseract/lang"),
      gzip: true, cacheMethod: "none", logger: function () {}, errorHandler: function () {}
    });
    return worker;
  }
  window.addEventListener("message", async function (e) {
    if (e.source !== parent || e.origin !== APP) return;
    var m = e.data || {};
    if (m.op !== "ocr") return;
    try {
      if (!(await engine)) throw new Error("ocr_load");
      var w = await getWorker();
      await w.setParameters({ tessedit_pageseg_mode: String(m.psm || "4") });
      var r = await w.recognize(new Blob([m.png], { type: "image/png" }));
      parent.postMessage({ id: m.id, res: { ok: true, text: String((r && r.data && r.data.text) || "").slice(0, 20000) } }, APP);
    } catch (err) {
      parent.postMessage({ id: m.id, res: { ok: false, code: err && err.message === "ocr_load" ? "ocr_load" : "read_failed" } }, APP);
    }
  });
  engine.then(function (ok) { parent.postMessage({ ready: ok, code: ok ? "" : "ocr_load" }, APP); });
})();
