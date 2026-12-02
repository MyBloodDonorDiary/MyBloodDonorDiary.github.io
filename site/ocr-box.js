// Runs tesseract.js inside a sandboxed frame. Receives cleaned-up page images, returns their text.
(function () {
  "use strict";
  var worker = null;
  function abs(p) { return new URL(p, location.href).href; }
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
    if (e.source !== parent) return;
    var m = e.data || {};
    if (m.op !== "ocr") return;
    try {
      var w = await getWorker();
      await w.setParameters({ tessedit_pageseg_mode: String(m.psm || "4") });
      var r = await w.recognize(new Blob([m.png], { type: "image/png" }));
      parent.postMessage({ id: m.id, res: { ok: true, text: String((r && r.data && r.data.text) || "").slice(0, 20000) } }, "*");
    } catch (err) {
      parent.postMessage({ id: m.id, res: { ok: false, code: err && err.message === "ocr_load" ? "ocr_load" : "read_failed" } }, "*");
    }
  });
  parent.postMessage({ ready: !!window.Tesseract, code: window.Tesseract ? "" : "ocr_load" }, "*");
})();
