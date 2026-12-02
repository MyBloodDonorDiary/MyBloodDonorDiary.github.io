// Reads a 헌혈확인증명서 PDF inside a sandboxed frame with a self-hosted pdf.js (no eval, no XFA, no scripting).
// The frame has an opaque origin, so even a pdf.js exploit cannot reach the diary's storage or keys,
// and its CSP only allows talking to this site. It returns plain text rows to the page.
// refuse to run unless this page is really inside the app's sandboxed frame (opaque origin, framed)
const APP = new URL(location.href).origin;
const boxed = self.origin === "null" && window.parent !== window;
let pdfjs = null;
async function load() {
  if (pdfjs) return pdfjs;
  await import("./pdf/shim.js");
  await import("./pdf/pdf.worker.min.js"); // defines globalThis.pdfjsWorker (in-thread worker)
  pdfjs = await import("./pdf/pdf.min.js");
  return pdfjs;
}

async function read(buf, pw) {
  var task = null;
  try {
    await load();
    task = pdfjs.getDocument({
      data: new Uint8Array(buf), password: pw, isEvalSupported: false, disableFontFace: true, useSystemFonts: false,
      enableXfa: false, stopAtErrors: false, cMapUrl: new URL("./pdf/cmaps/", location.href).href, cMapPacked: true, useWorkerFetch: true
    });
    var doc = await task.promise, pages = Math.min(doc.numPages, 30), rows = [];
    for (var p = 1; p <= pages; p++) {
      var page = await doc.getPage(p), tc = await page.getTextContent();
      var items = tc.items.filter(function (it) { return it && typeof it.str === "string" && it.str.trim() !== ""; })
        .map(function (it) { return { s: it.str, x: it.transform[4], y: it.transform[5], h: Math.abs(it.transform[3]) || 8 }; });
      items.sort(function (a, b) { return b.y - a.y || a.x - b.x; });
      var line = [], ly = null, lh = 8;
      items.forEach(function (it) {
        if (ly !== null && Math.abs(it.y - ly) > Math.max(3, lh * 0.45)) { rows.push(line.sort(function (a, b) { return a.x - b.x; }).map(function (t) { return t.s; }).join(" ")); line = []; }
        if (!line.length) { ly = it.y; lh = it.h; }
        line.push(it);
      });
      if (line.length) rows.push(line.sort(function (a, b) { return a.x - b.x; }).map(function (t) { return t.s; }).join(" "));
      page.cleanup();
    }
    await task.destroy();
    return { ok: true, rows: rows, pages: pages };
  } catch (err) {
    var code = "read_failed";
    if (err && err.name === "PasswordException") code = err.code === 2 ? "wrong_password" : "need_password";
    else if (err && err.name === "InvalidPDFException") code = "not_pdf";
    try { if (task) await task.destroy(); } catch (x) {}
    return { ok: false, code: code };
  }
}
if (boxed) window.addEventListener("message", async function (e) {
  if (e.source !== parent || e.origin !== APP) return;
  var m = e.data || {};
  if (m.op !== "pdf") return;
  var r = await read(m.buf, typeof m.pw === "string" ? m.pw : "");
  parent.postMessage({ id: m.id, res: r }, APP);
});
if (boxed) parent.postMessage({ ready: true }, APP);
