// Older Safari lacks Response.prototype.bytes, which pdf.js uses.
if (typeof Response !== "undefined" && !Response.prototype.bytes) {
  Response.prototype.bytes = async function () { return new Uint8Array(await this.arrayBuffer()); };
}
// Korean character maps ship as one JSON file (binary .bcmap files can't be served here).
// pdf.js asks for "<cMapUrl><name>.bcmap"; answer those requests from that file.
(function () {
  var realFetch = self.fetch.bind(self), table = null;
  function load() {
    if (!table) table = realFetch(new URL("./cmaps.json", import.meta.url).href).then(function (r) { if (!r.ok) throw new Error("cmaps"); return r.json(); });
    return table;
  }
  self.fetch = async function (input, init) {
    var url = typeof input === "string" ? input : (input && input.url) || "";
    var m = /\/cmaps\/([A-Za-z0-9-]+)\.bcmap$/.exec(url);
    if (!m) return realFetch(input, init);
    var t = await load();
    if (!t[m[1]]) return new Response(null, { status: 404, statusText: "Not Found" });
    var bin = atob(t[m[1]]), u8 = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return new Response(u8, { status: 200 });
  };
})();
