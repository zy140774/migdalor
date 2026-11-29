/* Migdalor storage: everything lives on the device in IndexedDB. Nothing is sent to a server. */
(function (g) {
  "use strict";
  var NAME = "migdalor", VER = 1, STORES = ["clients", "alerts", "cves", "editions", "sendlog", "kv"];
  var dbp = null;

  function open() {
    if (dbp) return dbp;
    dbp = new Promise(function (resolve, reject) {
      var req = indexedDB.open(NAME, VER);
      req.onupgradeneeded = function () { var db = req.result; STORES.forEach(function (s) { if (!db.objectStoreNames.contains(s)) db.createObjectStore(s) }) };
      req.onsuccess = function () { var db = req.result; db.onversionchange = function () { db.close() }; resolve(db) };
      req.onerror = function () { reject(req.error) };
      req.onblocked = function () { reject(new Error("blocked")) };
    });
    return dbp;
  }
  function tx(stores, mode, fn) {
    return open().then(function (db) {
      return new Promise(function (resolve, reject) {
        var t = db.transaction(stores, mode), out;
        t.oncomplete = function () { resolve(out) };
        t.onerror = function () { reject(t.error) };
        t.onabort = function () { reject(t.error || new Error("abort")) };
        out = fn(t);
      });
    });
  }
  function all(store) {
    return tx([store], "readonly", function (t) {
      var res = {}, os = t.objectStore(store), req = os.openCursor();
      req.onsuccess = function () { var c = req.result; if (c) { res[c.key] = c.value; c.continue() } };
      return res;
    });
  }
  function get(store, key) {
    return tx([store], "readonly", function (t) { var box = {}; var r = t.objectStore(store).get(key); r.onsuccess = function () { box.v = r.result }; return box }).then(function (b) { return b.v });
  }
  function put(store, key, val) { return tx([store], "readwrite", function (t) { t.objectStore(store).put(val, key) }) }
  function putMany(store, map) { return tx([store], "readwrite", function (t) { var os = t.objectStore(store); Object.keys(map).forEach(function (k) { os.put(map[k], k) }) }) }
  function del(store, key) { return tx([store], "readwrite", function (t) { t.objectStore(store).delete(key) }) }
  function clear(store) { return tx([store], "readwrite", function (t) { t.objectStore(store).clear() }) }
  function clearAll() { return tx(STORES, "readwrite", function (t) { STORES.forEach(function (s) { t.objectStore(s).clear() }) }) }
  function persist() { try { return navigator.storage && navigator.storage.persist ? navigator.storage.persist() : Promise.resolve(false) } catch (e) { return Promise.resolve(false) } }
  function estimate() { try { return navigator.storage && navigator.storage.estimate ? navigator.storage.estimate() : Promise.resolve(null) } catch (e) { return Promise.resolve(null) } }

  g.MigStore = { open: open, all: all, get: get, put: put, putMany: putMany, del: del, clear: clear, clearAll: clearAll, persist: persist, estimate: estimate,
    kvGet: function (k) { return get("kv", k) }, kvSet: function (k, v) { return put("kv", k, v) } };
})(typeof globalThis !== "undefined" ? globalThis : this);
