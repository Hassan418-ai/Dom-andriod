/* Password vault: AES-GCM encrypts the IPA; each password unlocks it through PBKDF2. Runs in the browser. */
(function (root) {
  var ITER = 150000;
  var enc = new TextEncoder();

  function b64(buf) {
    var b = new Uint8Array(buf), s = '', i;
    for (i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function unb64(str) {
    var s = atob(str), b = new Uint8Array(s.length), i;
    for (i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
    return b;
  }
  function rand(n) { return crypto.getRandomValues(new Uint8Array(n)); }

  async function passKey(password, salt, iter) {
    var m = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' },
      m, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  async function createVault(bytes, passwords, fileName) {
    var K = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    var iv = rand(12);
    var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, K, bytes);
    var raw = await crypto.subtle.exportKey('raw', K);
    var slots = [];
    for (var i = 0; i < passwords.length; i++) {
      var salt = rand(16), siv = rand(12);
      var W = await passKey(passwords[i], salt, ITER);
      var wk = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: siv }, W, raw);
      slots.push({ salt: b64(salt), iv: b64(siv), wk: b64(wk) });
    }
    return { v: 1, iter: ITER, name: fileName || 'AutoSendKeyboard.ipa', iv: b64(iv), ct: b64(ct), slots: slots };
  }

  async function openVault(vault, password) {
    for (var i = 0; i < vault.slots.length; i++) {
      var s = vault.slots[i];
      try {
        var W = await passKey(password, unb64(s.salt), vault.iter);
        var raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(s.iv) }, W, unb64(s.wk));
        var K = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
        var pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(vault.iv) }, K, unb64(vault.ct));
        return new Uint8Array(pt);
      } catch (e) { /* not this password's slot */ }
    }
    return null;
  }

  var api = { createVault: createVault, openVault: openVault };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.VaultCrypto = api;
})(typeof window !== 'undefined' ? window : globalThis);
