/* 密碼頁和解密。這個檔會公開，不要寫進車名或場域名。
   其他檔案都加密過，檔名也是亂碼。密碼只在這台裝置上使用，不會送出去。格式見 ../build.mjs */
'use strict';
(() => {
  const VER = '5dbcbb64';                                           // 產生網站時換成版本
  const app = document.getElementById('app'), S = window.crypto && crypto.subtle, enc = new TextEncoder(), SHA = { name: 'HMAC', hash: 'SHA-256' };
  const hex = u => [...u].map(b => b.toString(16).padStart(2, '0')).join(''), raw = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const el = (tag, attrs, ...kids) => { const e = document.createElement(tag); Object.entries(attrs || {}).forEach(([k, v]) => e.setAttribute(k, v)); e.append(...kids); return e; };
  class WrongKey extends Error {}

  /** 下載一個檔。20 秒沒有回應就重來，最多三次 */
  async function pull(file) {
    for (let n = 1; ; n++) {
      const stop = new AbortController(), t = setTimeout(() => stop.abort(), 20000);
      try {
        const r = await fetch(file, { cache: 'no-cache', signal: stop.signal });
        if (r.status === 404) throw new WrongKey('找不到檔案');
        if (!r.ok) throw new Error('下載失敗（' + r.status + '）');
        return new Uint8Array(await r.arrayBuffer());
      } catch (e) {
        if (e instanceof WrongKey) throw e;
        if (n >= 3) throw stop.signal.aborted ? new Error('網路沒有回應，請確認網路後再試') : e;
        await new Promise(ok => setTimeout(ok, 700 * n));
      } finally { clearTimeout(t); }
    }
  }
  const toMaster = async (pw, K) => new Uint8Array(await S.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: raw(K.salt), iterations: K.iterations }, await S.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']), 256));
  async function open(master) {
    const root = await S.importKey('raw', master, SHA, false, ['sign']), [e, m, n] = await Promise.all(['encrypt', 'mac', 'name'].map(async x => new Uint8Array(await S.sign('HMAC', root, enc.encode(x)))));
    const aes = await S.importKey('raw', e, 'AES-CBC', false, ['decrypt']), mac = await S.importKey('raw', m, SHA, false, ['verify']), nam = await S.importKey('raw', n, SHA, false, ['sign']);
    return async path => {
      const name = enc.encode(path), u = await pull('d/' + hex(new Uint8Array(await S.sign('HMAC', nam, name)).subarray(0, 16)) + '.bin');
      if (u.length < 64) throw new Error('下載中斷，請再試一次');
      const body = u.subarray(0, u.length - 32), seal = new Uint8Array(32 + name.length);
      seal.set(new Uint8Array(await S.digest('SHA-256', body)));
      seal.set(name, 32);
      if (!await S.verify('HMAC', mac, u.subarray(u.length - 32), seal)) throw new Error('檔案不完整，請重新整理再試');
      return S.decrypt({ name: 'AES-CBC', iv: u.subarray(0, 16) }, aes, u.subarray(16, u.length - 32));
    };
  }

  /** 密碼對了就開始。keep：先記住，後面不管哪一步出錯，重新整理都不用再輸入 */
  async function start(read, keep) {
    const ver = new TextDecoder().decode(await read('version.txt'));
    if (keep) keep();
    let once = true;
    try { once = !sessionStorage.getItem('swap' + VER); sessionStorage.setItem('swap' + VER, '1'); } catch (e) { once = false; }
    if (ver !== VER && once) { location.reload(); return new Promise(() => {}); }      // 這一頁是舊的，換成新版
    const url = URL.createObjectURL(new Blob([await read('app.js')], { type: 'text/javascript' }));
    await new Promise((ok, no) => { const s = el('script', { src: url }); s.onload = ok; s.onerror = no; document.body.append(s); });
    URL.revokeObjectURL(url);
    if (!window.Fleet) throw new Error('沒有載入完整，請重新整理');
    await window.Fleet.start(app, read);
    document.body.classList.remove('gate');
  }
  function stop(title, text) {
    const b = el('button', { class: 'btn', type: 'button' }, '重新整理');
    b.onclick = () => location.reload();
    app.replaceChildren(el('div', { class: 'stop' }, el('h1', {}, title), el('p', {}, text), el('p', {}, b)));
  }

  function form(K, store) {
    document.body.classList.add('gate');
    const input = el('input', { type: 'password', id: 'pw', autocomplete: 'current-password', autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false', enterkeyhint: 'go', required: '' });
    const show = el('input', { type: 'checkbox' }), go = el('button', { class: 'btn main', type: 'submit' }, '開啟'), say = el('p', { class: 'say', role: 'status' });
    show.onchange = () => { input.type = show.checked ? 'text' : 'password'; };
    const f = el('form', { class: 'lock' }, el('label', { for: 'pw' }, '請輸入密碼'), input, el('label', { class: 'tick' }, show, '顯示密碼'), go, say);
    f.onsubmit = async ev => {
      ev.preventDefault();
      if (go.disabled) return;
      go.disabled = true;
      say.className = 'say';
      say.textContent = '檢查密碼中…';
      try {
        const m = await toMaster(input.value.trim(), K);
        await start(await open(m), () => { say.textContent = '密碼正確，打開中…'; try { sessionStorage.setItem(store, hex(m)); } catch (e) { /* 不能存就下次再輸入 */ } });
      } catch (e) {
        go.disabled = false;
        say.className = 'say bad';
        say.textContent = e instanceof WrongKey ? '密碼不對，請再試一次。' : '打不開：' + e.message;
        input.select();
      }
    };
    app.replaceChildren(el('div', { class: 'front' }, el('div', { class: 'face' }, el('p', {}, '工業技術研究院'), el('p', {}, '生物機電與環境科技中心'), el('h1', {}, '車隊架構'), el('p', { class: 'sub' }, '架構、資料庫、實測數據、修改紀錄')), f));
    if (matchMedia('(pointer: fine)').matches) input.focus();
  }

  (async () => {
    if (!S) return stop('這個網址不能解密', '請用 https 開頭的網址，或換新版的瀏覽器。');
    try {
      const r = await fetch('key.json', { cache: 'no-cache' });
      if (!r.ok) throw new Error('讀不到設定檔（' + r.status + '）');
      const K = await r.json(), store = 'fleet-' + K.salt;
      let kept = null;
      try { kept = sessionStorage.getItem(store); } catch (e) { /* 同上 */ }
      if (kept) try { return await start(await open(Uint8Array.from(kept.match(/../g), x => parseInt(x, 16)))); } catch (e) { if (!(e instanceof WrongKey)) throw e; }
      form(K, store);
    } catch (e) { stop('載入失敗', e.message); }
  })();
})();
