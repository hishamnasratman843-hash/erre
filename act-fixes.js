/* =====================================================================
   ACT FIXES
   1) شبكة حالات الأجهزة (متاح / محجوز / مباع / صيانة) + زر «بيع» في بيع ومشتريات التلفونات
   2) شبكة أمان لزر الرجوع في أقسام «المزيد»
   3) حفظ احتياطي: تنبيه لو تعذر الحفظ
===================================================================== */
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const esc = v => String(v == null ? '' : v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const uid = () => { try { return (window.actProUtil && window.actProUtil.uid && window.actProUtil.uid()) || 'guest'; } catch (_) { return 'guest'; } };
  const SKEY = () => 'actPhoneManager_devstatus_' + uid();
  const STATUS = { available: ['متاح', 't-ok'], reserved: ['محجوز', 't-warn'], sold: ['مباع', 't-gray'], repair: ['صيانة', 't-bad'] };
  const FILTERS = [['all', 'الكل'], ['available', 'متاح'], ['reserved', 'محجوز'], ['sold', 'مباع'], ['repair', '🔧 صيانة']];

  function readMap() { try { const v = JSON.parse(localStorage.getItem(SKEY()) || '{}'); return v && typeof v === 'object' && !Array.isArray(v) ? v : {}; } catch (_) { return {}; } }
  function saveMap(m) {
    const s = JSON.stringify(m);
    try { localStorage.setItem(SKEY(), s); } catch (_) { alert('مساحة التخزين ممتلئة. احذف بعض الصور القديمة.'); return false; }
    try { if (window.actSaveCloud) window.actSaveCloud(SKEY(), s); } catch (_) {}
    return true;
  }

  const LISTS = [
    { list: 'devices-list', prefix: 'device', edit: '.card-edit-button[data-id]', sell: true, bar: 'fx-flt-device' },
    { list: 'phone-purchases-list', prefix: 'purchase', edit: '.purchase-edit-button[data-id]', sell: false, bar: 'fx-flt-purchase' }
  ];
  const flt = { device: 'all', purchase: 'all' };

  function ensureBar(cfg, el) {
    let bar = $(cfg.bar);
    if (!bar) {
      bar = document.createElement('div'); bar.id = cfg.bar; bar.className = 'dv-chips dv-filters'; bar.dataset.fxFlt = cfg.prefix;
      bar.innerHTML = FILTERS.map(f => '<button type="button" class="dv-ch' + (f[0] === 'all' ? ' on' : '') + '" data-fx-f="' + f[0] + '">' + f[1] + ' <em>0</em></button>').join('');
      el.before(bar);
    }
    return bar;
  }

  function decorate(cfg) {
    const el = $(cfg.list); if (!el) return;
    const bar = ensureBar(cfg, el); const map = readMap();
    const counts = { all: 0, available: 0, reserved: 0, sold: 0, repair: 0 };
    el.querySelectorAll(':scope > article').forEach(art => {
      const btn = art.querySelector(cfg.edit); if (!btn) return;
      const id = btn.dataset.id; const key = cfg.prefix + ':' + id; const st = STATUS[map[key]] ? map[key] : 'available';
      counts.all++; counts[st]++;
      let row = art.querySelector('.fx-statrow');
      if (!row) {
        row = document.createElement('div'); row.className = 'fx-statrow';
        row.innerHTML = '<select class="dv-stat" data-fx-status="' + esc(key) + '" aria-label="حالة الجهاز">' + Object.keys(STATUS).map(k => '<option value="' + k + '">' + STATUS[k][0] + '</option>').join('') + '</select>' +
          (cfg.sell ? '<button type="button" class="fx-sell" data-fx-sell="' + esc(id) + '">🛒 بيع</button>' : '');
        const h3 = art.querySelector('h3'); if (h3) h3.after(row); else art.appendChild(row);
      }
      const sel = row.querySelector('select'); if (sel.value !== st) sel.value = st;
      const want = 'dv-stat ' + STATUS[st][1]; if (sel.className !== want) sel.className = want;
      if (!cfg.sell) {
        const tr = art.querySelector('[data-transfer-purchase]');
        if (tr && tr.dataset.fxRen !== '1') { tr.dataset.fxRen = '1'; tr.textContent = '🛒 بيع'; tr.title = 'نقل الجهاز إلى بيع التلفونات'; }
      }
      const hide = flt[cfg.prefix] !== 'all' && st !== flt[cfg.prefix];
      if (art.hidden !== hide) art.hidden = hide;
    });
    bar.querySelectorAll('[data-fx-f]').forEach(b => {
      const k = b.dataset.fxF; b.classList.toggle('on', flt[cfg.prefix] === k);
      const em = b.querySelector('em'); if (em && em.textContent !== String(counts[k])) em.textContent = counts[k];
    });
  }
  const decorateAll = () => LISTS.forEach(decorate);

  function watch() {
    let ok = true;
    LISTS.forEach(cfg => {
      const el = $(cfg.list); if (!el) { ok = false; return; }
      if (el.dataset.fxWatch) return; el.dataset.fxWatch = '1';
      new MutationObserver(() => decorate(cfg)).observe(el, { childList: true });
      decorate(cfg);
    });
    return ok;
  }

  document.addEventListener('click', e => {
    const t = e.target; if (!t || !t.closest) return;
    const f = t.closest('[data-fx-f]');
    if (f) { const bar = f.closest('[data-fx-flt]'); if (bar) { flt[bar.dataset.fxFlt] = f.dataset.fxF; decorateAll(); } return; }
    const sell = t.closest('[data-fx-sell]');
    if (sell) {
      e.preventDefault(); e.stopPropagation();
      let q = '';
      try { const U = window.actProUtil; const d = (U && U.saleDevices ? U.saleDevices() : []).find(x => String(x.id) === String(sell.dataset.fxSell)); if (d) q = String(d.serialNumber || d.serial || d.phoneName || ''); } catch (_) {}
      if (!q) { const art = sell.closest('article'); const h = art && art.querySelector('h3'); q = h ? h.textContent.trim() : ''; }
      if (window.actProOpen) {
        window.actProOpen('pos');
        setTimeout(() => { const i = $('pos-q'); if (i) { i.value = q; i.dispatchEvent(new Event('input', { bubbles: true })); } }, 150);
      } else { const n = $('nav-sales'); if (n) n.click(); }
    }
  }, true);

  document.addEventListener('change', e => {
    const t = e.target; if (!t || !t.matches || !t.matches('[data-fx-status]')) return;
    const m = readMap(); m[t.dataset.fxStatus] = t.value; if (saveMap(m)) decorateAll();
  });

  /* ---------- شبكة أمان لزر الرجوع: أي قسم داخل «المزيد» بدون زر رجوع موحّد ياخد واحد ---------- */
  const MORE_SECTIONS = ['customer-management-section', 'safe-overview-section', 'settings-section', 'training-section', 'accessories-section', 'general-reports-section', 'employees-section', 'wallet-section', 'day-close-section', 'account-section', 'independent-purchases-section'];
  function ensureBack() {
    MORE_SECTIONS.forEach(id => {
      const sec = $(id); if (!sec || sec.querySelector('.act-unified-back')) return;
      const b = document.createElement('button'); b.type = 'button'; b.className = 'act-extra-back act-unified-back'; b.dataset.fxBack = '1'; b.setAttribute('aria-label', 'رجوع إلى المزيد'); b.textContent = '→ رجوع';
      sec.prepend(b);
    });
  }
  document.addEventListener('click', e => {
    const b = e.target && e.target.closest && e.target.closest('[data-fx-back]'); if (!b) return;
    e.preventDefault();
    const sec = b.closest('section'); if (sec) sec.style.display = 'none';
    const n = $('nav-more'); if (n) n.click();
  }, true);

  function boot() { watch(); ensureBack(); decorateAll(); }
  let tries = 0; const iv = setInterval(() => { boot(); if (++tries > 30) clearInterval(iv); }, 700);
  ['act-user-data-ready', 'act-devices-data-updated', 'act-purchases-data-updated', 'act-sales-data-updated'].forEach(ev => window.addEventListener(ev, () => setTimeout(boot, 120)));
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();

/* ---------- صفحات الأدوات: ضبط المسافة تحت شريط التنقل + الرجوع لقسم «المزيد» ---------- */
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  let fromMore = false;
  function fitPage() {
    const page = $('pro-page'), nav = $('bottom-navigation'); if (!page) return;
    let top = 0, bot = 0;
    if (nav && nav.offsetParent !== null) {
      const r = nav.getBoundingClientRect(), vh = window.innerHeight;
      if (r.height > 0 && r.top < vh / 2) top = Math.max(0, Math.round(r.bottom));
      else if (r.height > 0) bot = Math.max(0, Math.round(vh - r.top));
    }
    page.style.setProperty('--fx-top', top + 'px'); page.style.setProperty('--fx-bot', bot + 'px');
  }
  const moreVisible = () => { const m = $('more-section'); return !!m && getComputedStyle(m).display !== 'none'; };
  function attach() {
    const page = $('pro-page'); if (!page) return false;
    if (page.dataset.fxObs) return true; page.dataset.fxObs = '1';
    new MutationObserver(() => {
      if (!page.hidden) { fromMore = fromMore || moreVisible(); fitPage(); return; }
      if (fromMore) { fromMore = false; setTimeout(() => { if (!moreVisible()) { const n = $('nav-more'); if (n) n.click(); } }, 200); }
    }).observe(page, { attributes: true, attributeFilter: ['hidden'] });
    return true;
  }
  document.addEventListener('click', e => {
    const t = e.target; if (!t || !t.closest) return;
    const m = $('more-section');
    if (m && m.contains(t) && t.closest('.act-more-item,[data-pro-tool],button,a,[role="button"]')) fromMore = true;
  }, true);
  window.addEventListener('resize', fitPage); window.addEventListener('orientationchange', () => setTimeout(fitPage, 200));
  let n = 0; const iv = setInterval(() => { if (attach() || ++n > 40) clearInterval(iv); }, 500);
})();

/* ---------- أقسام الأجهزة منفصلة تمامًا + تذكّر مكانك لو البرنامج كان شغال في الخلفية ----------
   - فتح البرنامج من جديد (بعد قفله) = الشاشة الرئيسية.
   - لو البرنامج كان شغال في الخلفية ورجعتله = تلاقيه في نفس القسم اللي كنت فيه. */
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const SS = { get: k => { try { return sessionStorage.getItem(k); } catch (_) { return null; } }, set: (k, v) => { try { sessionStorage.setItem(k, v); } catch (_) {} } };
  const SUB_TABS = { 'device-sale-tab': 'phone-sale-section', 'device-purchase-tab': 'phone-purchases-section', 'device-used-tab': 'phone-used-section', 'device-new-tab': 'phone-new-section' };

  /* قسم فرعي واحد بس ظاهر في الأجهزة */
  function enforceExclusive() {
    const activeTab = document.querySelector('.device-sub-tab.active'); if (!activeTab) return;
    const showId = SUB_TABS[activeTab.id]; if (!showId) return;
    Object.keys(SUB_TABS).forEach(tabId => {
      const sec = $(SUB_TABS[tabId]); if (!sec) return;
      if (SUB_TABS[tabId] !== showId && sec.style.display !== 'none') sec.style.display = 'none';
    });
    const cur = $(showId); if (cur && cur.style.display === 'none') cur.style.display = '';
  }
  document.addEventListener('click', e => {
    const t = e.target; if (!t || !t.closest) return;
    const tab = t.closest('.device-sub-tab');
    if (tab) { setTimeout(enforceExclusive, 60); setTimeout(enforceExclusive, 300); }
    if (!e.isTrusted) return;
    const nav = t.closest('.bottom-nav-button[id^="nav-"]');
    if (nav) { SS.set('actLastNav', nav.id); if (nav.id !== 'nav-devices') SS.set('actLastSub', ''); if (nav.id !== 'nav-more') SS.set('actLastMore', ''); }
    if (tab && SUB_TABS[tab.id]) SS.set('actLastSub', tab.id);
    const mc = t.closest('[id^="more-"]:not(#more-section)'); if (mc && mc.id) SS.set('actLastMore', mc.id);
    const home = t.closest('.home-card[id^="home-"]'); if (home) { SS.set('actLastNav', 'nav-' + home.id.replace('home-', '')); }
  }, true);

  /* استرجاع المكان بعد رجوع البرنامج من الخلفية */
  let restored = false;
  function tryRestore() {
    if (restored) return true;
    const last = SS.get('actLastNav'); if (!last || last === 'nav-home') { restored = true; return true; }
    const home = $('home-section'); if (!home || getComputedStyle(home).display === 'none' || !home.offsetHeight) return false;
    restored = true;
    setTimeout(() => {
      const nav = $(last); if (!nav) return; nav.click();
      const sub = SS.get('actLastSub'); if (sub && $(sub)) setTimeout(() => $(sub).click(), 350);
      const more = SS.get('actLastMore'); if (more && last === 'nav-more' && $(more)) setTimeout(() => $(more).click(), 350);
    }, 900);
    return true;
  }
  let n = 0; const iv = setInterval(() => { if (tryRestore() || ++n > 40) clearInterval(iv); }, 500);
})();
