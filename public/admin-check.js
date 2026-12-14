/* admin-check.js — shared admin detection for *.productbyronee.me apps.
   Include once per app, ideally before the app's own unlock logic runs:
     <script src="https://auth.productbyronee.me/admin-check.js"></script>
   Then in app code, treat admin as fully unlocked, e.g.:
     window.__adminReady.then(function (isAdmin) { if (isAdmin) unlockEverything(); });
     window.addEventListener('admin-unlocked', unlockEverything);
   This is a UX bypass for content already shipped to the browser (soft gates).
   Anything truly server-gated must still be authorised server-side. */
(function () {
  'use strict';
  var AUTH_ORIGIN = 'https://auth.productbyronee.me';
  window.__ADMIN__ = false;

  function badge(text, href, title) {
    function add() {
      if (document.getElementById('ronee-admin-badge')) return;
      var el = document.createElement(href ? 'a' : 'span');
      el.id = 'ronee-admin-badge';
      el.textContent = text;
      if (href) el.href = href;
      if (title) el.title = title;
      el.setAttribute('style',
        'position:fixed;right:10px;bottom:10px;z-index:2147483000;' +
        'font:12px/1.4 system-ui,sans-serif;padding:4px 10px;border-radius:999px;' +
        'background:rgba(20,20,30,.82);color:#f5d67b;text-decoration:none;' +
        'border:1px solid rgba(245,214,123,.5);opacity:.85');
      document.body.appendChild(el);
    }
    if (document.body) add();
    else document.addEventListener('DOMContentLoaded', add);
  }

  window.__adminReady = fetch(AUTH_ORIGIN + '/api/admin/me', {
    credentials: 'include',
    headers: { 'Accept': 'application/json' }
  }).then(function (res) {
    return res.ok ? res.json() : { admin: false };
  }).then(function (data) {
    if (data && data.admin) {
      window.__ADMIN__ = true;
      document.documentElement.classList.add('admin-unlocked');
      window.dispatchEvent(new CustomEvent('admin-unlocked', { detail: { email: data.email } }));
      badge('Admin ✓', null, 'Signed in as admin — full access');
      return true;
    }
    badge('Admin', AUTH_ORIGIN + '/login?next=' + encodeURIComponent(location.href),
      'Admin sign-in');
    return false;
  }).catch(function () {
    /* Auth service unreachable: app keeps working as a normal visitor app. */
    return false;
  });
})();
