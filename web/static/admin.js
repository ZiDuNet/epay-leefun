(function () {
  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    var msg = form.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) {
      event.preventDefault();
    }
  });

  document.addEventListener('click', function (event) {
    var target = event.target;
    if (!(target instanceof Element)) return;
    var copyEl = target.closest('[data-copy]');
    var copyTargetBtn = target.closest('[data-copy-target]');
    if (copyTargetBtn) {
      var sel = copyTargetBtn.getAttribute('data-copy-target') || '';
      var input = sel ? document.querySelector(sel) : null;
      var value = input && 'value' in input ? input.value : (input ? input.textContent : '');
      if (navigator.clipboard && value) {
        navigator.clipboard.writeText(value).then(function () {
          var old = copyTargetBtn.textContent;
          copyTargetBtn.textContent = '已复制';
          setTimeout(function () { copyTargetBtn.textContent = old; }, 1400);
        }).catch(function () {});
      }
      return;
    }
    if (copyEl) {
      var text = copyEl.getAttribute('data-copy') || '';
      if (navigator.clipboard && text) {
        navigator.clipboard.writeText(text).then(function () {
          var old = copyEl.textContent;
          copyEl.textContent = '已复制';
          setTimeout(function () { copyEl.textContent = old; }, 1400);
        }).catch(function () {});
      }
      return;
    }
    var row = target.closest('tr[data-href]');
    if (row && !target.closest('a, button, input, select, textarea, form')) {
      window.location.href = row.getAttribute('data-href');
    }
  });

  var generateBtn = document.getElementById('gen-secret');
  if (generateBtn) {
    generateBtn.addEventListener('click', function () {
      var input = document.getElementById('secret');
      if (!input) return;
      var buf = new Uint8Array(16);
      if (window.crypto && window.crypto.getRandomValues) {
        window.crypto.getRandomValues(buf);
        input.value = Array.prototype.map.call(buf, function (b) {
          return b.toString(16).padStart(2, '0');
        }).join('');
      } else {
        input.value = '';
        var chars = 'abcdef0123456789';
        for (var i = 0; i < 32; i++) input.value += chars.charAt(Math.floor(Math.random() * chars.length));
      }
      input.focus();
    });
  }

  var flashes = document.querySelectorAll('.flash.ok');
  flashes.forEach(function (el) {
    setTimeout(function () {
      el.style.transition = 'opacity .4s ease';
      el.style.opacity = '0.75';
    }, 5000);
  });
})();
