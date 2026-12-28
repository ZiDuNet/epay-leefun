(function () {
  'use strict';

  function showToast(message) {
    var stack = document.querySelector('.toast-stack');
    if (!stack) {
      stack = document.createElement('div');
      stack.className = 'toast-stack';
      stack.setAttribute('aria-live', 'polite');
      document.body.appendChild(stack);
    }
    var toast = document.createElement('div');
    toast.className = 'toast';
    toast.textContent = message;
    stack.appendChild(toast);
    setTimeout(function () {
      toast.classList.add('is-leaving');
      setTimeout(function () {
        if (toast.parentNode) toast.parentNode.removeChild(toast);
      }, 220);
    }, 1900);
  }

  function fallbackCopy(value) {
    var ta = document.createElement('textarea');
    ta.value = value;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-1000px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    ta.setSelectionRange(0, value.length);
    var ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (e) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  function markCopied(trigger) {
    if (!trigger) return;
    var old = trigger.getAttribute('data-orig-text');
    if (old === null) {
      old = trigger.textContent;
      trigger.setAttribute('data-orig-text', old);
    }
    trigger.textContent = '已复制';
    clearTimeout(trigger._copyTimer);
    trigger._copyTimer = setTimeout(function () {
      trigger.textContent = old;
    }, 1500);
  }

  function copyText(value, trigger) {
    if (!value) {
      showToast('没有可复制的内容');
      return;
    }
    function done(ok) {
      if (ok) {
        markCopied(trigger);
        showToast('已复制到剪贴板');
      } else {
        showToast('复制失败，请手动选择文本复制');
      }
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(value).then(function () {
        done(true);
      }).catch(function () {
        done(fallbackCopy(value));
      });
      return;
    }
    done(fallbackCopy(value));
  }

  function dismissFlash(el) {
    if (!el || el.classList.contains('is-leaving')) return;
    el.classList.add('is-leaving');
    setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 220);
  }

  function togglePassword(btn) {
    var wrap = btn.closest('.password-wrap');
    var input = wrap ? wrap.querySelector('input') : null;
    if (!input) {
      var targetId = btn.getAttribute('data-toggle-password') || '';
      if (targetId && targetId !== '1') input = document.getElementById(targetId);
    }
    if (!input) return;
    var showing = input.type === 'password';
    input.type = showing ? 'text' : 'password';
    btn.textContent = showing ? '隐藏' : '显示';
    btn.setAttribute('aria-label', showing ? '隐藏密码' : '显示密码');
    btn.setAttribute('aria-pressed', showing ? 'true' : 'false');
  }

  function insertTemplate(token) {
    var input = document.getElementById('target');
    if (!input || !token) return;
    var value = input.value || '';
    var start = value.length;
    var end = value.length;
    if (document.activeElement === input && typeof input.selectionStart === 'number') {
      start = input.selectionStart;
      end = input.selectionEnd;
    }
    input.value = value.slice(0, start) + token + value.slice(end);
    var pos = start + token.length;
    input.focus();
    try {
      input.setSelectionRange(pos, pos);
    } catch (e) {}
    input.dispatchEvent(new Event('input', { bubbles: true }));
  }

  function syncSignPanels() {
    var checked = document.querySelector('input[name="sign_type"]:checked');
    if (!checked) return;
    var panels = document.querySelectorAll('[data-sign-panel]');
    Array.prototype.forEach.call(panels, function (panel) {
      panel.hidden = panel.getAttribute('data-sign-panel') !== checked.value;
    });
  }

  function setupRulePreview() {
    var root = document.getElementById('rule-preview');
    if (!root) return;
    var sourceInput = document.getElementById('source');
    var matchInput = document.getElementById('match_type');
    var targetInput = document.getElementById('target');
    var sampleInput = document.getElementById('preview_sample');
    var resultEl = document.getElementById('preview_result');
    var noteEl = document.getElementById('preview_note');
    if (!sourceInput || !matchInput || !targetInput || !sampleInput || !resultEl || !noteEl) return;

    function render() {
      var source = sourceInput.value.trim();
      var sample = sampleInput.value;
      var target = targetInput.value;
      var mode = matchInput.value;
      resultEl.textContent = '—';
      noteEl.classList.remove('is-error');
      if (!source || !target || sample.trim() === '') {
        noteEl.textContent = '填写匹配内容、目标模板与示例商品名后自动预览。';
        return;
      }
      var vars = {
        name: sample.trim(),
        money: '1.00',
        trade_no: 'E20260101000000TEST'
      };
      var matched = true;
      if (mode === 'regex') {
        var re;
        try {
          re = new RegExp(source, 'i');
        } catch (e) {
          noteEl.textContent = '正则表达式不合法：' + e.message;
          noteEl.classList.add('is-error');
          return;
        }
        var exec = re.exec(sample);
        if (!exec) {
          matched = false;
        } else {
          for (var i = 0; i < exec.length; i++) {
            vars[String(i)] = exec[i] === undefined ? '' : exec[i];
          }
          vars.matched = exec[0];
          vars.rest = sample.slice(exec.index + exec[0].length);
        }
      } else if (mode === 'exact') {
        if (source === '*') {
          vars.matched = sample;
          vars.rest = '';
          vars['0'] = sample;
        } else if (sample.trim().toLowerCase() !== source.toLowerCase()) {
          matched = false;
        } else {
          vars.matched = sample;
          vars.rest = '';
          vars['0'] = sample;
        }
      } else {
        if (source === '*') {
          vars.matched = sample;
          vars.rest = '';
          vars['0'] = sample;
        } else {
          var idx = sample.toLowerCase().indexOf(source.toLowerCase());
          if (idx < 0) {
            matched = false;
          } else {
            var hit = sample.slice(idx, idx + source.length);
            vars.matched = hit;
            vars.rest = sample.slice(idx + source.length);
            vars['0'] = hit;
          }
        }
      }
      if (!matched) {
        noteEl.textContent = '示例商品名未命中当前匹配规则；保存后符合条件的商品名才会替换。';
        return;
      }
      var out = target.replace(/\{([A-Za-z0-9_]+)\}/g, function (token, key) {
        return Object.prototype.hasOwnProperty.call(vars, key) ? vars[key] : token;
      }).trim();
      if (!out) {
        noteEl.textContent = '目标模板替换后为空，订单不会命中此规则。';
        noteEl.classList.add('is-error');
        return;
      }
      resultEl.textContent = out.slice(0, 80);
      noteEl.textContent = '命中后提交给渠道的商品名（最多展示 80 个字符，最终按渠道长度上限裁剪）。';
    }

    [sourceInput, sampleInput, targetInput].forEach(function (el) {
      el.addEventListener('input', render);
    });
    matchInput.addEventListener('change', render);
    render();
  }

  function setupTableSearch() {
    var inputs = document.querySelectorAll('[data-table-search]');
    Array.prototype.forEach.call(inputs, function (input) {
      var table = document.querySelector(input.getAttribute('data-table-search'));
      if (!table) return;
      var scope = table.closest('.card') || document;
      var empty = scope.querySelector('[data-filter-empty]');
      var rows = Array.prototype.slice.call(table.querySelectorAll('tbody tr'));
      function apply() {
        var q = input.value.trim().toLowerCase();
        var visible = 0;
        rows.forEach(function (row) {
          var show = !q || row.textContent.toLowerCase().indexOf(q) >= 0;
          row.hidden = !show;
          if (show) visible++;
        });
        if (empty) empty.hidden = visible !== 0 || rows.length === 0;
      }
      input.addEventListener('input', apply);
      apply();
    });
  }

  var confirmState = null;
  var confirmLayer = null;

  function ensureConfirmLayer() {
    if (confirmLayer) return confirmLayer;
    confirmLayer = document.createElement('div');
    confirmLayer.className = 'confirm-layer';
    confirmLayer.hidden = true;
    confirmLayer.innerHTML =
      '<div class="confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="confirm-title">' +
        '<div class="confirm-icon" aria-hidden="true">!</div>' +
        '<h3 id="confirm-title">请确认操作</h3>' +
        '<p class="confirm-message"></p>' +
        '<div class="confirm-actions">' +
          '<button class="btn btn-ghost" type="button" data-confirm-cancel>取消</button>' +
          '<button class="btn btn-primary" type="button" data-confirm-ok>确认</button>' +
        '</div>' +
      '</div>';
    document.body.appendChild(confirmLayer);
    confirmLayer.addEventListener('click', function (event) {
      if (event.target === confirmLayer) {
        closeConfirm(false);
        return;
      }
      if (!(event.target instanceof Element)) return;
      if (event.target.closest('[data-confirm-cancel]')) {
        closeConfirm(false);
      } else if (event.target.closest('[data-confirm-ok]')) {
        closeConfirm(true);
      }
    });
    document.addEventListener('keydown', function (event) {
      if (!confirmState) return;
      if (event.key === 'Escape') {
        event.preventDefault();
        closeConfirm(false);
      } else if (event.key === 'Tab') {
        var focusable = confirmLayer.querySelectorAll('button');
        if (!focusable.length) return;
        var first = focusable[0];
        var last = focusable[focusable.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    }, true);
    return confirmLayer;
  }

  function openConfirm(message, onConfirm) {
    ensureConfirmLayer();
    confirmState = { onConfirm: onConfirm, previous: document.activeElement };
    confirmLayer.querySelector('.confirm-message').textContent = message;
    confirmLayer.hidden = false;
    document.body.style.overflow = 'hidden';
    var cancel = confirmLayer.querySelector('[data-confirm-cancel]');
    if (cancel) cancel.focus();
  }

  function closeConfirm(ok) {
    if (!confirmState) return;
    var state = confirmState;
    confirmState = null;
    if (confirmLayer) confirmLayer.hidden = true;
    document.body.style.overflow = '';
    if (state.previous && typeof state.previous.focus === 'function') {
      state.previous.focus();
    }
    if (ok && typeof state.onConfirm === 'function') state.onConfirm();
  }

  function markSubmitting(form, submitter) {
    if (!form || form.getAttribute('data-no-loading') === '1') return;
    var btn = submitter || form.querySelector('button[type="submit"], button:not([type])');
    if (!btn || btn.classList.contains('is-loading')) return;
    btn.classList.add('is-loading');
    btn.setAttribute('aria-disabled', 'true');
  }

  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    if (form.getAttribute('data-submitting') === '1') {
      event.preventDefault();
      return;
    }
    var msg = form.getAttribute('data-confirm');
    if (msg && form.getAttribute('data-confirmed') !== '1') {
      event.preventDefault();
      var submitter = event.submitter || null;
      openConfirm(msg, function () {
        form.setAttribute('data-confirmed', '1');
        if (typeof form.requestSubmit === 'function') {
          if (submitter) form.requestSubmit(submitter); else form.requestSubmit();
        } else {
          form.submit();
        }
        form.removeAttribute('data-confirmed');
      });
      return;
    }
    if (event.defaultPrevented) return;
    form.setAttribute('data-submitting', '1');
    markSubmitting(form, event.submitter || null);
  });

  document.addEventListener('click', function (event) {
    var target = event.target;
    if (!(target instanceof Element)) return;

    var copyTargetBtn = target.closest('[data-copy-target]');
    if (copyTargetBtn) {
      var sel = copyTargetBtn.getAttribute('data-copy-target') || '';
      var sourceEl = sel ? document.querySelector(sel) : null;
      var value = '';
      if (sourceEl) {
        value = 'value' in sourceEl ? sourceEl.value : sourceEl.textContent;
      }
      copyText(value, copyTargetBtn);
      return;
    }

    var copyBtn = target.closest('[data-copy]');
    if (copyBtn) {
      copyText(copyBtn.getAttribute('data-copy') || '', copyBtn);
      return;
    }

    var flashClose = target.closest('.flash-close');
    if (flashClose) {
      dismissFlash(flashClose.closest('.flash'));
      return;
    }

    var pwToggle = target.closest('[data-toggle-password]');
    if (pwToggle) {
      togglePassword(pwToggle);
      return;
    }

    var chip = target.closest('[data-insert-template]');
    if (chip) {
      insertTemplate(chip.getAttribute('data-insert-template'));
      return;
    }

    var row = target.closest('tr[data-href]');
    if (row && !target.closest('a, button, input, select, textarea, form')) {
      window.location.href = row.getAttribute('data-href');
    }
  });

  document.addEventListener('change', function (event) {
    if (event.target instanceof HTMLInputElement && event.target.name === 'sign_type') {
      syncSignPanels();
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
      input.dispatchEvent(new Event('input', { bubbles: true }));
      showToast('已生成新的随机密钥');
    });
  }

  Array.prototype.forEach.call(document.querySelectorAll('.flash.ok'), function (el) {
    setTimeout(function () {
      dismissFlash(el);
    }, 8000);
  });

  window.addEventListener('pageshow', function () {
    Array.prototype.forEach.call(document.querySelectorAll('form[data-submitting]'), function (form) {
      form.removeAttribute('data-submitting');
    });
    Array.prototype.forEach.call(document.querySelectorAll('.btn.is-loading'), function (btn) {
      btn.classList.remove('is-loading');
      btn.removeAttribute('aria-disabled');
    });
  });

  syncSignPanels();
  setupRulePreview();
  setupTableSearch();
})();
