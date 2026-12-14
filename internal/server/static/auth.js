/* authsvc 前端脚本：仅用于 WebAuthn 通行密钥与少量 fetch 调用。
   - 无内联脚本，CSP 允许 script-src 'self'；
   - CSRF 令牌来自 <meta name="csrf-token">，随请求头发送；
   - 不存储任何令牌到 localStorage。 */
(function () {
  'use strict';

  var meta = document.querySelector('meta[name="csrf-token"]');
  var csrf = meta ? meta.getAttribute('content') : '';
  if (!csrf) {
    return;
  }

  function b64urlToBytes(value) {
    var s = String(value).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4 !== 0) {
      s += '=';
    }
    var binary = atob(s);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function bytesToB64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = '';
    for (var i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function api(path, payload) {
    return fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrf
      },
      body: JSON.stringify(payload || {})
    }).then(function (res) {
      return res.json().catch(function () {
        return null;
      }).then(function (data) {
        if (!res.ok) {
          var message = data && data.error && data.error.message
            ? data.error.message
            : '请求失败（HTTP ' + res.status + '）';
          throw new Error(message);
        }
        return data;
      });
    });
  }

  function errorBox() {
    return document.getElementById('passkey-error');
  }

  function showError(message) {
    var el = errorBox();
    if (!el) {
      window.alert(message);
      return;
    }
    el.textContent = message;
    el.hidden = false;
  }

  function clearError() {
    var el = errorBox();
    if (el) {
      el.textContent = '';
      el.hidden = true;
    }
  }

  function decodeCreationOptions(options) {
    var publicKey = options.publicKey;
    publicKey.challenge = b64urlToBytes(publicKey.challenge);
    publicKey.user.id = b64urlToBytes(publicKey.user.id);
    if (publicKey.excludeCredentials) {
      publicKey.excludeCredentials = publicKey.excludeCredentials.map(function (cred) {
        cred.id = b64urlToBytes(cred.id);
        return cred;
      });
    }
    return publicKey;
  }

  function decodeRequestOptions(options) {
    var publicKey = options.publicKey;
    publicKey.challenge = b64urlToBytes(publicKey.challenge);
    if (publicKey.allowCredentials) {
      publicKey.allowCredentials = publicKey.allowCredentials.map(function (cred) {
        cred.id = b64urlToBytes(cred.id);
        return cred;
      });
    }
    return publicKey;
  }

  function serializeCredential(credential) {
    var out = {
      id: credential.id,
      rawId: bytesToB64url(credential.rawId),
      type: credential.type,
      clientExtensionResults: credential.getClientExtensionResults
        ? credential.getClientExtensionResults()
        : {}
    };
    if (credential.response.attestationObject) {
      out.response = {
        attestationObject: bytesToB64url(credential.response.attestationObject),
        clientDataJSON: bytesToB64url(credential.response.clientDataJSON)
      };
    } else {
      out.response = {
        authenticatorData: bytesToB64url(credential.response.authenticatorData),
        clientDataJSON: bytesToB64url(credential.response.clientDataJSON),
        signature: bytesToB64url(credential.response.signature),
        userHandle: credential.response.userHandle
          ? bytesToB64url(credential.response.userHandle)
          : ''
      };
    }
    return out;
  }

  function unsupported() {
    return !window.PublicKeyCredential || !navigator.credentials;
  }

  function withBusy(button, task) {
    var original = button.textContent;
    button.disabled = true;
    button.textContent = '请稍候…';
    clearError();
    return task().catch(function (err) {
      if (err && err.name === 'NotAllowedError') {
        showError('操作已取消或超时。');
        return;
      }
      showError(err && err.message ? err.message : '操作失败，请重试。');
    }).finally(function () {
      button.disabled = false;
      button.textContent = original;
    });
  }

  function registerPasskey(button) {
    if (unsupported()) {
      showError('当前浏览器不支持通行密钥。');
      return;
    }
    withBusy(button, function () {
      return api('/account/passkeys/begin').then(function (options) {
        return navigator.credentials.create({ publicKey: decodeCreationOptions(options) });
      }).then(function (credential) {
        return api('/account/passkeys/finish', serializeCredential(credential));
      }).then(function () {
        window.location.reload();
      });
    });
  }

  function loginWithPasskey(button) {
    if (unsupported()) {
      showError('当前浏览器不支持通行密钥，请使用密码登录。');
      return;
    }
    var emailInput = document.getElementById('email');
    var email = emailInput ? emailInput.value.trim() : '';
    withBusy(button, function () {
      return api('/passkey/begin', { email: email }).then(function (options) {
        return navigator.credentials.get({ publicKey: decodeRequestOptions(options) });
      }).then(function (credential) {
        return api('/passkey/finish', serializeCredential(credential));
      }).then(function (result) {
        window.location.href = result && result.redirect ? result.redirect : '/account';
      });
    });
  }

  document.addEventListener('click', function (event) {
    var button = event.target.closest('[data-action]');
    if (!button) {
      return;
    }
    var action = button.getAttribute('data-action');
    if (action === 'passkey-register') {
      registerPasskey(button);
    } else if (action === 'passkey-login') {
      loginWithPasskey(button);
    }
  });
})();
