"use strict";

/**
 * Portable Unlock Window - Native pre-launch master password prompt
 *
 * Shown before the main renderer loads when Netcatty starts in portable mode.
 * Ensures the AES-256-GCM Data Encryption Key (DEK) is unlocked before any
 * vault/AI/sync hook reads localStorage, avoiding unread credential placeholders.
 */

const path = require("node:path");
const { MIN_PASSWORD_LENGTH } = require("./portableVaultCrypto.cjs");

const IPC_GET_STATE = "netcatty:portable:getState";
const IPC_SETUP = "netcatty:portable:setup";
const IPC_UNLOCK = "netcatty:portable:unlock";
const IPC_CANCEL = "netcatty:portable:cancel";

function isChineseLocale(locale) {
  return typeof locale === "string" && locale.toLowerCase().startsWith("zh");
}

function getStrings(locale) {
  if (isChineseLocale(locale)) {
    return {
      windowTitle: "Netcatty \u4fbf\u643a\u7248",
      badge: "\u4fbf\u643a\u6a21\u5f0f \u00b7 AES-256-GCM",
      setupTitle: "\u8bbe\u7f6e\u4fbf\u643a\u7248\u4e3b\u5bc6\u7801",
      setupDesc: "\u6240\u6709 SSH \u5bc6\u7801\u3001\u79c1\u94a5\u548c API \u5bc6\u94a5\u90fd\u5c06\u4f7f\u7528\u6b64\u4e3b\u5bc6\u7801\u52a0\u5bc6\u4fdd\u5b58\u5728\u7a0b\u5e8f\u76ee\u5f55\u4e0b\uff0c\u63d2\u5230\u4efb\u610f\u7535\u8111\u90fd\u53ef\u89e3\u5bc6\u76f4\u8fde\uff0c\u4e14\u4e0d\u6c61\u67d3\u7cfb\u7edf\u76d8\u3002",
      unlockTitle: "\u89e3\u9501 Netcatty \u4fbf\u643a\u7248",
      unlockDesc: "\u8bf7\u8f93\u5165\u4fbf\u643a\u7248\u4e3b\u5bc6\u7801\u4ee5\u89e3\u5bc6\u4fdd\u5b58\u7684\u670d\u52a1\u5668\u51ed\u8bc1\u3002",
      passwordLabel: "\u4e3b\u5bc6\u7801",
      passwordPlaceholder: "\u8bf7\u8f93\u5165\u4e3b\u5bc6\u7801",
      confirmLabel: "\u786e\u8ba4\u4e3b\u5bc6\u7801",
      confirmPlaceholder: "\u518d\u6b21\u8f93\u5165\u4e3b\u5bc6\u7801",
      setupButton: "\u521b\u5efa\u5e76\u8fdb\u5165",
      unlockButton: "\u89e3\u9501\u5e76\u8fdb\u5165",
      cancelButton: "\u9000\u51fa",
      working: "\u6b63\u5728\u5904\u7406...",
      dataDirLabel: "\u6570\u636e\u76ee\u5f55",
      errTooShort: `\u4e3b\u5bc6\u7801\u81f3\u5c11\u9700\u8981 ${MIN_PASSWORD_LENGTH} \u4e2a\u5b57\u7b26`,
      errMismatch: "\u4e24\u6b21\u8f93\u5165\u7684\u4e3b\u5bc6\u7801\u4e0d\u4e00\u81f4",
      errWrongPassword: "\u4e3b\u5bc6\u7801\u9519\u8bef\uff0c\u8bf7\u91cd\u8bd5",
      errCorrupt: "\u4fbf\u643a\u5bc6\u94a5\u6587\u4ef6\u5df2\u635f\u574f\uff0c\u65e0\u6cd5\u89e3\u9501",
      errGeneric: "\u64cd\u4f5c\u5931\u8d25\uff0c\u8bf7\u91cd\u8bd5",
      toggleShow: "\u663e\u793a",
      toggleHide: "\u9690\u85cf",
      warningNote: "\u8bf7\u59a5\u5584\u8bb0\u4f4f\u4e3b\u5bc6\u7801\uff0c\u5fd8\u8bb0\u540e\u65e0\u6cd5\u627e\u56de\u5df2\u52a0\u5bc6\u7684\u5bc6\u7801\u548c\u79c1\u94a5\u3002",
    };
  }
  return {
    windowTitle: "Netcatty Portable",
    badge: "Portable Mode \u00b7 AES-256-GCM",
    setupTitle: "Set Portable Master Password",
    setupDesc: "All SSH passwords, private keys, and API keys are encrypted locally inside this folder so you can run Netcatty from any PC without touching the host system.",
    unlockTitle: "Unlock Portable Netcatty",
    unlockDesc: "Enter your portable master password to decrypt saved server credentials.",
    passwordLabel: "Master Password",
    passwordPlaceholder: "Enter master password",
    confirmLabel: "Confirm Password",
    confirmPlaceholder: "Re-enter master password",
    setupButton: "Initialize & Open",
    unlockButton: "Unlock",
    cancelButton: "Quit",
    working: "Unlocking...",
    dataDirLabel: "Data folder",
    errTooShort: `Master password must be at least ${MIN_PASSWORD_LENGTH} characters`,
    errMismatch: "Passwords do not match",
    errWrongPassword: "Incorrect master password. Please try again.",
    errCorrupt: "Portable vault key file is corrupted.",
    errGeneric: "Failed to unlock portable vault.",
    toggleShow: "Show",
    toggleHide: "Hide",
    warningNote: "Keep this password safe. Forgotten passwords cannot recover encrypted credentials.",
  };
}

function buildUnlockHtml(strings) {
  const safeStringsJson = JSON.stringify(strings).replace(/</g, "\\u003c");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';" />
<title>${strings.windowTitle}</title>
<style>
  :root {
    --bg: #ffffff;
    --card: #f8fafc;
    --border: #e2e8f0;
    --fg: #0f172a;
    --muted: #64748b;
    --primary: #2563eb;
    --primary-hover: #1d4ed8;
    --danger: #dc2626;
    --danger-bg: rgba(220, 38, 38, 0.08);
    --input-bg: #ffffff;
    --badge-bg: rgba(37, 99, 235, 0.1);
    --badge-fg: #1d4ed8;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0b0f17;
      --card: #111827;
      --border: #1f2937;
      --fg: #f8fafc;
      --muted: #94a3b8;
      --primary: #3b82f6;
      --primary-hover: #2563eb;
      --danger: #f87171;
      --danger-bg: rgba(248, 113, 113, 0.12);
      --input-bg: #0f172a;
      --badge-bg: rgba(59, 130, 246, 0.16);
      --badge-fg: #93c5fd;
    }
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei UI", sans-serif;
    background: var(--bg);
    color: var(--fg);
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    user-select: none;
  }
  .card {
    width: 100%;
    max-width: 400px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 22px 24px;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.14);
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    font-weight: 600;
    padding: 3px 9px;
    border-radius: 999px;
    background: var(--badge-bg);
    color: var(--badge-fg);
    margin-bottom: 12px;
  }
  h1 { font-size: 18px; font-weight: 600; margin-bottom: 8px; }
  .desc { font-size: 12.5px; line-height: 1.55; color: var(--muted); margin-bottom: 16px; }
  .field { margin-bottom: 12px; }
  label { display: block; font-size: 12px; font-weight: 500; color: var(--muted); margin-bottom: 5px; }
  .input-wrap { position: relative; display: flex; align-items: center; }
  input[type="password"], input[type="text"] {
    width: 100%;
    height: 36px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--input-bg);
    color: var(--fg);
    font-size: 13.5px;
    padding: 0 54px 0 11px;
    outline: none;
    transition: border-color 0.15s ease;
  }
  input:focus { border-color: var(--primary); }
  .toggle-btn {
    position: absolute;
    right: 8px;
    background: none;
    border: none;
    color: var(--muted);
    font-size: 11.5px;
    cursor: pointer;
    padding: 3px 6px;
    border-radius: 5px;
  }
  .toggle-btn:hover { color: var(--fg); }
  .error {
    display: none;
    font-size: 12px;
    color: var(--danger);
    background: var(--danger-bg);
    border-radius: 8px;
    padding: 8px 10px;
    margin-bottom: 12px;
  }
  .error.visible { display: block; }
  .note {
    font-size: 11.5px;
    line-height: 1.45;
    color: var(--muted);
    margin-bottom: 14px;
  }
  .path-box {
    font-size: 11px;
    color: var(--muted);
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 7px 10px;
    margin-bottom: 16px;
    word-break: break-all;
    user-select: text;
  }
  .actions { display: flex; gap: 10px; justify-content: flex-end; }
  button.action {
    height: 35px;
    padding: 0 16px;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    border: 1px solid transparent;
    transition: background 0.15s ease, opacity 0.15s ease;
  }
  button.secondary {
    background: transparent;
    border-color: var(--border);
    color: var(--muted);
  }
  button.secondary:hover { color: var(--fg); }
  button.primary {
    background: var(--primary);
    color: #ffffff;
    flex: 1;
  }
  button.primary:hover { background: var(--primary-hover); }
  button:disabled { opacity: 0.6; cursor: not-allowed; }
  .hidden { display: none; }
</style>
</head>
<body>
  <form id="form" class="card" novalidate>
    <div class="badge" id="badge"></div>
    <h1 id="title"></h1>
    <p class="desc" id="desc"></p>
    <div class="path-box"><span id="pathLabel"></span>: <span id="dataDir"></span></div>
    <div class="field">
      <label for="pw" id="pwLabel"></label>
      <div class="input-wrap">
        <input id="pw" type="password" autocomplete="off" autofocus />
        <button type="button" class="toggle-btn" id="togglePw"></button>
      </div>
    </div>
    <div class="field hidden" id="confirmWrap">
      <label for="confirmPw" id="confirmLabel"></label>
      <div class="input-wrap">
        <input id="confirmPw" type="password" autocomplete="off" />
      </div>
    </div>
    <p class="note hidden" id="warningNote"></p>
    <div class="error" id="errorBox" role="alert"></div>
    <div class="actions">
      <button type="button" class="action secondary" id="cancelBtn"></button>
      <button type="submit" class="action primary" id="submitBtn"></button>
    </div>
  </form>
<script>
(async () => {
  const S = ${safeStringsJson};
  const api = window.netcattyPortableUnlock;
  const state = await api.getState();
  const isSetup = state.mode === "setup";

  const $ = (id) => document.getElementById(id);
  $("badge").textContent = S.badge;
  $("title").textContent = isSetup ? S.setupTitle : S.unlockTitle;
  $("desc").textContent = isSetup ? S.setupDesc : S.unlockDesc;
  $("pathLabel").textContent = S.dataDirLabel;
  $("dataDir").textContent = state.dataDirectory || "";
  $("pwLabel").textContent = S.passwordLabel;
  $("pw").placeholder = S.passwordPlaceholder;
  $("confirmLabel").textContent = S.confirmLabel;
  $("confirmPw").placeholder = S.confirmPlaceholder;
  $("warningNote").textContent = S.warningNote;
  $("cancelBtn").textContent = S.cancelButton;
  $("submitBtn").textContent = isSetup ? S.setupButton : S.unlockButton;
  $("togglePw").textContent = S.toggleShow;

  if (isSetup) {
    $("confirmWrap").classList.remove("hidden");
    $("warningNote").classList.remove("hidden");
  }

  let busy = false;
  let visible = false;

  const showError = (msg) => {
    const box = $("errorBox");
    box.textContent = msg || "";
    box.classList.toggle("visible", Boolean(msg));
  };

  $("togglePw").addEventListener("click", () => {
    visible = !visible;
    $("pw").type = visible ? "text" : "password";
    $("confirmPw").type = visible ? "text" : "password";
    $("togglePw").textContent = visible ? S.toggleHide : S.toggleShow;
    $("pw").focus();
  });

  $("cancelBtn").addEventListener("click", () => {
    if (!busy) api.cancel();
  });

  window.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !busy) {
      api.cancel();
    }
  });

  $("form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    showError("");

    const password = $("pw").value;
    if (isSetup) {
      if (password.length < state.minPasswordLength) {
        showError(S.errTooShort);
        $("pw").focus();
        return;
      }
      if (password !== $("confirmPw").value) {
        showError(S.errMismatch);
        $("confirmPw").focus();
        return;
      }
    } else if (!password) {
      showError(S.errWrongPassword);
      $("pw").focus();
      return;
    }

    busy = true;
    $("submitBtn").disabled = true;
    $("cancelBtn").disabled = true;
    $("submitBtn").textContent = S.working;

    try {
      const res = isSetup ? await api.setup(password) : await api.unlock(password);
      if (!res || !res.ok) {
        const code = res && res.code;
        if (code === "PASSWORD_TOO_SHORT") showError(S.errTooShort);
        else if (code === "INVALID_PASSWORD") showError(S.errWrongPassword);
        else if (code === "CORRUPT_KEY_FILE") showError(S.errCorrupt);
        else showError(S.errGeneric);
        busy = false;
        $("submitBtn").disabled = false;
        $("cancelBtn").disabled = false;
        $("submitBtn").textContent = isSetup ? S.setupButton : S.unlockButton;
        $("pw").select();
        $("pw").focus();
      }
    } catch {
      showError(S.errGeneric);
      busy = false;
      $("submitBtn").disabled = false;
      $("cancelBtn").disabled = false;
      $("submitBtn").textContent = isSetup ? S.setupButton : S.unlockButton;
    }
  });

  $("pw").focus();
})();
</script>
</body>
</html>`;
}

function promptPortableUnlock({
  BrowserWindow,
  ipcMain,
  app,
  portableVaultCrypto,
  dataDirectory,
  iconPath,
  onWindowCreated,
  onWindowClosed,
}) {
  return new Promise((resolve) => {
    const mode = portableVaultCrypto.hasKeyFile() ? "unlock" : "setup";
    const locale = typeof app?.getLocale === "function" ? app.getLocale() : "en";
    const strings = getStrings(locale);
    const preloadPath = path.join(__dirname, "portableUnlockPreload.cjs");

    let settled = false;
    let unlocked = false;

    const win = new BrowserWindow({
      width: 460,
      height: mode === "setup" ? 470 : 370,
      resizable: false,
      maximizable: false,
      minimizable: true,
      fullscreenable: false,
      autoHideMenuBar: true,
      show: false,
      title: strings.windowTitle,
      ...(iconPath ? { icon: iconPath } : {}),
      webPreferences: {
        preload: preloadPath,
        nodeIntegration: false,
        contextIsolation: true,
        sandbox: true,
      },
    });
    win.setMenu(null);

    const cleanupIpc = () => {
      try { ipcMain.removeHandler(IPC_GET_STATE); } catch {}
      try { ipcMain.removeHandler(IPC_SETUP); } catch {}
      try { ipcMain.removeHandler(IPC_UNLOCK); } catch {}
      try { ipcMain.removeHandler(IPC_CANCEL); } catch {}
    };

    const finish = (didUnlock) => {
      if (settled) return;
      settled = true;
      unlocked = didUnlock;
      cleanupIpc();
      try { onWindowClosed?.(); } catch {}
      resolve({ unlocked, window: win });
    };

    const isAuthorizedSender = (event) => !win.isDestroyed() && event?.sender === win.webContents;

    ipcMain.handle(IPC_GET_STATE, (event) => {
      if (!isAuthorizedSender(event)) return null;
      return {
        mode,
        dataDirectory,
        minPasswordLength: MIN_PASSWORD_LENGTH,
      };
    });

    ipcMain.handle(IPC_SETUP, async (event, payload) => {
      if (!isAuthorizedSender(event)) return { ok: false, code: "UNAUTHORIZED" };
      try {
        await portableVaultCrypto.setup(payload?.password);
        finish(true);
        return { ok: true };
      } catch (err) {
        return { ok: false, code: err?.message || "SETUP_FAILED" };
      }
    });

    ipcMain.handle(IPC_UNLOCK, async (event, payload) => {
      if (!isAuthorizedSender(event)) return { ok: false, code: "UNAUTHORIZED" };
      try {
        await portableVaultCrypto.unlock(payload?.password);
        finish(true);
        return { ok: true };
      } catch (err) {
        return { ok: false, code: err?.message || "UNLOCK_FAILED" };
      }
    });

    ipcMain.handle(IPC_CANCEL, (event) => {
      if (!isAuthorizedSender(event)) return false;
      if (!win.isDestroyed()) win.close();
      return true;
    });

    win.on("closed", () => {
      finish(false);
    });

    win.once("ready-to-show", () => {
      if (!win.isDestroyed()) {
        win.show();
        win.focus();
      }
    });

    try { onWindowCreated?.(win); } catch {}

    const html = buildUnlockHtml(strings);
    void win.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(html)}`).catch(() => {
      finish(false);
    });
  });
}

module.exports = {
  getStrings,
  buildUnlockHtml,
  promptPortableUnlock,
};
