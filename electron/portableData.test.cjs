const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { applyPortableDataDirectory } = require("./portableData.cjs");
const { isAutoLaunchSupported } = require("./autoLaunch.cjs");
const tempDirBridge = require("./bridges/tempDirBridge.cjs");

function createApp({ executablePath, packaged = true }) {
  const paths = {
    exe: executablePath,
    userData: path.join(path.dirname(executablePath), "system-user-data"),
    sessionData: path.join(path.dirname(executablePath), "system-session-data"),
  };
  const writes = [];
  const switches = [];

  return {
    app: {
      isPackaged: packaged,
      getPath(name) {
        return paths[name];
      },
      setPath(name, value) {
        writes.push([name, value]);
        paths[name] = value;
      },
      setAppLogsPath(value) {
        writes.push(["appLogs", value]);
      },
      commandLine: {
        appendSwitch(name, value) {
          switches.push([name, value]);
        },
      },
    },
    writes,
    switches,
  };
}

test("Windows zip build uses a data directory beside Netcatty.exe when present and redirects all runtime paths", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-portable-data-"));
  test.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const executablePath = path.join(root, "Netcatty.exe");
  const dataDirectory = path.join(root, "data");
  fs.mkdirSync(dataDirectory);
  const { app, writes, switches } = createApp({ executablePath });
  const env = {};

  const result = applyPortableDataDirectory({
    app,
    env,
    platform: "win32",
  });

  const tempDirectory = path.join(dataDirectory, "temp");
  const logsDirectory = path.join(dataDirectory, "logs");
  const crashDumpsDirectory = path.join(dataDirectory, "crash-dumps");
  const cacheDirectory = path.join(dataDirectory, "Cache");

  assert.deepEqual(result, {
    dataDirectory,
    tempDirectory,
    logsDirectory,
    crashDumpsDirectory,
    cacheDirectory,
    source: "executable-directory",
  });
  assert.deepEqual(writes, [
    ["userData", dataDirectory],
    ["sessionData", dataDirectory],
    ["temp", tempDirectory],
    ["logs", logsDirectory],
    ["crashDumps", crashDumpsDirectory],
    ["appLogs", logsDirectory],
  ]);
  assert.deepEqual(switches, [["disk-cache-dir", cacheDirectory]]);
  assert.equal(env.NETCATTY_PORTABLE, "1");
  assert.equal(env.NETCATTY_PORTABLE_DATA_DIR, dataDirectory);
  assert.equal(fs.existsSync(tempDirectory), true);
  assert.equal(fs.existsSync(logsDirectory), true);
  assert.equal(fs.existsSync(crashDumpsDirectory), true);
});

test("Windows zip build auto-creates data directory when portable.flag is present", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-portable-flag-"));
  test.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const executablePath = path.join(root, "Netcatty.exe");
  fs.writeFileSync(path.join(root, "portable.flag"), "");
  const { app } = createApp({ executablePath });
  const env = {};

  const result = applyPortableDataDirectory({
    app,
    env,
    platform: "win32",
  });

  assert.equal(result?.dataDirectory, path.join(root, "data"));
  assert.equal(result?.source, "executable-directory");
  assert.equal(fs.statSync(path.join(root, "data")).isDirectory(), true);
});

test("NETCATTY_PORTABLE_DIR enables portable mode across platforms", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-portable-env-"));
  test.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const { app } = createApp({
    executablePath: path.join(root, "Netcatty"),
    packaged: false,
  });
  const env = { NETCATTY_PORTABLE_DIR: root };

  const result = applyPortableDataDirectory({
    app,
    env,
    platform: "linux",
  });

  assert.equal(result?.dataDirectory, path.join(root, "data"));
  assert.equal(result?.source, "env-portable-dir");
  assert.equal(env.NETCATTY_PORTABLE, "1");
});

test("Windows single-file build uses data beside the portable launcher", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-portable-launcher-"));
  test.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const launcherDirectory = path.join(root, "usb-drive");
  const runtimeDirectory = path.join(root, "temporary-runtime");
  const dataDirectory = path.join(launcherDirectory, "data");
  fs.mkdirSync(dataDirectory, { recursive: true });
  fs.mkdirSync(runtimeDirectory, { recursive: true });
  const { app } = createApp({
    executablePath: path.join(runtimeDirectory, "Netcatty.exe"),
  });
  const env = { PORTABLE_EXECUTABLE_DIR: launcherDirectory };

  const result = applyPortableDataDirectory({
    app,
    env,
    platform: "win32",
  });

  assert.equal(result?.dataDirectory, dataDirectory);
  assert.equal(result?.source, "portable-launcher-directory");
});

test("Windows builds keep the system profile when no data directory or portable.flag is present", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-standard-data-"));
  test.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const { app, writes } = createApp({
    executablePath: path.join(root, "Netcatty.exe"),
  });

  const result = applyPortableDataDirectory({
    app,
    env: { PORTABLE_EXECUTABLE_DIR: root },
    platform: "win32",
  });

  assert.equal(result, null);
  assert.deepEqual(writes, []);
});

test("development and non-Windows builds ignore a neighboring data directory", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-other-platform-data-"));
  test.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, "data"));

  for (const options of [
    { packaged: false, platform: "win32" },
    { packaged: true, platform: "darwin" },
    { packaged: true, platform: "linux" },
  ]) {
    const { app, writes } = createApp({
      executablePath: path.join(root, "Netcatty.exe"),
      packaged: options.packaged,
    });
    const result = applyPortableDataDirectory({
      app,
      env: {},
      platform: options.platform,
    });
    assert.equal(result, null);
    assert.deepEqual(writes, []);
  }
});

test("a file named data does not enable portable mode", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "netcatty-data-file-"));
  test.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, "data"), "not a directory");
  const { app, writes } = createApp({
    executablePath: path.join(root, "Netcatty.exe"),
  });

  assert.equal(applyPortableDataDirectory({ app, env: {}, platform: "win32" }), null);
  assert.deepEqual(writes, []);
});

test("autoLaunch is disabled and tempDirBridge defaults inside portable data dir when portable mode is active", () => {
  assert.equal(
    isAutoLaunchSupported({ defaultApp: false, platform: "win32", env: { NETCATTY_PORTABLE: "1" } }),
    false,
  );
  assert.equal(
    isAutoLaunchSupported({ defaultApp: false, platform: "win32", env: {} }),
    true,
  );

  const prev = process.env.NETCATTY_PORTABLE_DATA_DIR;
  try {
    const fakePortableData = path.join(os.tmpdir(), "netcatty-portable-temp-check");
    process.env.NETCATTY_PORTABLE_DATA_DIR = fakePortableData;
    assert.equal(
      tempDirBridge.getDefaultTempDir(),
      path.join(fakePortableData, "temp", "Netcatty"),
    );
  } finally {
    if (prev === undefined) delete process.env.NETCATTY_PORTABLE_DATA_DIR;
    else process.env.NETCATTY_PORTABLE_DATA_DIR = prev;
  }
});

test("main.cjs runs applyPortableDataDirectory before requiring sshBridge so host %TEMP%/Netcatty is never created", () => {
  const mainSource = fs.readFileSync(path.join(__dirname, "main.cjs"), "utf8");
  const portableIdx = mainSource.indexOf("applyPortableDataDirectory({ app })");
  const sshBridgeIdx = mainSource.indexOf('require("./bridges/sshBridge.cjs")');
  assert.ok(portableIdx >= 0, "applyPortableDataDirectory must exist in main.cjs");
  assert.ok(sshBridgeIdx >= 0, "sshBridge require must exist in main.cjs");
  assert.ok(
    portableIdx < sshBridgeIdx,
    "applyPortableDataDirectory must run before requiring sshBridge.cjs",
  );
});
