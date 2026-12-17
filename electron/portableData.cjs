const fs = require("node:fs");
const path = require("node:path");

const PORTABLE_FLAG_NAMES = ["portable.flag", "portable"];

function hasPortableFlagFile(baseDirectory) {
  return PORTABLE_FLAG_NAMES.some((name) => {
    const candidate = path.join(baseDirectory, name);
    try {
      return fs.existsSync(candidate) && fs.statSync(candidate).isFile();
    } catch {
      return false;
    }
  });
}

function resolvePortableDataCandidate({ app, env, platform }) {
  const explicitPortableDir = typeof env?.NETCATTY_PORTABLE_DIR === "string"
    ? env.NETCATTY_PORTABLE_DIR.trim()
    : "";
  if (explicitPortableDir) {
    const baseDirectory = path.resolve(explicitPortableDir);
    const dataDirectory = path.join(baseDirectory, "data");
    fs.mkdirSync(dataDirectory, { recursive: true });
    return {
      dataDirectory,
      source: "env-portable-dir",
    };
  }

  if (platform !== "win32" || !app?.isPackaged) return null;

  const portableLauncherDirectory = typeof env?.PORTABLE_EXECUTABLE_DIR === "string"
    ? env.PORTABLE_EXECUTABLE_DIR.trim()
    : "";
  const baseDirectory = portableLauncherDirectory || path.dirname(app.getPath("exe"));
  const dataDirectory = path.join(baseDirectory, "data");
  const source = portableLauncherDirectory
    ? "portable-launcher-directory"
    : "executable-directory";

  try {
    if (fs.existsSync(dataDirectory)) {
      if (!fs.statSync(dataDirectory).isDirectory()) {
        return null;
      }
      return { dataDirectory, source };
    }
  } catch {
    return null;
  }

  if (hasPortableFlagFile(baseDirectory)) {
    fs.mkdirSync(dataDirectory, { recursive: true });
    return { dataDirectory, source };
  }

  return null;
}

function applyPortableDataDirectory({
  app,
  env = process.env,
  platform = process.platform,
}) {
  const candidate = resolvePortableDataCandidate({ app, env, platform });
  if (!candidate) return null;

  const { dataDirectory, source } = candidate;
  const tempDirectory = path.join(dataDirectory, "temp");
  const logsDirectory = path.join(dataDirectory, "logs");
  const crashDumpsDirectory = path.join(dataDirectory, "crash-dumps");
  const cacheDirectory = path.join(dataDirectory, "Cache");

  fs.mkdirSync(tempDirectory, { recursive: true });
  fs.mkdirSync(logsDirectory, { recursive: true });
  fs.mkdirSync(crashDumpsDirectory, { recursive: true });

  app.setPath("userData", dataDirectory);
  app.setPath("sessionData", dataDirectory);
  app.setPath("temp", tempDirectory);
  app.setPath("logs", logsDirectory);
  app.setPath("crashDumps", crashDumpsDirectory);
  try {
    app.setAppLogsPath?.(logsDirectory);
  } catch {
    // ignore in tests or older runtimes
  }
  try {
    app.commandLine?.appendSwitch?.("disk-cache-dir", cacheDirectory);
  } catch {
    // ignore in tests
  }

  if (env && typeof env === "object") {
    env.NETCATTY_PORTABLE = "1";
    env.NETCATTY_PORTABLE_DATA_DIR = dataDirectory;
  }

  return {
    dataDirectory,
    tempDirectory,
    logsDirectory,
    crashDumpsDirectory,
    cacheDirectory,
    source,
  };
}

module.exports = { applyPortableDataDirectory };
