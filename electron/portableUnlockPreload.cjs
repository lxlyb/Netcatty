"use strict";

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("netcattyPortableUnlock", {
  getState: () => ipcRenderer.invoke("netcatty:portable:getState"),
  setup: (password) => ipcRenderer.invoke("netcatty:portable:setup", { password }),
  unlock: (password) => ipcRenderer.invoke("netcatty:portable:unlock", { password }),
  cancel: () => ipcRenderer.invoke("netcatty:portable:cancel"),
});
