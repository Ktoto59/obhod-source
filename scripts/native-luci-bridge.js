// SPDX-License-Identifier: Apache-2.0
'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('lab', (method, data) => ipcRenderer.invoke('obhod-lab', method, data));
