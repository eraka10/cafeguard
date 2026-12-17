// Серверден портты renderer-ге беру / передаём порт сервера в renderer
const { contextBridge } = require('electron');
const arg = process.argv.find((a) => a.startsWith('--cafe-port='));
const port = arg ? Number(arg.split('=')[1]) : 4777;
contextBridge.exposeInMainWorld('CAFE_PORT', port);
