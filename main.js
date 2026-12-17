// ============================================================
//  CafeGuard — Electron басты процесі / главный процесс
//  Қосымшаның ішінде серверді іске қосып, терезе ашады.
//  Запускает встроенный сервер и открывает окно приложения.
// ============================================================
const { app, BrowserWindow } = require('electron');
const path = require('path');
const { createServer } = require('./server');

let serverInstance = null;
let chosenPort = 0;

// Бос портта серверді іске қосу / запуск сервера на свободном порту
function startServer() {
  return new Promise((resolve) => {
    serverInstance = createServer();
    serverInstance.listen(0, '127.0.0.1', () => {
      chosenPort = serverInstance.address().port;
      resolve(chosenPort);
    });
  });
}

async function createWindow() {
  const port = await startServer();

  const win = new BrowserWindow({
    width: 1200,
    height: 820,
    minWidth: 900,
    minHeight: 600,
    title: 'CafeGuard — API қауіпсіздігі',
    backgroundColor: '#0f1420',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      additionalArguments: ['--cafe-port=' + port],
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  win.setMenuBarVisibility(false);
  win.loadFile('index.html');
}

app.whenReady().then(createWindow);

app.on('window-all-closed', () => {
  if (serverInstance) serverInstance.close();
  if (process.platform !== 'darwin') app.quit();
});

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) createWindow();
});
