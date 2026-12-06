// ACT Manager - Windows wrapper. It opens the hosted ACT site inside its own window,
// so every update you publish on the website reaches the installed app automatically.
const { app, BrowserWindow, shell, Menu } = require('electron');
const path = require('path');

const SITE = 'https://hishamnasratman843-hash.github.io/-ACT-Managerr/';
const SITE_ORIGIN = new URL(SITE).origin;

app.setAppUserModelId('com.act.manager');
if (!app.requestSingleInstanceLock()) { app.quit(); }

let win = null;
function createWindow() {
  Menu.setApplicationMenu(null);
  win = new BrowserWindow({
    width: 1280, height: 820, minWidth: 380, minHeight: 560,
    backgroundColor: '#000000', autoHideMenuBar: true, show: false,
    icon: path.join(__dirname, 'build', 'icon.png'),
    webPreferences: { contextIsolation: true, sandbox: true, spellcheck: false }
  });
  win.webContents.setUserAgent(win.webContents.getUserAgent() + ' ACTDesktop');
  win.once('ready-to-show', () => win.show());
  win.loadURL(SITE);
  win.webContents.on('did-fail-load', (_e, code, _d, _url, isMainFrame) => {
    if (isMainFrame && code !== -3) win.loadFile(path.join(__dirname, 'offline.html'));
  });
  // external links (WhatsApp, etc.) open in the default browser
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith(SITE_ORIGIN) || url === 'about:blank') return { action: 'allow' };
    shell.openExternal(url); return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e, url) => {
    if (!url.startsWith(SITE_ORIGIN) && !url.startsWith('file:') && !/firebaseapp\.com|googleapis\.com|gstatic\.com/.test(url)) { e.preventDefault(); shell.openExternal(url); }
  });
  win.on('closed', () => { win = null; });
}
app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
app.whenReady().then(createWindow);
app.on('window-all-closed', () => app.quit());
