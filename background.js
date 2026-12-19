'use strict';

const RESTRICTED_PREFIXES = [
  'chrome://',
  'chrome-extension://',
  'devtools://',
  'edge://',
  'about:',
  'view-source:',
  'https://chromewebstore.google.com/',
  'https://chrome.google.com/webstore/',
  'https://microsoftedge.microsoft.com/addons/',
];

const DEFAULT_TITLE = 'Open IndexedDB File Extractor';
let badgeTimer = null;

function isRestrictedUrl(url) {
  if (!url) return true;
  const lower = url.toLowerCase();
  return RESTRICTED_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

async function flashError(tabId, message) {
  if (badgeTimer) clearTimeout(badgeTimer);
  try {
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#c5221f' });
    await chrome.action.setBadgeText({ tabId, text: '!' });
    await chrome.action.setTitle({ tabId, title: message });
  } catch {
    // Tab may have been closed before updating badge state.
  }
  badgeTimer = setTimeout(async () => {
    try {
      await chrome.action.setBadgeText({ tabId, text: '' });
      await chrome.action.setTitle({ tabId, title: DEFAULT_TITLE });
    } catch {
      // Ignore if tab no longer exists.
    }
  }, 2500);
}

chrome.action.onClicked.addListener(async (tab) => {
  if (!tab || typeof tab.id !== 'number') return;

  if (isRestrictedUrl(tab.url)) {
    await flashError(tab.id, 'Cannot inspect restricted browser or store pages.');
    return;
  }

  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['extractor.js'],
    });
  } catch (err) {
    console.error('[IndexedDB File Extractor] Injection failed:', err);
    await flashError(tab.id, `Unable to open on this page: ${err?.message || 'restricted context'}`);
  }
});
